(in-package #:balkort.http2)

;;; ---- connection pool ----

;;; Error codes of GOAWAY and RST_STREAM (RFC 9113 section 7), for messages.
(defparameter +h2-error-code-names+
  #("NO_ERROR" "PROTOCOL_ERROR" "INTERNAL_ERROR" "FLOW_CONTROL_ERROR"
    "SETTINGS_TIMEOUT" "STREAM_CLOSED" "FRAME_SIZE_ERROR" "REFUSED_STREAM"
    "CANCEL" "COMPRESSION_ERROR" "CONNECT_ERROR" "ENHANCE_YOUR_CALM"
    "INADEQUATE_SECURITY" "HTTP_1_1_REQUIRED"))

(defun %payload-u32 (payload start)
  "The big-endian 32-bit number at START of PAYLOAD, or NIL when short."
  (when (and payload (<= (+ start 4) (length payload)))
    (logior (ash (aref payload start) 24) (ash (aref payload (+ start 1)) 16)
            (ash (aref payload (+ start 2)) 8) (aref payload (+ start 3)))))

(defun %h2-error-code-name (code)
  (cond ((null code) "no error code")
        ((< code (length +h2-error-code-names+)) (aref +h2-error-code-names+ code))
        (t (format nil "error code ~D" code))))

(defun %h2-debug-text (payload start)
  "GOAWAY's debug data from START as text, or NIL when there is none."
  (when (and payload (< start (length payload)))
    (ignore-errors
      (let ((text (flexi-streams:octets-to-string
                   (subseq payload start (min (length payload) (+ start 200)))
                   :external-format :utf-8)))
        (and (plusp (length text)) text)))))

(defstruct h2-stream
  (stream-id 0)
  (status (list nil))
  (response-headers nil)
  (response-trailers nil)
  (response-body (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
  ;; When true, ON-RESPONSE receives the exact wire octets instead of a
  ;; latin-1 string; the proxy path uses this to avoid re-encoding bodies.
  (raw-response-body nil)
  ;; Octets received but not yet credited back with a WINDOW_UPDATE.
  (recv-unacked 0 :type integer)
  (delivered (list nil))
  (on-response nil)
  (on-headers nil)
  (on-upload-progress nil)
  (on-data nil)
  (on-error nil)
  (collect-body t)
  (body-limit nil)
  (body-bytes 0 :type integer)
  (timer nil)
  (method "GET")
  (path "/")
  (host nil)
  (port 80 :type integer)
  (use-tls nil)
  (cookie-str nil)
  (body nil)
  (conn nil)
  (follow-redirects t)
  (max-redirects 5)
  (retries 0)
  (headers nil)
  (timeout nil)
  (verify t)
  ;; True once this stream's HEADERS were written on its connection. A
  ;; stream waiting for peer capacity on a shared connection is not sent yet.
  (request-sent nil)
  (proxy nil)
  (tls nil)
  (url nil)
  (cookie-jar nil)
  (ca-certificates nil)
  (server-name nil)
  (resolver nil)
  ;; Shared deadline state of the whole request (redirects and retries).
  (request-state nil)
  ;; Send-side flow control: the peer's window for this stream, and the
  ;; request body not yet written because that window (or the connection
  ;; window, or the max frame size) had no room.
  (send-window 65535 :type integer)
  (request-body nil)
  (request-body-offset 0)
  ;; The caller's REQUEST-HANDLE, so a redirect or a retry started later,
  ;; from a callback, is still the request a cancel stops.
  (handle nil)
  ;; A tunnel stream (RFC 8441 extended CONNECT) stays open after its
  ;; response headers: the headers go to the tunnel once, DATA goes to the
  ;; tunnel's ON-DATA, and END_STREAM or RST_STREAM closes the tunnel
  ;; instead of completing a response.
  (tunnel nil)
  ;; Function that starts this request again on a new connection when a
  ;; GOAWAY says its stream was not processed.  NIL for one-off requests.
  (resend nil)
  ;; Normal streams: the final response headers were handed over.  Tunnels:
  ;; the handshake response headers were handed to the tunnel callback.
  (headers-delivered (list nil)))

(defstruct h2-conn
  (host nil)
  (port nil)
  (tcp-conn nil)
  (conn-state nil)
  ;; A plain HTTP/2 proxy connection: Proxy-Authorization belongs on the
  ;; forwarded request, not on the tunnel CONNECT of an HTTPS proxy.
  (forward-proxy-url nil)
  (buf (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
  (streams (make-hash-table))
  ;; Last stream that got a request-body DATA frame, so a round-robin flush
  ;; resumes with the next stream across shared connections.
  (body-last-stream-id 0)
  ;; Octets received on all streams but not yet credited back on stream 0.
  (recv-unacked 0 :type integer)
  (next-stream-id 1)
  (use-tls nil)
  (closed nil)
  ;; HEADERS + CONTINUATION reassembly
  (header-block (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
  (header-stream-id nil)
  (header-end-stream nil)
  ;; The pool key includes the security settings, so a connection opened with
  ;; one trust policy is never reused under another.
  (pool-key nil)
  ;; The caller thread whose pool owns this connection. The read callbacks
  ;; run on the connection's event loop, which is not necessarily the caller
  ;; thread, so the put must use the owner recorded at creation.
  (pool-owner nil)
  ;; Connection establishment state, shared by every stream attached while
  ;; this connection is still connecting.
  (connecting nil)
  (preface-sent nil)
  (pending-transport nil)
  (pending-tls-p nil)
  ;; Peer SETTINGS_MAX_CONCURRENT_STREAMS (NIL means no advertised limit) and
  ;; whether the peer's initial SETTINGS have been seen.
  (remote-max-streams nil)
  (peer-settings-received nil)
  ;; GOAWAY (RFC 9113 6.8).  A connection that has received one is removed
  ;; from the pool; streams at or below LAST-STREAM-ID may still finish,
  ;; higher-numbered streams are detached and resent on another connection.
  (goaway-received-p nil)
  (goaway-last-stream-id nil)
  (goaway-error-code nil)
  (goaway-reason nil))

(defstruct h2-tunnel
  conn
  stream
  (closed nil)
  ;; TCP/TLS transport while the tunnel is still connecting. ON-OPEN hands it
  ;; over to the connection; ABORT/CLOSE close it so cancelling a tunnel before
  ;; the handshake completes neither leaks the socket nor sends through NIL.
  pending-transport
  (pending-tls-p nil)
  on-headers
  on-data
  on-close
  on-error)

(defparameter *h2-pools*
  (cl-cht:make-cht :test 'eq :size 16 :mode :auto)
  "Caller thread -> that thread's live h2 connections, idle and active.

A connection belongs to its event loop, so pooling across worker loops would
reuse a connection on the wrong loop.  Live connections stay in this table
so concurrent requests to the same endpoint share them instead of each
opening one.")

(defun %current-thread ()
  (or balkort.http1::*pool-owner* (bt:current-thread)))

(defun %h2-pool-for (owner)
  (or (cl-cht:cht-gethash owner *h2-pools*)
      (setf (cl-cht:cht-gethash owner *h2-pools*)
            (make-hash-table :test 'equal))))

(defun %h2-pool-key (conn-host conn-port target-host target-port use-tls
                     verify server-name ca-certificates &optional proxy-url)
  "Key for an HTTP/2 connection: the endpoint actually connected to
(CONN-HOST:CONN-PORT, a proxy when one is used), the origin the connection
speaks for (TARGET-HOST:TARGET-PORT), and the TLS/trust settings."
  (format nil "~A:~A|~A:~A|~A|~A|~A|~S|~A"
          conn-host conn-port target-host target-port
          (if use-tls "tls" "h2c")
          (if verify "verify" "insecure")
          (or server-name "")
          ca-certificates
          (or proxy-url "")))

(defun %h2-pool-put (conn)
  "Keep live CONN in its owner's pool once, whether idle or active."
  (let ((key (h2-conn-pool-key conn))
        (owner (h2-conn-pool-owner conn)))
    (when (and key owner
               (not (h2-conn-closed conn))
               (not (h2-conn-goaway-received-p conn)))
      (let* ((pool (%h2-pool-for owner))
             (lst (gethash key pool)))
        (unless (member conn lst :test #'eq)
          (setf (gethash key pool) (cons conn lst)))))))

(defun %h2-pool-remove (conn)
  (let ((key (h2-conn-pool-key conn))
        (owner (h2-conn-pool-owner conn)))
    (when (and key owner)
      (let ((pool (%h2-pool-for owner)))
        (setf (gethash key pool)
              (remove conn (gethash key pool) :test #'eq))))))

(defun %h2-active-stream-count (conn)
  "Number of streams on CONN whose request has actually been sent."
  (let ((n 0))
    (maphash (lambda (sid stream)
               (declare (ignore sid))
               (when (and (h2-stream-request-sent stream)
                          (not (%h2-stream-stopped-p stream)))
                 (incf n)))
             (h2-conn-streams conn))
    n))

(defun %h2-connection-ready-p (conn)
  (and (not (h2-conn-closed conn))
       (h2-conn-preface-sent conn)
       (h2-conn-tcp-conn conn)))

(defun %h2-connection-capacity-p (conn)
  "True when an established CONN can send another request now."
  (and (%h2-connection-ready-p conn)
       (not (h2-conn-goaway-received-p conn))
       (cond
         ;; Before the peer's first SETTINGS, send one stream and wait for
         ;; SETTINGS before assuming there is room for more.
         ((not (h2-conn-peer-settings-received conn))
          (zerop (%h2-active-stream-count conn)))
         ((null (h2-conn-remote-max-streams conn))
          t)
         (t
          (< (%h2-active-stream-count conn)
             (h2-conn-remote-max-streams conn))))))

(defun %h2-select-connection (key owner)
  "Pick a live connection for KEY: one with capacity, else one connecting,
else one already full whose capacity the request waits for.  NIL means no
live connection exists and the caller must create one."
  (let* ((pool (%h2-pool-for owner))
         (all (remove-if #'h2-conn-closed (gethash key pool))))
    (or (find-if #'%h2-connection-capacity-p all)
        (find-if (lambda (conn)
                   (and (not (h2-conn-preface-sent conn))
                        (h2-conn-pool-key conn)))
                 all)
        (let ((best nil) (best-count nil))
          (dolist (conn all)
            (let ((n (%h2-active-stream-count conn)))
              (when (or (null best) (< n best-count))
                (setf best conn best-count n))))
          best))))

(defun %alloc-stream-id (conn)
  (let ((id (h2-conn-next-stream-id conn)))
    (setf (h2-conn-next-stream-id conn) (+ id 2))
    id))

;;; ---- frame processing ----

(defun %h2-send-bytes (conn bytes)
  "Write BYTES on CONN, over TLS or cleartext."
  (let ((target (h2-conn-tcp-conn conn)))
    (unless target
      (error "HTTP/2 connection is not open"))
    (if (h2-conn-use-tls conn)
        (cl-pnet-tls-client:tls-client-send target bytes)
        (cl-pnet:send-data target bytes))))

(defun %send-frame (conn frame)
  (%h2-send-bytes conn (balkort.h2:encode-frame frame)))

(defun %h2-set-pending (conn transport tls-p)
  "Remember TRANSPORT while CONN is connecting so cancel/close can drop it."
  (setf (h2-conn-pending-transport conn) transport
        (h2-conn-pending-tls-p conn) tls-p))

(defun %h2-clear-pending (conn transport)
  (when (eq (h2-conn-pending-transport conn) transport)
    (setf (h2-conn-pending-transport conn) nil
          (h2-conn-pending-tls-p conn) nil)))

(defun %h2-close-transport (conn)
  "Close CONN's established transport and any still-connecting one."
  (let ((pending (h2-conn-pending-transport conn))
        (pending-tls-p (h2-conn-pending-tls-p conn))
        (target (h2-conn-tcp-conn conn)))
    (setf (h2-conn-pending-transport conn) nil
          (h2-conn-pending-tls-p conn) nil)
    (when pending
      (if pending-tls-p
          (ignore-errors (cl-pnet-tls-client:tls-client-close pending))
          (ignore-errors (cl-pnet:close-connection pending))))
    (when (and target (not (eq target pending)))
      (if (h2-conn-use-tls conn)
          (ignore-errors (cl-pnet-tls-client:tls-client-close target))
          (ignore-errors (cl-pnet:close-connection target))))))

(defun %h2-fail-connection (conn reason)
  "Fail every in-flight stream on CONN and take it out of service."
  (unless (h2-conn-closed conn)
    (setf (h2-conn-closed conn) t
          (h2-conn-connecting conn) nil)
    (%h2-pool-remove conn)
    (let ((streams nil))
      (maphash (lambda (sid stream)
                 (declare (ignore sid))
                 (push stream streams))
               (h2-conn-streams conn))
      (clrhash (h2-conn-streams conn))
      (%h2-close-transport conn)
      (dolist (stream streams)
        (cond
          ;; A tunnel reports through its own callbacks; it must not
          ;; run %H2-ABANDON-CONNECTION from inside this walk.
          ((h2-stream-tunnel stream)
           (%h2-tunnel-notify-error (h2-stream-tunnel stream) reason))
          ((not (%h2-stream-stopped-p stream))
           (setf (car (h2-stream-delivered stream)) t)
           (when (h2-stream-timer stream)
             (ignore-errors (cl-pnet:timer-stop (h2-stream-timer stream))))
           (let ((oe (h2-stream-on-error stream)))
             (when oe (funcall oe reason)))))))))

(defun %h2-abandon-connection (conn)
  "Drop CONN without reporting errors, for a caller that will retry."
  (unless (h2-conn-closed conn)
    (setf (h2-conn-closed conn) t
          (h2-conn-connecting conn) nil)
    (maphash (lambda (sid stream)
               (declare (ignore sid))
               (unless (car (h2-stream-delivered stream))
                 (setf (car (h2-stream-delivered stream)) t)
                 (when (h2-stream-timer stream)
                   (ignore-errors (cl-pnet:timer-stop (h2-stream-timer stream))))))
             (h2-conn-streams conn))
    (clrhash (h2-conn-streams conn))
    (%h2-pool-remove conn)
    (%h2-close-transport conn)))

(defun %h2-goaway-reason (conn)
  "The condition to report for a stream left unanswered by a GOAWAY.
For NO_ERROR a completed response is still delivered normally; only a stream
whose answer never arrived sees this when the connection finally closes."
  (or (h2-conn-goaway-reason conn)
      (make-condition 'simple-error :format-control "connection closed by GOAWAY")))

(defun %h2-finish-goaway-connection (conn)
  "Close CONN once a GOAWAY-retired connection has no streams left."
  (when (and (h2-conn-goaway-received-p conn)
             (not (h2-conn-closed conn))
             (zerop (hash-table-count (h2-conn-streams conn))))
    (%h2-abandon-connection conn))
  nil)

(defun %h2-handle-goaway (conn last-stream-id error-code debug-text)
  "Apply RFC 9113 6.8 to a GOAWAY received on CONN.

The connection leaves the pool immediately.  Streams numbered above
LAST-STREAM-ID (and streams whose request head was never sent) were not
processed and are reissued on a fresh connection; this is safe regardless of
the request method because the server promised they had no effect.  Streams
at or below LAST-STREAM-ID stay on CONN and may finish; CONN closes when the
last of them completes or is cancelled."
  (let ((reason (make-condition
                 'simple-error
                 :format-control "connection closed by GOAWAY (~A~@[: ~A~])"
                 :format-arguments (list (%h2-error-code-name error-code)
                                         debug-text))))
    (setf (h2-conn-goaway-received-p conn) t
          (h2-conn-goaway-last-stream-id conn) last-stream-id
          (h2-conn-goaway-error-code conn) error-code
          (h2-conn-goaway-reason conn) reason)
    (%h2-pool-remove conn)
    (let ((retry nil))
      (maphash (lambda (sid stream)
                 (declare (ignore sid))
                 (when (or (> (h2-stream-stream-id stream) last-stream-id)
                           (not (h2-stream-request-sent stream)))
                   (push stream retry)))
               (h2-conn-streams conn))
      (setf retry (sort retry #'< :key #'h2-stream-stream-id))
      (dolist (stream retry)
        (remhash (h2-stream-stream-id stream) (h2-conn-streams conn)))
      ;; If no processed stream remains, the connection's work is done.
      (%h2-finish-goaway-connection conn)
      (dolist (stream retry)
        (let ((resend (h2-stream-resend stream))
              (state (h2-stream-request-state stream)))
          (cond
            ((h2-stream-tunnel stream)
             (%h2-tunnel-notify-error (h2-stream-tunnel stream) reason))
            ((and resend
                  (not (and state
                            (or (h2-request-state-settled state)
                                (%h2-state-cancelled-p state)))))
             ;; Detach the old stream before reissuing so late frames or a
             ;; reset from the old connection cannot touch the new attempt.
             (setf (car (h2-stream-delivered stream)) t)
             (when (h2-stream-timer stream)
               (ignore-errors (cl-pnet:timer-stop (h2-stream-timer stream))))
             (funcall resend))
            (t
             (setf (car (h2-stream-delivered stream)) t)
             (when (h2-stream-timer stream)
               (ignore-errors (cl-pnet:timer-stop (h2-stream-timer stream))))
             (let ((cb (h2-stream-on-error stream)))
               (when cb (funcall cb reason))))))))
    nil))

(defun %h2-cancel-stream (conn stream &key close-on-sole)
  "Stop STREAM for a cancelled request: no callback of it runs, and the
server is told to stop with RST_STREAM (CANCEL) when the stream was sent.
The shared connection stays for its other streams and pending requests; one
that has no streams and is still connecting is dropped (its ON-OPEN then
closes the transport instead of sending). CLOSE-ON-SOLE also drops an
established connection when STREAM was its only stream, for a caller whose
request owned the connection (the :AUTO fresh-connection path)."
  (unless (car (h2-stream-delivered stream))
    (setf (car (h2-stream-delivered stream)) t)
    (when (h2-stream-timer stream)
      (ignore-errors (cl-pnet:timer-stop (h2-stream-timer stream))))
    (let ((sid (h2-stream-stream-id stream))
          (sent (h2-stream-request-sent stream)))
      (remhash sid (h2-conn-streams conn))
      (cond
        ((h2-conn-closed conn) nil)
        ((null (h2-conn-tcp-conn conn))
         (when (zerop (hash-table-count (h2-conn-streams conn)))
           (%h2-abandon-connection conn)))
        (t
         (when sent
           (handler-case
               (%send-frame conn (balkort.h2:make-frame
                                  balkort.h2:+frame-rst-stream+ sid
                                  (%u32-octets balkort.h2:+error-cancel+)))
             (error () (%h2-abandon-connection conn))))
         (cond
           ((h2-conn-closed conn) nil)
           ((and (h2-conn-goaway-received-p conn)
                 (zerop (hash-table-count (h2-conn-streams conn))))
            (%h2-abandon-connection conn))
           ((and close-on-sole
                 (zerop (hash-table-count (h2-conn-streams conn))))
            (%h2-abandon-connection conn))
           (t
            (%h2-pool-put conn)
            (%h2-dispatch-pending conn))))))))

(defun %h2-stream-stopped-p (stream)
  "True when STREAM may deliver no more callbacks: completed, reset, or the
request was cancelled."
  (or (car (h2-stream-delivered stream))
      (let ((handle (h2-stream-handle stream)))
        (and handle
             (balkort.http1:request-handle-cancelled handle)))))

(defun %h2-fail-stream (conn stream reason)
  "Fail STREAM with REASON: reset it with CANCEL and report the error once."
  (unless (car (h2-stream-delivered stream))
    (%h2-cancel-stream conn stream)
    (let ((cb (h2-stream-on-error stream)))
      (when cb (funcall cb reason)))))

(defun %h2-body-limit-error (limit)
  (make-condition 'simple-error
                  :format-control "body exceeds ~D bytes"
                  :format-arguments (list limit)))

(defun %u32-octets (n)
  (let ((v (make-array 4 :element-type '(unsigned-byte 8))))
    (loop for i from 0 below 4
          do (setf (aref v i) (ldb (byte 8 (* 8 (- 3 i))) n)))
    v))

(defun %h2-window-half (size)
  "The point at which an unacknowledged receive window is credited back."
  (max 1 (floor (max 65535 size) 2)))

(defun %h2-send-window-update-frames (conn connection-increment stream-id stream-increment)
  "Send the connection and stream WINDOW_UPDATEs in one write.

Two frames in one write are one TLS record and one syscall instead of two;
with a tiny DATA frame arriving for every update that difference is most of
the cost of a slow download."
  (let ((parts nil))
    (when (plusp connection-increment)
      (push (balkort.h2:encode-frame
             (balkort.h2:make-frame
              balkort.h2:+frame-window-update+ 0
              (balkort.h2:encode-window-update connection-increment)))
            parts))
    (when (and stream-id (plusp stream-increment))
      (push (balkort.h2:encode-frame
             (balkort.h2:make-frame
              balkort.h2:+frame-window-update+ stream-id
              (balkort.h2:encode-window-update stream-increment)))
            parts))
    (when parts
      (%h2-send-bytes conn
                      (apply #'concatenate
                             '(vector (unsigned-byte 8))
                             (nreverse parts))))))

(defun %h2-note-connection-window (conn payload-length)
  "Replenish the connection's receive window only: DATA for a stream this
side reset still counts against it, and a connection whose window ran
out stalls every later stream."
  (when (plusp payload-length)
    (let ((unacked (+ (h2-conn-recv-unacked conn) payload-length)))
      (setf (h2-conn-recv-unacked conn) unacked)
      (when (>= unacked
                (%h2-window-half
                 balkort.h2stream:*http2-connection-window-size*))
        (handler-case
            (progn
              (%h2-send-window-update-frames conn unacked nil 0)
              (setf (h2-conn-recv-unacked conn) 0))
          (error () nil))))))

(defun %h2-discard-header-block (conn)
  "Decode the header block of a stream nobody waits for any more (it was
reset by this side) and drop the result: HPACK's dynamic table is shared
by the whole connection, so skipping a block would corrupt the next one."
  (ignore-errors
   (balkort.hpack:decode-headers
    (balkort.h2stream:http2-connection-hpack-decode-context
     (h2-conn-conn-state conn))
    (h2-conn-header-block conn))))

(defun %h2-note-window (conn stream-id payload-length)
  "Credit back the receive windows once half of each has been consumed.

Sending an update for every DATA frame reopens exactly the window the
sender just filled, so a one-byte frame is answered with a one-byte
update and the sender immediately emits another one-byte frame. Batching
at half the window is what nghttp2 and other clients do."
  (when (plusp payload-length)
    (let* ((stream (gethash stream-id (h2-conn-streams conn)))
           (conn-unacked (+ (h2-conn-recv-unacked conn) payload-length))
           (stream-unacked (when stream
                             (+ (h2-stream-recv-unacked stream) payload-length)))
           (conn-update
             (when (>= conn-unacked
                       (%h2-window-half
                        balkort.h2stream:*http2-connection-window-size*))
               conn-unacked))
           (stream-update
             (when (and stream
                        (>= stream-unacked
                            (%h2-window-half
                             balkort.h2stream:*http2-stream-window-size*)))
               stream-unacked)))
      (setf (h2-conn-recv-unacked conn) conn-unacked)
      (when stream
        (setf (h2-stream-recv-unacked stream) stream-unacked))
      (when (or conn-update stream-update)
        (handler-case
            (progn
              (%h2-send-window-update-frames
               conn (or conn-update 0) stream-id (or stream-update 0))
              (when conn-update
                (setf (h2-conn-recv-unacked conn) 0))
              (when stream-update
                (setf (h2-stream-recv-unacked stream) 0)))
          (error () nil))))))

(defun %h2-append-response-body (stream body)
  "Append BODY to STREAM's response, growing the buffer by doubling.

VECTOR-PUSH-EXTEND per octet is a function call and a bounds check for
every byte of every download; REPLACE moves the piece in one go.  REPLACE
is bounded by the fill pointer, so the fill pointer must cover the new
bytes before the copy; when growing, the old bytes are copied explicitly
because ADJUST-ARRAY does not preserve slots beyond the old fill pointer."
  (let* ((buffer (h2-stream-response-body stream))
         (old (fill-pointer buffer))
         (new (+ old (length body)))
         (capacity (array-total-size buffer)))
    (when (> new capacity)
      (let ((grown (make-array (max new (* 2 capacity))
                               :element-type '(unsigned-byte 8)
                               :adjustable t
                               :fill-pointer old)))
        (replace grown buffer :end2 old)
        (setf buffer grown
              (h2-stream-response-body stream) grown)))
    (setf (fill-pointer buffer) new)
    (replace buffer body :start1 old :end1 new
             :start2 0 :end2 (length body))
    (setf (fill-pointer buffer) new)))

(defun %h2-store-cookies (stream)
  (let ((jar (h2-stream-cookie-jar stream))
        (host (h2-stream-host stream)))
    (when jar
      (dolist (h (h2-stream-response-headers stream))
        (when (string-equal (car h) "set-cookie")
          (let* ((val (cdr h))
                 (eq (position #\= val))
                 (semi (position #\; val)))
            (when eq
              (let ((name (subseq val 0 eq))
                    (value (subseq val (1+ eq) (or semi (length val)))))
                (let ((existing (gethash host jar)))
                  (setf (gethash host jar)
                        (cons (list name (string-trim " " value))
                              (remove name existing :key #'first :test #'string=))))))))))))

(defun %h2-absolute-url (stream)
  (balkort.url:url-absolute
   (if (h2-stream-use-tls stream) "https" "http")
   (h2-stream-host stream)
   (h2-stream-port stream)
   (h2-stream-path stream)))

;;; A whole HTTP/2 request, including redirects and retries, shares one
;;; deadline.  The state also carries the caller's callbacks so a recursive
;;; request started later from a response callback keeps the original one.
(defstruct h2-request-state
  deadline
  timer
  owner
  (settled nil)
  on-response
  on-error
  (abort nil)
  (abandon nil)
  handle)

(defun %h2-state-stop-timer (state)
  (let ((timer (h2-request-state-timer state)))
    (when timer
      (setf (h2-request-state-timer state) nil)
      (ignore-errors (cl-pnet:timer-stop timer)))))

(defun %h2-state-cancelled-p (state)
  (and (h2-request-state-handle state)
       (balkort.http1:request-handle-cancelled
        (h2-request-state-handle state))))

(defun %h2-state-clear-handle-abort (state)
  (let ((handle (h2-request-state-handle state)))
    (when handle
      (setf (balkort.http1::request-handle-abort handle) nil))))

(defun %h2-state-settle (state)
  "The request is over (response, error or cancel): stop its timer once."
  (unless (h2-request-state-settled state)
    (setf (h2-request-state-settled state) t)
    (%h2-state-stop-timer state)
    (%h2-state-clear-handle-abort state)
    (setf (h2-request-state-abort state) nil
          (h2-request-state-abandon state) nil)
    t))

(defun %h2-state-fail (state reason)
  (unless (or (h2-request-state-settled state)
              (%h2-state-cancelled-p state))
    (let ((on-error (h2-request-state-on-error state)))
      (setf (h2-request-state-settled state) t)
      (%h2-state-stop-timer state)
      (%h2-state-clear-handle-abort state)
      (setf (h2-request-state-abort state) nil
            (h2-request-state-abandon state) nil)
      (when on-error
        (funcall on-error reason)))))

(defun %h2-state-respond (state status headers body trailers)
  (unless (or (h2-request-state-settled state)
              (%h2-state-cancelled-p state))
    (let ((on-response (h2-request-state-on-response state)))
      (setf (h2-request-state-settled state) t)
      (%h2-state-stop-timer state)
      (%h2-state-clear-handle-abort state)
      (setf (h2-request-state-abort state) nil
            (h2-request-state-abandon state) nil)
      (when on-response
        (funcall on-response status headers body trailers)))))

(defun %h2-state-timeout (state)
  (unless (or (h2-request-state-settled state)
              (%h2-state-cancelled-p state))
    (let ((abandon (h2-request-state-abandon state)))
      (%h2-state-fail
       state
       (make-condition 'simple-error :format-control "request timeout"))
      (when abandon
        (ignore-errors (funcall abandon))))))

(defun %h2-state-remaining (state timeout)
  (if (h2-request-state-deadline state)
      (let ((remaining
              (/ (- (h2-request-state-deadline state)
                    (get-internal-real-time))
                 internal-time-units-per-second)))
        (max 0.001 remaining))
      timeout))

(defun %retryable-method-p (method)
  (member (string-upcase method) '("GET" "HEAD" "OPTIONS" "TRACE")
          :test #'string=))

(defun %copy-response-octets (body)
  "BODY as a fresh simple octet vector."
  (let ((out (make-array (length body) :element-type '(unsigned-byte 8))))
    (replace out body)
    out))

(defun %h2-retire-stream (stream conn)
  "Remove STREAM from CONN, keep CONN pooled, and let the next queued request
use the freed stream slot.

Done before any response callback: the callback may start another request
on the same owner thread, and it should find this connection available
rather than open a second one."
  (remhash (h2-stream-stream-id stream) (h2-conn-streams conn))
  (unless (h2-conn-closed conn)
    (if (h2-conn-goaway-received-p conn)
        (%h2-finish-goaway-connection conn)
        (progn
          (%h2-pool-put conn)
          (%h2-dispatch-pending conn)))))

(defun %stream-complete (stream conn)
  (let* ((status (car (h2-stream-status stream)))
         (location (and (h2-stream-follow-redirects stream)
                        (member status '(301 302 303 307 308))
                        (plusp (h2-stream-max-redirects stream))
                        (cdr (assoc "location" (h2-stream-response-headers stream)
                                    :test #'string-equal)))))
    (%h2-retire-stream stream conn)
    (%h2-store-cookies stream)
    (if location
        ;; Follow it without handing the intermediate response to the caller.
        ;; The redirect policy (method switch, dropped body headers and
        ;; origin-scoped credentials) is shared with HTTP/1.1.
        (let ((state (h2-stream-request-state stream)))
          (handler-case
              (multiple-value-bind (next-method next-url next-headers next-body)
                  (balkort.url:next-redirect-request
                   status (h2-stream-method stream)
                   (%h2-absolute-url stream) (h2-stream-headers stream)
                   (h2-stream-body stream) location)
                (let ((balkort.http1:*request-handle* (h2-stream-handle stream)))
                  (http2-request next-method next-url
                                 :headers next-headers :body next-body
                                 :on-response (h2-stream-on-response stream)
                                 :on-error (h2-stream-on-error stream)
                                 :timeout (h2-stream-timeout stream)
                                 :cookie-jar (h2-stream-cookie-jar stream)
                                 :verify (h2-stream-verify stream)
                                 :on-data (h2-stream-on-data stream)
                                 :on-headers (h2-stream-on-headers stream)
                                 :on-upload-progress
                                 (h2-stream-on-upload-progress stream)
                                 :collect-body (h2-stream-collect-body stream)
                                 :body-limit (h2-stream-body-limit stream)
                                 :proxy (h2-stream-proxy stream)
                                 :tls (h2-stream-tls stream)
                                 :ca-certificates
                                 (h2-stream-ca-certificates stream)
                                 :server-name (h2-stream-server-name stream)
                                 :resolver (h2-stream-resolver stream)
                                 :handle (h2-stream-handle stream)
                                 :request-state state
                                 :follow-redirects
                                 (h2-stream-follow-redirects stream)
                                 :max-redirects
                                 (1- (h2-stream-max-redirects stream))
                                 :retries (h2-stream-retries stream)
                                 :raw-response-body
                                 (h2-stream-raw-response-body stream))))
            (error (e)
              (if state
                  (%h2-state-fail state e)
                  (when (h2-stream-on-error stream)
                    (funcall (h2-stream-on-error stream) e))))))
        (let ((on-resp (h2-stream-on-response stream))
              (body (when (h2-stream-collect-body stream)
                      (if (h2-stream-raw-response-body stream)
                          (%copy-response-octets
                           (h2-stream-response-body stream))
                          (flexi-streams:octets-to-string
                           (h2-stream-response-body stream)
                           :external-format :latin-1)))))
          (when on-resp
            (funcall on-resp
                     status
                     (nreverse (copy-list (h2-stream-response-headers stream)))
                     body
                     (nreverse (copy-list (h2-stream-response-trailers stream)))))))))

(defun %h2-redirect-followed-p (stream status headers)
  "True when STREAM's response is a redirect that this request will follow,
so its headers are not the final response the caller asked for."
  (and (h2-stream-follow-redirects stream)
       (member status '(301 302 303 307 308))
       (plusp (h2-stream-max-redirects stream))
       (cdr (assoc "location" headers :test #'string-equal))))

(defun %h2-deliver-headers (stream)
  "Hand the final response status and headers to STREAM's ON-HEADERS once.
A followed redirect is not a final response for the caller."
  (when (and (not (car (h2-stream-headers-delivered stream)))
             (car (h2-stream-status stream))
             (not (%h2-stream-stopped-p stream)))
    (setf (car (h2-stream-headers-delivered stream)) t)
    (let ((status (car (h2-stream-status stream)))
          (headers (nreverse (copy-list (h2-stream-response-headers stream)))))
      (cond
        ((h2-stream-tunnel stream)
         ;; A tunnel's response headers are the handshake: hand them over once,
         ;; as soon as the status is known, because a 101/200 response does not
         ;; end the stream and %STREAM-COMPLETE would never run.
         (let ((cb (h2-tunnel-on-headers (h2-stream-tunnel stream))))
           (when cb (funcall cb status headers))))
        ((not (%h2-redirect-followed-p stream status headers))
         (let ((cb (h2-stream-on-headers stream)))
           (when cb (funcall cb status headers))))))))

(defun %process-header-block (conn stream end-stream-p)
  (let* ((conn-state (h2-conn-conn-state conn))
         (hpack-ctx (balkort.h2stream:http2-connection-hpack-decode-context conn-state))
         (decoded (balkort.hpack:decode-headers hpack-ctx (h2-conn-header-block conn)))
         (final-headers nil))
    (if (car (h2-stream-status stream))
        ;; A second field section on the same stream is trailers.
        (dolist (h decoded)
          (push (cons (first h) (second h))
                (h2-stream-response-trailers stream)))
        (let* ((status-entry (find ":status" decoded
                                   :key #'first :test #'string-equal))
               (code (and status-entry
                          (handler-case (parse-integer (second status-entry))
                            (error () nil))))
               ;; 1xx is interim; 101 is a protocol switch, not interim.
               (interim (and code (>= code 100) (< code 200) (/= code 101))))
          (unless interim
            (setf (car (h2-stream-status stream)) code
                  final-headers t)
            (dolist (h decoded)
              (unless (string-equal (car h) ":status")
                (push (cons (first h) (second h))
                      (h2-stream-response-headers stream)))))))
    (when final-headers
      (%h2-deliver-headers stream))
    (when (and end-stream-p (car (h2-stream-status stream)))
      (cond
        ((h2-stream-tunnel stream)
         (%h2-tunnel-peer-closed stream conn))
        ((not (%h2-stream-stopped-p stream))
         (setf (car (h2-stream-delivered stream)) t)
         (when (h2-stream-timer stream)
           (ignore-errors (cl-pnet:timer-stop (h2-stream-timer stream))))
         (%stream-complete stream conn))))))

(defun %reset-header-block (conn payload)
  (let* ((block (h2-conn-header-block conn))
         (capacity (array-total-size block))
         (count (length payload)))
    (when (> count capacity)
      (let ((grown (make-array (max count (* 2 (max capacity 256)))
                               :element-type '(unsigned-byte 8)
                               :adjustable t :fill-pointer 0)))
        (setf block grown
              (h2-conn-header-block conn) grown)))
    (setf (fill-pointer block) count)
    (replace block payload)
    block))

;;; ---- request body and frame payload helpers ----

(defun %request-body-octets (stream)
  (let ((body (h2-stream-body stream)))
    (cond ((null body)
           (make-array 0 :element-type '(unsigned-byte 8)))
          ((stringp body)
           (flexi-streams:string-to-octets body :external-format :utf-8))
          ((typep body '(vector (unsigned-byte 8))) body)
          (t (flexi-streams:string-to-octets (princ-to-string body) :external-format :utf-8)))))

(defun %authority-string (host port use-tls)
  "The :authority value: the host, with the port only when it is not the
scheme's default and IPv6 literals bracketed (RFC 9113 8.3.1)."
  (balkort.url:host-header-value host port (if use-tls "https" "http")))

(defun %window-add (window increment)
  "WINDOW takes INCREMENT, kept inside the 31-bit range."
  (min #x7FFFFFFF (+ window increment)))

(defun %frame-headers-payload (payload flags)
  "PAYLOAD without the pad-length/padding and priority fields of HEADERS."
  (let ((start 0)
        (end (length payload)))
    (when (logtest flags balkort.h2:+flag-padded+)
      (let ((pad (if (plusp (length payload)) (aref payload 0) 0)))
        (incf start 1)
        (decf end pad)))
    (when (logtest flags balkort.h2:+flag-priority+)
      (incf start 5))
    (if (<= start end)
        (subseq payload start (min end (length payload)))
        (make-array 0 :element-type '(unsigned-byte 8)))))

(defun %frame-data-payload (payload flags)
  "PAYLOAD without the pad-length/padding of DATA."
  (if (logtest flags balkort.h2:+flag-padded+)
      (let ((pad (if (plusp (length payload)) (aref payload 0) 0)))
        (if (and (plusp (length payload))
                 (>= (- (length payload) 1 pad) 0))
            (subseq payload 1 (- (length payload) pad))
            (make-array 0 :element-type '(unsigned-byte 8))))
      payload))

(defun %send-request-body-chunk (conn stream)
  "Write one request-body DATA frame on STREAM when its windows allow it.
Return true when a frame was sent."
  (let ((body (h2-stream-request-body stream)))
    (when (and body (not (%h2-stream-stopped-p stream)))
      (let* ((conn-state (h2-conn-conn-state conn))
             (stream-id (h2-stream-stream-id stream))
             (total (length body))
             (offset (h2-stream-request-body-offset stream))
             (progress (h2-stream-on-upload-progress stream))
             (allowance
               (max 0 (min
                       (balkort.h2stream:http2-connection-max-frame-size conn-state)
                       (balkort.h2stream:http2-connection-remote-window-size conn-state)
                       (h2-stream-send-window stream)))))
        (when (and (plusp allowance) (< offset total))
          (let* ((n (min allowance (- total offset)))
                 (last (= (+ offset n) total)))
            (%send-frame
             conn
             (balkort.h2:make-frame
              balkort.h2:+frame-data+ stream-id
              (subseq body offset (+ offset n))
              ;; A tunnel has no request body to end: its DATA is the
              ;; WebSocket and the stream stays open until CLOSE.
              (if (and last (not (h2-stream-tunnel stream)))
                  balkort.h2:+flag-end-stream+
                  0)))
            (decf (balkort.h2stream:http2-connection-remote-window-size conn-state) n)
            (decf (h2-stream-send-window stream) n)
            (incf offset n)
            (setf (h2-stream-request-body-offset stream) offset)
            (when progress
              (funcall progress offset total))
            (when (>= offset total)
              (setf (h2-stream-request-body stream) nil))
            t))))))

(defun %flush-request-body (conn stream)
  "Write as much of STREAM's request body as the peer's windows allow.

Whatever does not fit stays on the stream; a WINDOW_UPDATE resumes it. The
allowance is the smallest of the peer's max frame size, the connection send
window and the stream send window. ON-UPLOAD-PROGRESS, when set, gets
(SENT TOTAL) after each DATA frame queued."
  (loop while (%send-request-body-chunk conn stream)))

(defun %flush-request-bodies (conn)
  "Resume pending request bodies fairly: one frame from each eligible stream
per round, so one large upload cannot starve another sharing the connection
window."
  (let ((streams nil))
    (maphash (lambda (sid stream)
               (declare (ignore sid))
               (when (and (h2-stream-request-body stream)
                          (not (%h2-stream-stopped-p stream)))
                 (push stream streams)))
             (h2-conn-streams conn))
    (setf streams (sort streams #'< :key #'h2-stream-stream-id))
    (loop
      (let ((sent nil))
        (when streams
          (let* ((last (h2-conn-body-last-stream-id conn))
                 (start (or (position-if
                             (lambda (s)
                               (> (h2-stream-stream-id s) last))
                             streams)
                            0))
                 (ordered (append (subseq streams start)
                                  (subseq streams 0 start))))
            (dolist (stream ordered)
              (when (%send-request-body-chunk conn stream)
                (setf sent t
                      (h2-conn-body-last-stream-id conn)
                      (h2-stream-stream-id stream))))))
        (unless sent (return))))))

(defun %apply-remote-settings (conn payload)
  "Apply the peer's SETTINGS payload to the send side."
  (let* ((conn-state (h2-conn-conn-state conn))
         (old-window (balkort.h2stream:peer-initial-window-size conn-state))
         (settings nil)
         (max-frame nil)
         (new-window nil)
         (max-concurrent nil)
         (max-concurrent-p nil))
    (loop for pos from 0 below (length payload) by 6
          when (<= (+ pos 6) (length payload))
            do (let* ((id (+ (ash (aref payload pos) 8)
                             (aref payload (1+ pos))))
                      (value (+ (ash (aref payload (+ pos 2)) 24)
                                (ash (aref payload (+ pos 3)) 16)
                                (ash (aref payload (+ pos 4)) 8)
                                (aref payload (+ pos 5)))))
                 (push (list id value) settings)
                 (case id
                   (3 (setf max-concurrent value
                            max-concurrent-p t))
                   (4 (setf new-window value))
                   (5 (setf max-frame value)))))
    (setf (balkort.h2stream:http2-connection-remote-settings conn-state) settings
          (h2-conn-peer-settings-received conn) t)
    (when max-concurrent-p
      (setf (h2-conn-remote-max-streams conn) max-concurrent))
    (when max-frame
      (setf (balkort.h2stream:http2-connection-max-frame-size conn-state) max-frame))
    (when new-window
      (let ((delta (- new-window old-window)))
        (maphash (lambda (stream-id stream)
                   (declare (ignore stream-id))
                   (incf (h2-stream-send-window stream) delta))
                 (h2-conn-streams conn))))
    ;; A larger window may let pending bodies move.
    (%flush-request-bodies conn)
    ;; A new SETTINGS_MAX_CONCURRENT_STREAMS may allow queued requests to go.
    (%h2-dispatch-pending conn)))

(defun %process-frames (conn)
  (let ((buf (h2-conn-buf conn)))
    (let ((pos 0) (len (length buf)))
      (loop while (< pos len)
            do (let ((hdr (balkort.h2:decode-frame-header buf pos)))
                 (when (null hdr) (return))
                 (let* ((flen (getf hdr :length))
                        (frame-end (+ pos 9 flen)))
                   (when (> frame-end len) (return))
                   (let ((payload (subseq buf (+ pos 9) frame-end))
                         (stream-id (getf hdr :stream-id))
                         (ftype (getf hdr :type))
                         (flags (getf hdr :flags))
                         (assumed-settings nil))
                     (when (and (not (h2-conn-peer-settings-received conn))
                                (/= ftype 4))
                       ;; A server that skipped its opening SETTINGS still has
                       ;; to make progress: treat the absence as no limit.
                       (setf (h2-conn-peer-settings-received conn) t
                             assumed-settings t))
                     (cond
                       ;; SETTINGS: apply the peer's send-side limits, then ACK.
                       ((= ftype 4)
                        (unless (logtest flags 1)
                          (%apply-remote-settings conn payload)
                          (handler-case
                              (%send-frame
                               conn (balkort.h2:make-frame
                                     balkort.h2:+frame-settings+ 0 #() 1))
                            (error () nil))))
                       ;; PING: answer with an ACK carrying the same bytes.
                       ((= ftype 6)
                        (unless (logtest flags 1)
                          (handler-case
                              (%send-frame
                               conn (balkort.h2:make-frame
                                     balkort.h2:+frame-ping+ 0 payload 1))
                            (error () nil))))
                       ;; WINDOW_UPDATE: grow the send window and resume bodies.
                       ((= ftype 8)
                        (when (>= (length payload) 4)
                          (let ((increment
                                  (logand (logior (ash (aref payload 0) 24)
                                                  (ash (aref payload 1) 16)
                                                  (ash (aref payload 2) 8)
                                                  (aref payload 3))
                                          #x7FFFFFFF)))
                            (when (plusp increment)
                              (if (zerop stream-id)
                                  (let ((conn-state (h2-conn-conn-state conn)))
                                    (setf
                                     (balkort.h2stream:http2-connection-remote-window-size
                                      conn-state)
                                     (%window-add
                                      (balkort.h2stream:http2-connection-remote-window-size
                                       conn-state)
                                      increment)))
                                  (let ((stream (gethash stream-id
                                                         (h2-conn-streams conn))))
                                    (when stream
                                      (setf (h2-stream-send-window stream)
                                            (%window-add
                                             (h2-stream-send-window stream)
                                             increment)))))
                              (%flush-request-bodies conn)))))
                       ;; GOAWAY (RFC 9113 6.8): retire the connection from the
                       ;; pool, keep streams <= last-stream-id waiting for their
                       ;; answers, and reissue higher streams on a new connection.
                       ((= ftype 7)
                        (let ((last-stream-id
                                (if (>= (length payload) 4)
                                    (logand (%payload-u32 payload 0) #x7FFFFFFF)
                                    0))
                              (error-code
                                (if (>= (length payload) 8)
                                    (%payload-u32 payload 4)
                                    0)))
                          (%h2-handle-goaway
                           conn last-stream-id error-code
                           (%h2-debug-text payload 8))))
                       ((= ftype 3)
                        (let ((stream (gethash stream-id (h2-conn-streams conn))))
                          (when stream
                            (when (h2-stream-timer stream)
                              (ignore-errors
                                (cl-pnet:timer-stop (h2-stream-timer stream))))
                            (let ((reason
                                    (make-condition
                                     'simple-error
                                     :format-control "stream reset by the server (~A)"
                                     :format-arguments
                                     (list (%h2-error-code-name
                                            (%payload-u32 payload 0))))))
                              (if (h2-stream-tunnel stream)
                                  (progn
                                    (%h2-tunnel-notify-error
                                     (h2-stream-tunnel stream) reason)
                                    (remhash stream-id (h2-conn-streams conn))
                                    ;; A tunnel connection carries only its
                                    ;; own stream; do not pool it.
                                    (%h2-abandon-connection conn))
                                  (progn
                                    (when (not (%h2-stream-stopped-p stream))
                                      (setf (car (h2-stream-delivered stream)) t)
                                      (when (h2-stream-timer stream)
                                        (ignore-errors
                                          (cl-pnet:timer-stop (h2-stream-timer stream))))
                                      (let ((oe (h2-stream-on-error stream)))
                                        (when oe (funcall oe reason))))
                                    (remhash stream-id (h2-conn-streams conn))
                                    (unless (h2-conn-closed conn)
                                      (%h2-pool-put conn)
                                      (%h2-dispatch-pending conn))))))))
                       ((= ftype 1)
                        (let ((stream (gethash stream-id (h2-conn-streams conn))))
                          ;; a stream this side reset still has its block
                          ;; decoded: the HPACK table is the connection's
                          (%reset-header-block
                           conn (%frame-headers-payload payload flags))
                          (setf (h2-conn-header-stream-id conn) stream-id
                                (h2-conn-header-end-stream conn)
                                (logtest flags balkort.h2:+flag-end-stream+))
                          (when (logtest flags balkort.h2:+flag-end-headers+)
                            (if stream
                                (%process-header-block
                                 conn stream (h2-conn-header-end-stream conn))
                                (%h2-discard-header-block conn))
                            (setf (fill-pointer (h2-conn-header-block conn)) 0))))
                       ((= ftype 9)
                        (when (eql (h2-conn-header-stream-id conn) stream-id)
                          (let* ((block (h2-conn-header-block conn))
                                 (old (fill-pointer block))
                                 (count (length payload))
                                 (new (+ old count))
                                 (capacity (array-total-size block)))
                            (when (> new capacity)
                              (let ((grown (make-array
                                            (max new (* 2 (max capacity 256)))
                                            :element-type '(unsigned-byte 8)
                                            :adjustable t :fill-pointer old)))
                                (replace grown block :end2 old)
                                (setf block grown
                                      (h2-conn-header-block conn) grown)))
                            (setf (fill-pointer block) new)
                            (replace block payload :start1 old :end1 new)
                            (when (logtest flags balkort.h2:+flag-end-headers+)
                              (let ((stream (gethash stream-id
                                                     (h2-conn-streams conn))))
                                (if stream
                                    (%process-header-block
                                     conn stream (h2-conn-header-end-stream conn))
                                    (%h2-discard-header-block conn)))
                              (setf (fill-pointer block) 0)))))
                       ((= ftype 0)
                        (let ((stream (gethash stream-id (h2-conn-streams conn))))
                          (unless stream
                            (%h2-note-connection-window conn (length payload)))
                          (when stream
                            (let ((body (%frame-data-payload payload flags)))
                              (when (and (plusp (length body))
                                         (not (%h2-stream-stopped-p stream)))
                                (let ((limit (and (not (h2-stream-tunnel stream))
                                                  (h2-stream-collect-body stream)
                                                  (h2-stream-body-limit stream)))
                                      (total (+ (h2-stream-body-bytes stream)
                                                (length body))))
                                  (if (and limit (> total limit))
                                      (%h2-fail-stream
                                       conn stream
                                       (%h2-body-limit-error limit))
                                      (progn
                                        (setf (h2-stream-body-bytes stream) total)
                                        (let ((on-data-cb (h2-stream-on-data stream)))
                                          (when (and on-data-cb
                                                     (not (%h2-redirect-followed-p
                                                           stream
                                                           (car (h2-stream-status stream))
                                                           (h2-stream-response-headers stream))))
                                            (funcall on-data-cb body)))
                                        ;; A tunnel's DATA is a WebSocket frame
                                        ;; stream, not a response body, and an
                                        ;; uncollected body is the caller's.
                                        (unless (or (h2-stream-tunnel stream)
                                                    (not (h2-stream-collect-body stream))
                                                    (%h2-stream-stopped-p stream))
                                          (%h2-append-response-body stream body))))))
                              ;; Padding counts against the receive window too.
                              (%h2-note-window conn stream-id (length payload)))
                            (when (and (logtest flags balkort.h2:+flag-end-stream+)
                                       (not (%h2-stream-stopped-p stream)))
                              (cond
                                ((h2-stream-tunnel stream)
                                 (%h2-tunnel-peer-closed stream conn))
                                (t
                                 (setf (car (h2-stream-delivered stream)) t)
                                 (when (h2-stream-timer stream)
                                   (ignore-errors
                                     (cl-pnet:timer-stop (h2-stream-timer stream))))
                                 (%stream-complete stream conn)))))))
                       (t nil))
                     (when (and assumed-settings (not (h2-conn-closed conn)))
                       (%h2-dispatch-pending conn))
                     (incf pos (+ 9 flen))))))
      ;; Drop what was consumed, or the next read decodes HPACK blocks twice.
      ;; After the loop: inside it, the first frame's compaction moved the
      ;; rest of the buffer under POS, and every read handled one frame.
      (let ((remaining (- (length buf) pos)))
        (if (zerop remaining)
            (setf (fill-pointer buf) 0)
            (progn
              (replace buf buf :start1 0 :start2 pos :end2 (length buf))
              (setf (fill-pointer buf) remaining)))))))

(defun %conn-read-data (conn data)
  (if (null data)
      (%h2-fail-connection
       conn (if (h2-conn-goaway-received-p conn)
                (%h2-goaway-reason conn)
                (make-condition 'simple-error :format-control "connection closed")))
      (let* ((buf (h2-conn-buf conn))
             (old (fill-pointer buf))
             (count (length data))
             (new (+ old count))
             (capacity (array-total-size buf)))
        (when (> new capacity)
          (let ((grown (make-array (max new (* 2 (max capacity 256)))
                                   :element-type '(unsigned-byte 8)
                                   :adjustable t :fill-pointer old)))
            (replace grown buf :end2 old)
            (setf buf grown
                  (h2-conn-buf conn) grown)))
        (setf (fill-pointer buf) new)
        (replace buf data :start1 old :end1 new)
        (%process-frames conn))))

(defparameter +connection-specific-fields+
  '("connection" "keep-alive" "proxy-connection" "transfer-encoding" "upgrade" "host")
  "Fields an HTTP/2 or HTTP/3 request must not carry (RFC 9113 8.2.2, RFC
9114 4.2): the connection is the protocol's own, and Host is :authority.")

(defun request-fields (headers)
  "HEADERS - (name . value) or (name value) - as the (name value) fields of
an HTTP/2 or HTTP/3 request: names in lowercase, the connection-specific
ones left out, TE only as \"trailers\". A field name with an uppercase
letter makes the request malformed (RFC 9113 8.2.1): a strict server
resets the stream with PROTOCOL_ERROR - every request of a client that
sent \"Content-Type\" failed against Cloudflare-fronted providers."
  (loop for h in headers
        for name = (string-downcase (string (car h)))
        for value = (if (consp (cdr h)) (second h) (cdr h))
        unless (or (member name +connection-specific-fields+ :test #'string=)
                   (and (string= name "te")
                        (not (string-equal (string-trim " " value) "trailers"))))
          collect (list name value)))

(defun %send-request-head (conn stream)
  "Queue STREAM's HEADERS and remember its body for flow-controlled sending."
  (let* ((conn-state (h2-conn-conn-state conn))
         (method (h2-stream-method stream))
         (path (h2-stream-path stream))
         (host (h2-stream-host stream))
         (port (h2-stream-port stream))
         (use-tls (h2-stream-use-tls stream))
         (cookie-str (h2-stream-cookie-str stream))
         (body-octets (%request-body-octets stream))
         (has-body (plusp (length body-octets)))
         (stream-id (h2-stream-stream-id stream)))
    (let* ((req-headers
             (append (list (list ":method" method)
                           (list ":path" path)
                           (list ":scheme" (if use-tls "https" "http"))
                           (list ":authority"
                                 (%authority-string host port use-tls)))
                     (request-fields (h2-stream-headers stream))
                     (when (h2-conn-forward-proxy-url conn)
                       (balkort.http1:proxy-header-list
                        (h2-conn-forward-proxy-url conn)))
                     (when cookie-str (list (list "cookie" cookie-str)))))
           (hpack-ctx (balkort.h2stream:http2-connection-hpack-encode-context conn-state))
           (header-block (balkort.hpack:encode-headers hpack-ctx req-headers)))
      (%send-frame
       conn
       (balkort.h2:make-frame
        balkort.h2:+frame-headers+ stream-id header-block
        ;; A tunnel's stream must stay open after the request head: the
        ;; frames it carries are the WebSocket, and END_STREAM here would
        ;; half-close it before the first one.
        (if (and (not has-body)
                 (not (h2-stream-tunnel stream)))
            (logior balkort.h2:+flag-end-headers+ balkort.h2:+flag-end-stream+)
            balkort.h2:+flag-end-headers+))))
    (when has-body
      (setf (h2-stream-request-body stream) body-octets
            (h2-stream-request-body-offset stream) 0))
    has-body))

(defun %send-request (conn stream)
  "Send STREAM's HEADERS and as much of its body as the peer allows."
  (when (%send-request-head conn stream)
    (%flush-request-body conn stream)))

(defun %h2-dispatch-pending (conn)
  "Send queued, not-yet-sent request streams on CONN as peer capacity allows.
Streams are queued in stream-id order.  Before the peer's SETTINGS, only one
stream is sent (the first request still goes out with the preface, so a
server that waits for client bytes before sending SETTINGS cannot deadlock);
the rest wait for SETTINGS or for the first server frame."
  (when (and (%h2-connection-ready-p conn)
             (not (h2-conn-closed conn))
             (not (h2-conn-goaway-received-p conn)))
    (let ((pending nil))
      (maphash (lambda (sid stream)
                 (declare (ignore sid))
                 (when (and (not (h2-stream-request-sent stream))
                            (not (%h2-stream-stopped-p stream)))
                   (push stream pending)))
               (h2-conn-streams conn))
      (setf pending (sort pending #'< :key #'h2-stream-stream-id))
      (let ((sent-any nil))
        (dolist (stream pending)
          (when (or (h2-conn-closed conn)
                    (not (%h2-connection-capacity-p conn))
                    (%h2-stream-stopped-p stream))
            (return))
          (setf (h2-stream-request-sent stream) t)
          (handler-case
              (progn
                (%send-request-head conn stream)
                (setf sent-any t))
            (error (e)
              (setf (h2-stream-request-sent stream) nil)
              (%h2-fail-connection conn e)
              (return))))
        ;; Once every newly admitted head is out, share the connection's
        ;; send window fairly among their bodies (one DATA frame each turn).
        (when (and sent-any (not (h2-conn-closed conn)))
          (handler-case
              (%flush-request-bodies conn)
            (error (e) (%h2-fail-connection conn e))))))))

(defun %h2-send-preface (conn)
  "Send the client preface, our SETTINGS, and the connection window update.

SETTINGS carries the per-stream initial window; it does not touch the
connection window, which starts at 65,535 and needs a WINDOW_UPDATE on
stream 0. Sending all three in one write keeps the preface off the
latency path."
  (let* ((preface
           (map '(vector (unsigned-byte 8)) #'char-code
                (concatenate 'string
                             "PRI * HTTP/2.0" (string #\Return) (string #\Newline)
                             (string #\Return) (string #\Newline) "SM"
                             (string #\Return) (string #\Newline)
                             (string #\Return) (string #\Newline))))
         (settings
           (balkort.h2:encode-frame
            (balkort.h2:make-frame
             balkort.h2:+frame-settings+ 0
             (balkort.h2:encode-settings
              (balkort.h2stream:http2-connection-local-settings
               (h2-conn-conn-state conn))))))
         (increment
           (min #x7FFFFFFF
                (- balkort.h2stream:*http2-connection-window-size* 65535)))
         (window-update
           (when (plusp increment)
             (balkort.h2:encode-frame
              (balkort.h2:make-frame
               balkort.h2:+frame-window-update+ 0
               (balkort.h2:encode-window-update increment))))))
    (%h2-send-bytes
     conn
     (if window-update
         (concatenate '(vector (unsigned-byte 8))
                      preface settings window-update)
         (concatenate '(vector (unsigned-byte 8))
                      preface settings)))))

(defun %cookie-str (cookie-jar host)
  (when cookie-jar
    (let ((jc (gethash host cookie-jar)))
      (when jc
        (format nil "~:{~A=~A~^; ~}"
                (mapcar (lambda (c) (list (first c) (second c))) jc))))))

(defun http2-request-on-client (client method host port path
                                &key headers body on-response on-error on-data
                                     on-headers on-upload-progress (collect-body t)
                                     (body-limit cl-http1-codec:+default-body-limit+)
                                     timeout cookie-jar verify
                                     ca-certificates server-name
                                     (follow-redirects nil) (max-redirects 0)
                                     (retries 0) raw-response-body
                                     (handle balkort.http1:*request-handle*)
                                     close-on-sole-cancel
                                     proxy-url conn-host conn-port)
  "Send METHOD PATH to HOST:PORT over the already-open TLS CLIENT whose ALPN
negotiated h2, and return a handler (EVENT ARGUMENT) for :DATA, :ERROR and
:CLOSE. The connection is fresh; the caller owns redirects and pooling."
  (let* ((conn-state (balkort.h2stream:make-http2-connection))
         (conn-host (or conn-host host))
         (conn-port (or conn-port port))
         (pool-key (%h2-pool-key conn-host conn-port host port t verify
                                 server-name ca-certificates proxy-url))
         (conn (make-h2-conn :host conn-host :port conn-port :use-tls t
                             :tcp-conn client
                             :pool-key pool-key
                             :pool-owner (%current-thread)
                             :conn-state conn-state))
         ;; allocated, not written as 1: the connection goes to the pool
         ;; after this request, and the next one there used stream 1
         ;; again - a protocol error the server answers with GOAWAY
         (stream (make-h2-stream
                  :stream-id (%alloc-stream-id conn)
                  :send-window (balkort.h2stream:peer-initial-window-size conn-state)
                  :status (list nil)
                  :response-body (make-array 0 :element-type '(unsigned-byte 8)
                                               :adjustable t :fill-pointer 0)
                  :raw-response-body raw-response-body
                  :delivered (list nil)
                  :on-response on-response
                  :on-headers on-headers
                  :on-upload-progress on-upload-progress
                  :on-data on-data
                  :on-error on-error
                  :collect-body collect-body
                  :body-limit body-limit
                  :handle handle
                  :method method
                  :path path
                  :host host
                  :port port
                  :use-tls t
                  :cookie-str (%cookie-str cookie-jar host)
                  :cookie-jar cookie-jar
                  :url (balkort.url:url-absolute "https" host port path)
                  :body body
                  :conn conn
                  :follow-redirects follow-redirects
                  :max-redirects max-redirects
                  :retries retries
                  :headers headers
                  :timeout timeout
                  :verify (if verify t nil))))
    (setf (gethash (h2-stream-stream-id stream) (h2-conn-streams conn)) stream)
    (when timeout
      (setf (h2-stream-timer stream)
            (cl-pnet:timer-start
             timeout 0
             (lambda ()
               (unless (%h2-stream-stopped-p stream)
                 (%h2-cancel-stream conn stream
                                    :close-on-sole close-on-sole-cancel)
                 (when on-error
                   (funcall on-error
                            (make-condition 'simple-error
                                            :format-control "request timeout"))))))))
    (handler-case
        (progn
          (%h2-send-preface conn)
          (setf (h2-conn-preface-sent conn) t
                (h2-conn-connecting conn) nil)
          (%h2-pool-put conn)
          (when handle
            (let ((balkort.http1:*request-handle* handle))
              (balkort.http1:note-request-abort
               (lambda ()
                 (%h2-cancel-stream conn stream
                                    :close-on-sole close-on-sole-cancel)))))
          (%h2-dispatch-pending conn))
      (error (e)
        (%h2-abandon-connection conn)
        (when on-error (funcall on-error e))))
    (lambda (event argument)
      (case event
        (:data (%conn-read-data conn argument))
        (:error (%h2-fail-connection conn argument))
        (:close (unless (h2-conn-closed conn)
                  (%h2-fail-connection
                   conn (make-condition 'simple-error
                                        :format-control "connection closed"))))))))

(defun http2-request (method url &key headers body on-response on-error
                                   timeout cookie-jar (verify t) on-data proxy
                                   (keep-alive t) (tls nil)
                                   (follow-redirects t) (max-redirects 5)
                                   (retries 0) ca-certificates server-name
                                   connect-address connect-addresses resolver
                                   (handle balkort.http1:*request-handle*)
                                   on-headers on-upload-progress (collect-body t)
                                   (body-limit cl-http1-codec:+default-body-limit+)
                                   raw-response-body request-state)
  "Send METHOD URL over HTTP/2, on a pooled connection when one is idle.
HANDLE (the request handle being started, by default) is what a cancel
stops: the stream is reset, the callbacks do not run. ON-UPLOAD-PROGRESS,
when given, gets (SENT TOTAL) as request body DATA frames are queued.

One timeout bounds the whole request: name resolution, connect, TLS
handshake, redirects, retries and the response."
  (let* ((existing request-state)
         (handle (or handle
                     (and existing (h2-request-state-handle existing))))
         (state (or existing
                    (make-h2-request-state
                     :on-response on-response
                     :on-error on-error
                     :handle handle
                     :owner (%current-thread))))
         (owner (or (h2-request-state-owner state) (%current-thread))))
    (unless existing
      (when (and timeout (plusp timeout))
        (setf (h2-request-state-deadline state)
              (+ (get-internal-real-time)
                 (round (* timeout internal-time-units-per-second)))
              (h2-request-state-timer state)
              (cl-pnet:timer-start timeout 0
                                   (lambda () (%h2-state-timeout state))))))
    (labels ((cancelled ()
               (or (h2-request-state-settled state)
                   (%h2-state-cancelled-p state)
                   (and handle
                        (balkort.http1:request-handle-cancelled handle))))
             (recall (&key connect-address connect-addresses retries)
               (http2-request method url
                              :headers headers :body body
                              :on-response on-response :on-error on-error
                              :timeout timeout :cookie-jar cookie-jar
                              :verify verify :on-data on-data :proxy proxy
                              :keep-alive keep-alive :tls tls
                              :follow-redirects follow-redirects
                              :max-redirects max-redirects
                              :retries retries
                              :ca-certificates ca-certificates
                              :server-name server-name
                              :connect-address connect-address
                              :connect-addresses connect-addresses
                              :resolver resolver :handle handle
                              :on-headers on-headers
                              :on-upload-progress on-upload-progress
                              :collect-body collect-body
                              :body-limit body-limit
                              :raw-response-body raw-response-body
                              :request-state state)))
      (handler-case
          (multiple-value-bind (scheme host port path)
              (balkort.url:parse-url url)
            (let* ((use-tls (or tls (string= scheme "https")))
                   (proxy-url (balkort.url:proxy-for-url url proxy))
                   (proxy-parts (when proxy-url
                                  (multiple-value-list
                                   (balkort.url:parse-url proxy-url))))
                   (conn-host (if proxy-url (nth 1 proxy-parts) host))
                   (conn-port (if proxy-url (nth 2 proxy-parts) port)))
              (cond
                ((cancelled) nil)
                ((and (null connect-address)
                      (not (burzay:numeric-address-p conn-host)))
                 (burzay:resolve-host-addresses
                  conn-host
                  (lambda (addresses)
                    (unless (cancelled)
                      (recall :connect-address (first addresses)
                              :connect-addresses (rest addresses)
                              :retries retries)))
                  (lambda (e) (%h2-state-fail state e))
                  :resolver resolver))
                (t
                 (let* ((pool-key (%h2-pool-key conn-host conn-port host port
                                                 use-tls verify server-name
                                                 ca-certificates proxy-url))
                        (found (%h2-select-connection pool-key owner))
                        (new-connection (null found))
                        (conn (or found
                                  (let ((c (make-h2-conn
                                            :host conn-host :port conn-port
                                            :use-tls use-tls
                                            :pool-key pool-key
                                            :pool-owner owner
                                            :forward-proxy-url
                                            (and proxy-url (not use-tls)
                                                 proxy-url)
                                            :conn-state
                                            (balkort.h2stream:make-http2-connection))))
                                    (setf (h2-conn-connecting c) t)
                                    (%h2-pool-put c)
                                    c)))
                        (pooled-established-p
                          (and found (%h2-connection-ready-p found)))
                        (stream nil)
                        (connected-p nil))
                   (setf stream
                         (make-h2-stream
                          :stream-id (%alloc-stream-id conn)
                          :send-window
                          (balkort.h2stream:peer-initial-window-size
                           (h2-conn-conn-state conn))
                          :status (list nil)
                          :response-body
                          (make-array 0 :element-type '(unsigned-byte 8)
                                        :adjustable t :fill-pointer 0)
                          :raw-response-body raw-response-body
                          :delivered (list nil)
                          :on-response
                          (lambda (&rest arguments)
                            (apply #'%h2-state-respond state arguments))
                          :on-headers on-headers
                          :on-upload-progress on-upload-progress
                          :collect-body collect-body
                          :body-limit body-limit
                          :on-error
                          (lambda (reason)
                            (let ((response-started
                                    (or (car (h2-stream-status stream))
                                        (h2-stream-response-headers stream))))
                              (cond
                                ((or (cancelled)
                                     response-started
                                     (not (%retryable-method-p method)))
                                 (%h2-state-fail state reason))
                                ;; A connection taken from the pool that died
                                ;; before any response byte arrived is stale:
                                ;; resend once on a fresh connection, as
                                ;; HTTP/1.1 does.
                                ((and pooled-established-p
                                      (h2-conn-closed conn))
                                 (cl-pnet:timer-start
                                  0 0
                                  (lambda ()
                                    (unless (cancelled)
                                      (recall :retries retries)))))
                                ((plusp retries)
                                 (cl-pnet:timer-start
                                  1 0
                                  (lambda ()
                                    (unless (cancelled)
                                      (recall :retries (1- retries))))))
                                (t
                                 (%h2-state-fail state reason)))))
                          :on-data on-data
                          :method method
                          :path path
                          :host host
                          :port port
                          :use-tls use-tls
                          :cookie-str (%cookie-str cookie-jar host)
                          :cookie-jar cookie-jar
                          :url url
                          :body body
                          :conn conn
                          :follow-redirects follow-redirects
                          :max-redirects max-redirects
                          :retries retries
                          :headers headers
                          :timeout timeout
                          :verify (if verify t nil)
                          :proxy proxy
                          :tls tls
                          :resolver resolver
                          :request-state state
                          :ca-certificates ca-certificates
                          :server-name server-name
                          :handle handle
                          :resend
                          (lambda ()
                            (recall :connect-address connect-address
                                    :connect-addresses connect-addresses
                                    :retries retries))))
                   (setf (h2-conn-pool-key conn) pool-key
                         (h2-conn-pool-owner conn) owner
                         (h2-conn-use-tls conn) use-tls)
                   (setf (gethash (h2-stream-stream-id stream)
                                  (h2-conn-streams conn))
                         stream)
                   (labels
                       ((close-active ()
                          (%h2-close-transport conn))
                        (begin-connection ()
                          (unless (h2-conn-closed conn)
                            (handler-case
                                (progn
                                  (%h2-send-preface conn)
                                  (setf (h2-conn-preface-sent conn) t
                                        (h2-conn-connecting conn) nil)
                                  (%h2-pool-put conn)
                                  (%h2-dispatch-pending conn))
                              (error (e)
                                (%h2-fail-connection conn e)))))
                        (retry-next-address ()
                          (when (and connect-addresses (not (cancelled)))
                            (%h2-abandon-connection conn)
                            (cl-pnet:timer-start
                             0 0
                             (lambda ()
                               (unless (cancelled)
                                 (recall
                                  :connect-address (first connect-addresses)
                                  :connect-addresses (rest connect-addresses)
                                  :retries retries))))))
                        (retry-or-fail (reason)
                          (unless (h2-conn-closed conn)
                            (cond
                              ((and connect-addresses
                                    (not connected-p)
                                    (not (cancelled))
                                    (<= (hash-table-count
                                         (h2-conn-streams conn))
                                        1))
                               (retry-next-address))
                              ((and (plusp retries)
                                    (%retryable-method-p method)
                                    (not (cancelled))
                                    (not (car (h2-stream-status stream)))
                                    (not (car (h2-stream-headers-delivered
                                               stream)))
                                    (<= (hash-table-count
                                         (h2-conn-streams conn))
                                        1))
                               (%h2-abandon-connection conn)
                               (cl-pnet:timer-start
                                1 0
                                (lambda ()
                                  (unless (cancelled)
                                    (recall :retries (1- retries))))))
                              (t (%h2-fail-connection conn reason)))))
                        (on-tls-open (c alpn)
                          (%h2-clear-pending conn c)
                          (cond
                            ((h2-conn-closed conn)
                             (ignore-errors
                               (cl-pnet-tls-client:tls-client-close c)))
                            ((equal alpn "h2")
                             (setf (h2-conn-tcp-conn conn) c
                                   connected-p t)
                             (begin-connection))
                            (t
                             (%h2-fail-connection
                              conn
                              (make-condition
                               'simple-error
                               :format-control
                               "the server did not negotiate HTTP/2 (ALPN ~:[none~;~:*~S~]); use :version :auto or :1.1"
                               :format-arguments (list alpn)))
                             (ignore-errors
                               (cl-pnet-tls-client:tls-client-close c)))))
                        (tls-callbacks ()
                          (list
                           :verify-mode (if verify :peer :none)
                           :ca-certificates
                           (when verify
                             (or ca-certificates
                                 (probe-file
                                  "/etc/ssl/certs/ca-certificates.crt")
                                 (probe-file
                                  "/etc/pki/tls/certs/ca-bundle.crt")))
                           :hostname (or server-name host)
                           :alpn (list "h2")
                           :timeout (%h2-state-remaining state timeout)
                           :on-open #'on-tls-open
                           :on-data
                           (lambda (c data)
                             (declare (ignore c))
                             (%conn-read-data conn data)
                             nil)
                           :on-error
                           (lambda (c e)
                             (%h2-clear-pending conn c)
                             (setf (h2-conn-tcp-conn conn) nil)
                             (unless (h2-conn-closed conn)
                               (retry-or-fail e)))
                           :on-close
                           (lambda (c r)
                             (declare (ignore c r))
                             (unless (h2-conn-closed conn)
                               (%h2-fail-connection
                                conn
                                (if (h2-conn-goaway-received-p conn)
                                    (%h2-goaway-reason conn)
                                    (make-condition
                                     'simple-error
                                     :format-control "connection closed")))))))
                        (connect-tls-over (tcp)
                          (let ((tls nil))
                            (setf tls
                                  (apply
                                   #'cl-pnet-tls-client:make-tls-client-on-connection
                                   tcp (tls-callbacks)))
                            (unless (or (h2-conn-closed conn)
                                        (h2-conn-tcp-conn conn))
                              (%h2-set-pending conn tls t))
                            tls))
                        (connect-direct-tls ()
                          (let ((tls nil))
                            (setf tls
                                  (apply
                                   #'cl-pnet-tls-client:make-tls-client
                                   (or connect-address host) port
                                   (tls-callbacks)))
                            (unless (or (h2-conn-closed conn)
                                        (h2-conn-tcp-conn conn))
                              (%h2-set-pending conn tls t))
                            tls))
                        (connect-tcp (host-to-connect port-to-connect
                                                       on-connect on-error)
                          (let ((connecting t)
                                (pending nil))
                            (setf pending
                                  (cl-pnet:tcp-connect
                                   host-to-connect port-to-connect
                                   :on-connect
                                   (lambda (c)
                                     (setf connecting nil)
                                     (%h2-clear-pending conn pending)
                                     (funcall on-connect c))
                                   :on-error
                                   (lambda (e)
                                     (setf connecting nil)
                                     (%h2-clear-pending conn pending)
                                     (funcall on-error e))))
                            (when connecting
                              (if (h2-conn-closed conn)
                                  (when pending
                                    (ignore-errors
                                      (cl-pnet:close-connection pending)))
                                  (%h2-set-pending conn pending nil)))))
                        ;; The CONNECT-TCP calls below are deliberately not
                        ;; in tail position.  SBCL 2.6.9's assignment
                        ;; conversion otherwise removes the surrounding
                        ;; HANDLER-CASE binding before the local call,
                        ;; unbalancing the binding stack and disabling the
                        ;; handler.
                        (connect-plain (host-to-connect port-to-connect)
                          (progn
                            (connect-tcp
                             host-to-connect port-to-connect
                             (lambda (c)
                               (if (h2-conn-closed conn)
                                   (ignore-errors
                                     (cl-pnet:close-connection c))
                                   (progn
                                     (setf (h2-conn-tcp-conn conn) c
                                           connected-p t)
                                     (cl-pnet:tcp-read
                                      c
                                      (lambda (data)
                                        (%conn-read-data conn data)))
                                     (begin-connection))))
                             (lambda (e) (retry-or-fail e)))
                            nil))
                        (connect-proxy-tls ()
                          (progn
                            (connect-tcp
                             (or connect-address conn-host) conn-port
                             (lambda (c)
                               (if (h2-conn-closed conn)
                                   (ignore-errors
                                     (cl-pnet:close-connection c))
                                   (progn
                                     (%h2-set-pending conn c nil)
                                     (balkort.http1::proxy-connect-on-connection
                                      c proxy-url host port
                                      (lambda (connection)
                                        (declare (ignore connection))
                                        (if (h2-conn-closed conn)
                                            (close-active)
                                            (handler-case
                                                (connect-tls-over c)
                                              (error (e)
                                                (%h2-clear-pending conn c)
                                                (ignore-errors
                                                  (cl-pnet:close-connection c))
                                                (retry-or-fail e)))))
                                      (lambda (reason)
                                        (%h2-clear-pending conn c)
                                        (retry-or-fail reason))))))
                             (lambda (e) (retry-or-fail e)))
                            nil)))
                     (setf (h2-request-state-abort state)
                           (lambda ()
                             (setf (h2-request-state-settled state) t)
                             (%h2-state-stop-timer state)
                             (%h2-cancel-stream conn stream))
                           (h2-request-state-abandon state)
                           (lambda ()
                             ;; A timed-out request closes its connection when
                             ;; it was the only stream: a stalled peer should
                             ;; not leave a dead pooled connection behind.
                             ;; Shared connections stay for their other streams.
                             (%h2-cancel-stream conn stream
                                                :close-on-sole t)))
                     (when handle
                       (let ((balkort.http1:*request-handle* handle))
                         (balkort.http1:note-request-abort
                          (lambda ()
                            (setf (h2-request-state-settled state) t)
                            (%h2-state-stop-timer state)
                            (%h2-cancel-stream conn stream)))))
                     (cond
                       ((car (h2-stream-delivered stream)) nil)
                       ((not new-connection)
                        (when (%h2-connection-ready-p conn)
                          (%h2-dispatch-pending conn)))
                       ((and proxy-url use-tls)
                        (connect-proxy-tls))
                       (proxy-url
                        ;; Plain HTTP through a proxy: connect to the proxy
                        ;; and send the origin authority in HTTP/2 fields.
                        (connect-plain (or connect-address conn-host)
                                       conn-port))
                       (use-tls (connect-direct-tls))
                       (t (connect-plain (or connect-address host)
                                         port)))))))))
        (error (e)
          (%h2-state-fail state e))))))

(defun http2-get (url &key headers on-response on-error timeout cookie-jar (verify t) on-data proxy (follow-redirects t) (max-redirects 5) (retries 0))
  (http2-request "GET" url :headers headers :on-response on-response :on-error on-error :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :follow-redirects follow-redirects :max-redirects max-redirects :retries retries))

(defun http2-post (url &key headers body on-response on-error timeout cookie-jar (verify t) on-data proxy (follow-redirects t) (max-redirects 5) (retries 0))
  (http2-request "POST" url :headers headers :body body :on-response on-response :on-error on-error :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :follow-redirects follow-redirects :max-redirects max-redirects :retries retries))

(defun http2-head (url &key headers on-response on-error timeout cookie-jar (verify t) on-data proxy (follow-redirects t) (max-redirects 5) (retries 0))
  (http2-request "HEAD" url :headers headers :on-response on-response :on-error on-error :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :follow-redirects follow-redirects :max-redirects max-redirects :retries retries))

(defun http2-put (url &key headers body on-response on-error timeout cookie-jar (verify t) on-data proxy (follow-redirects t) (max-redirects 5) (retries 0))
  (http2-request "PUT" url :headers headers :body body :on-response on-response :on-error on-error :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :follow-redirects follow-redirects :max-redirects max-redirects :retries retries))

(defun http2-delete (url &key headers body on-response on-error timeout cookie-jar (verify t) on-data proxy (follow-redirects t) (max-redirects 5) (retries 0))
  (http2-request "DELETE" url :headers headers :body body :on-response on-response :on-error on-error :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :follow-redirects follow-redirects :max-redirects max-redirects :retries retries))


;;; ---- RFC 8441 extended CONNECT tunnels ----
;;;
;;; WebSocket over HTTP/2 is one CONNECT stream with :protocol websocket that
;;; stays open after its response head.  The frame machinery above already
;;; carries it; a tunnel only changes what the stream means: the response
;;; headers are the handshake and are handed over once, DATA is the tunnel's
;;; bytes in both directions, and END_STREAM or RST_STREAM closes it.

(defun %h2-tunnel-drop-pending (tunnel)
  "Close and forget TUNNEL's still-connecting transport, when there is one."
  (let ((transport (h2-tunnel-pending-transport tunnel))
        (tls-p (h2-tunnel-pending-tls-p tunnel)))
    (when transport
      (setf (h2-tunnel-pending-transport tunnel) nil
            (h2-tunnel-pending-tls-p tunnel) nil)
      (if tls-p
          (ignore-errors (cl-pnet-tls-client:tls-client-close transport))
          (ignore-errors (cl-pnet:close-connection transport))))))

(defun %h2-tunnel-notify-error (tunnel reason)
  "Report REASON to TUNNEL once.  Callers own the connection cleanup."
  (unless (h2-tunnel-closed tunnel)
    (setf (h2-tunnel-closed tunnel) t
          (h2-conn-closed (h2-tunnel-conn tunnel)) t)
    (%h2-tunnel-drop-pending tunnel)
    (let ((cb (h2-tunnel-on-error tunnel)))
      (when cb (funcall cb reason)))))

(defun %h2-tunnel-notify-close (tunnel reason)
  "Report a clean peer close to TUNNEL once."
  (unless (h2-tunnel-closed tunnel)
    (setf (h2-tunnel-closed tunnel) t
          (h2-conn-closed (h2-tunnel-conn tunnel)) t)
    (%h2-tunnel-drop-pending tunnel)
    (let ((cb (h2-tunnel-on-close tunnel)))
      (when cb (funcall cb reason)))))

(defun %h2-tunnel-peer-closed (stream conn)
  "The peer ended STREAM's tunnel: report the close and drop the connection."
  (%h2-tunnel-notify-close (h2-stream-tunnel stream) "tunnel closed")
  (remhash (h2-stream-stream-id stream) (h2-conn-streams conn))
  (%h2-abandon-connection conn))

(defun h2-websocket-tunnel (host port path
                            &key use-tls (verify t) ca-certificates
                              server-name connect-address headers
                              on-headers on-data on-close on-error)
  "Open an RFC 8441 extended CONNECT tunnel to HOST:PORT at PATH.

HEADERS carries the handshake fields (:protocol, sec-websocket-key and
sec-websocket-version).  ON-HEADERS is called once with (values STATUS
HEADERS) when the response head arrives; ON-DATA with the bytes of each DATA
frame; ON-CLOSE when the peer ends the stream; ON-ERROR with a condition or
string when the connection fails.  The tunnel's connection is never pooled:
it belongs to this WebSocket for its whole life."
  (let* ((conn-state (balkort.h2stream:make-http2-connection))
         (conn (make-h2-conn :host host :port port :use-tls use-tls
                             :conn-state conn-state))
         (stream (make-h2-stream
                  :stream-id (%alloc-stream-id conn)
                  :send-window (balkort.h2stream:peer-initial-window-size conn-state)
                  :status (list nil)
                  :delivered (list nil)
                  :headers-delivered (list nil)
                  :method "CONNECT"
                  :path path
                  :host host
                  :use-tls use-tls
                  :headers headers
                  :verify (if verify t nil)))
         (tunnel (make-h2-tunnel :conn conn :stream stream
                                 :on-headers on-headers :on-data on-data
                                 :on-close on-close :on-error on-error)))
    (setf (h2-stream-tunnel stream) tunnel)
    ;; The DATA dispatcher reads the stream's callback; route it to the
    ;; tunnel so its bytes reach the WebSocket parser.
    (setf (h2-stream-on-data stream)
          (lambda (bytes)
            (let ((cb (h2-tunnel-on-data tunnel)))
              (when cb (funcall cb bytes)))))
    (setf (gethash (h2-stream-stream-id stream) (h2-conn-streams conn)) stream)
    (labels ((start ()
               (%h2-send-preface conn)
               (%send-request conn stream)))
      (cond
        (use-tls
         (let ((connecting t))
           (let ((client
                   (cl-pnet-tls-client:make-tls-client
                    (or connect-address host) port
                    :verify-mode (if verify :peer :none)
                    :ca-certificates
                    (when verify
                      (or ca-certificates
                          (probe-file "/etc/ssl/certs/ca-certificates.crt")
                          (probe-file "/etc/pki/tls/certs/ca-bundle.crt")))
                    :hostname (or server-name host)
                    :alpn (list "h2")
                    :on-open (lambda (c alpn)
                               (setf connecting nil
                                     (h2-tunnel-pending-transport tunnel) nil
                                     (h2-tunnel-pending-tls-p tunnel) nil)
                               (cond
                                 ((h2-conn-closed conn)
                                  (ignore-errors (cl-pnet-tls-client:tls-client-close c)))
                                 (t
                                  (setf (h2-conn-tcp-conn conn) c)
                                  (cond
                                    ((equal alpn "h2") (start))
                                    (t
                                     (%h2-tunnel-notify-error
                                      tunnel
                                      (format nil "the server did not negotiate HTTP/2 (ALPN ~A)"
                                              alpn))
                                     (ignore-errors (cl-pnet-tls-client:tls-client-close c)))))))
                    :on-data (lambda (c data)
                               (declare (ignore c))
                               (%conn-read-data conn data)
                               nil)
                    :on-error (lambda (c e)
                                (declare (ignore c))
                                (setf connecting nil
                                      (h2-tunnel-pending-transport tunnel) nil
                                      (h2-tunnel-pending-tls-p tunnel) nil)
                                (%h2-tunnel-notify-error tunnel e))
                    :on-close (lambda (c r)
                                (declare (ignore c r))
                                (setf connecting nil
                                      (h2-tunnel-pending-transport tunnel) nil
                                      (h2-tunnel-pending-tls-p tunnel) nil)
                                (%h2-tunnel-notify-error tunnel "connection closed")))))
             (when connecting
               (setf (h2-tunnel-pending-transport tunnel) client
                     (h2-tunnel-pending-tls-p tunnel) t)))))
        (t
         (let ((connecting t))
           (let ((client
                   (cl-pnet:tcp-connect
                    (or connect-address host) port
                    :on-connect (lambda (c)
                                  (setf connecting nil
                                        (h2-tunnel-pending-transport tunnel) nil)
                                  (if (h2-conn-closed conn)
                                      (ignore-errors (cl-pnet:close-connection c))
                                      (progn
                                        (setf (h2-conn-tcp-conn conn) c)
                                        (start)
                                        (cl-pnet:tcp-read
                                         c (lambda (data) (%conn-read-data conn data))))))
                    :on-error (lambda (e)
                                (setf connecting nil
                                      (h2-tunnel-pending-transport tunnel) nil)
                                (%h2-tunnel-notify-error tunnel e)))))
             (when connecting
               (setf (h2-tunnel-pending-transport tunnel) client
                     (h2-tunnel-pending-tls-p tunnel) nil)))))))
    tunnel))

(defun h2-tunnel-send (tunnel bytes)
  "Queue BYTES on TUNNEL and write what the flow-control windows allow."
  (unless (h2-tunnel-closed tunnel)
    (let* ((conn (h2-tunnel-conn tunnel))
           (stream (h2-tunnel-stream tunnel)))
      (cond
        ((h2-conn-closed conn)
         (%h2-tunnel-notify-error tunnel "connection closed")
         nil)
        ((zerop (length bytes)) t)
        (t
         (let ((pending (h2-stream-request-body stream)))
           (setf (h2-stream-request-body stream)
                 (if pending
                     (cl-pnet:concat-octets pending bytes)
                     (progn
                       (setf (h2-stream-request-body-offset stream) 0)
                       bytes)))
           (%flush-request-body conn stream)
           t))))))

(defun h2-tunnel-buffered (tunnel)
  "Bytes queued on TUNNEL that the peer's flow-control windows have not let
us write yet: the remaining unsent tail of the stream's request body."
  (if (h2-tunnel-closed tunnel)
      0
      (let* ((stream (h2-tunnel-stream tunnel))
             (body (h2-stream-request-body stream)))
        (if body
            (max 0 (- (length body)
                      (h2-stream-request-body-offset stream)))
            0))))

(defun h2-tunnel-close (tunnel)
  "Close TUNNEL: flush what is queued, then end its stream."
  (unless (h2-tunnel-closed tunnel)
    (setf (h2-tunnel-closed tunnel) t)
    (%h2-tunnel-drop-pending tunnel)
    (let* ((conn (h2-tunnel-conn tunnel))
           (stream (h2-tunnel-stream tunnel))
           (sid (h2-stream-stream-id stream)))
      (when (and sid (h2-conn-tcp-conn conn) (not (h2-conn-closed conn)))
        (ignore-errors
          (%flush-request-body conn stream)
          (%send-frame
           conn
           (balkort.h2:make-frame
            balkort.h2:+frame-data+ sid
            (make-array 0 :element-type '(unsigned-byte 8))
            balkort.h2:+flag-end-stream+))))
      (when sid (remhash sid (h2-conn-streams conn)))
      (%h2-abandon-connection conn))))

(defun h2-tunnel-abort (tunnel reason)
  "Fail TUNNEL with REASON, resetting its stream when it can."
  (unless (h2-tunnel-closed tunnel)
    (setf (h2-tunnel-closed tunnel) t)
    (%h2-tunnel-drop-pending tunnel)
    (let* ((conn (h2-tunnel-conn tunnel))
           (stream (h2-tunnel-stream tunnel))
           (sid (h2-stream-stream-id stream)))
      (when (and sid (h2-conn-tcp-conn conn) (not (h2-conn-closed conn)))
        (ignore-errors
          (%send-frame
           conn
           (balkort.h2:make-frame
            balkort.h2:+frame-rst-stream+ sid
            (%u32-octets balkort.h2:+error-cancel+)))))
      (when sid (remhash sid (h2-conn-streams conn)))
      (%h2-abandon-connection conn)
      (let ((cb (h2-tunnel-on-error tunnel)))
        (when cb (funcall cb reason))))))
