(in-package #:balkort.http3)

;;; HTTP/3 over QUIC for balkort, on a pool of shared QUIC connections.
;;;
;;; One QUIC connection carries many HTTP/3 request streams (RFC 9114). The
;;; pool is keyed by caller thread and endpoint/security settings, like the
;;; HTTP/2 pool in BALKORT.HTTP2.  A request only takes a stream ID when the
;;; QUIC handshake is complete and both the peer's cumulative MAX_STREAMS and
;;; any GOAWAY allow it; otherwise it waits in the connection's ordered
;;; pending queue.  Request bodies are written in packet-sized pieces with an
;;; explicit offset, round-robin across streams, so flow control can stall
;;; one upload without stalling another.
;;;
;;; The public HTTP3-REQUEST signature is unchanged.  Internal entry points
;;; accept REQUEST-STATE, CONNECT-ADDRESS and CONNECT-ADDRESSES so redirects,
;;; retries and GOAWAY resends share the original deadline and request handle.

(defun %headers (headers)
  "HEADERS as the (name . value) pairs QPACK reads (the value from the
CDR), with HTTP/3's rules for request fields: lowercase names, no
connection-specific fields (see BALKORT.HTTP2::REQUEST-FIELDS)."
  (mapcar (lambda (f) (cons (first f) (second f)))
          (balkort.http2::request-fields headers)))

(defun %current-thread ()
  (or balkort.http1::*pool-owner* (bt:current-thread)))

(defstruct h3-request-state
  deadline
  timer
  owner
  current-stream
  (settled nil)
  on-response
  on-error
  on-headers
  on-data
  on-upload-progress
  (abort nil)
  (abandon nil)
  handle)

(defstruct h3-pool-conn
  quic-conn
  h3
  pool-key
  pool-owner
  (closed nil)
  (ready nil)
  (connecting t)
  (goaway-received-p nil)
  (goaway-last-stream-id nil)
  (goaway-reason nil)
  (streams (make-hash-table :test 'eql))
  (pending nil)
  (streams-blocked-limit nil)
  (body-last-stream-id 0)
  (poll-timer nil)
  (handshake-timer nil))

(defstruct h3-pool-stream
  (stream-id nil)
  conn
  (h3 nil)
  (framed nil)
  (header-length 0)
  (body-total 0)
  (send-offset 0)
  (upload-reported 0)
  (request-sent nil)
  (delivered (list nil))
  on-response
  on-error
  on-headers
  on-data
  on-upload-progress
  on-request-sent
  on-response-fn
  on-error-fn
  on-headers-fn
  on-data-fn
  (collect-body t)
  body-limit
  (raw-response-body nil)
  (method "GET")
  (path "/")
  authority
  headers
  body
  (url nil)
  target-host
  port
  (follow-redirects t)
  (max-redirects 5)
  request-state
  handle
  timeout
  handshake-timeout
  verify
  server-name
  ca-certificates
  resolver
  connect-address
  connect-addresses
  pooled-established-p
  (response-started nil)
  (redirect-p nil)
  timer
  resend)

(defparameter *h3-pools*
  (cl-cht:make-cht :test 'eq :size 16 :mode :auto)
  "Caller thread -> that thread's live QUIC/H3 connections, idle and active.")

(defun %h3-pool-for (owner)
  (or (cl-cht:cht-gethash owner *h3-pools*)
      (setf (cl-cht:cht-gethash owner *h3-pools*)
            (make-hash-table :test 'equal))))

(defun %h3-pool-key (conn-host conn-port target-host target-port verify
                     server-name ca-certificates connect-address resolver)
  "Key for a shared HTTP/3 connection: the endpoint actually dialled, the
origin it speaks for, and the TLS/trust/resolution settings."
  (format nil "~A:~A|~A:~A|h3|~A|~A|~S|~S|~S"
          conn-host conn-port target-host target-port
          (if verify "verify" "insecure")
          (or server-name "")
          ca-certificates connect-address resolver))

(defun %h3-pool-put (conn)
  "Keep live CONN in its owner's pool once, whether idle or active."
  (let ((key (h3-pool-conn-pool-key conn))
        (owner (h3-pool-conn-pool-owner conn)))
    (when (and key owner
               (not (h3-pool-conn-closed conn))
               (not (h3-pool-conn-goaway-received-p conn)))
      (let* ((pool (%h3-pool-for owner))
             (lst (gethash key pool)))
        (unless (member conn lst :test #'eq)
          (setf (gethash key pool) (cons conn lst)))))))

(defun %h3-pool-remove (conn)
  (let ((key (h3-pool-conn-pool-key conn))
        (owner (h3-pool-conn-pool-owner conn)))
    (when (and key owner)
      (let ((pool (%h3-pool-for owner)))
        (setf (gethash key pool)
              (remove conn (gethash key pool) :test #'eq))))))

(defun %h3-connection-capacity-p (conn)
  "True when CONN's handshake is done, the peer's MAX_STREAMS grants another
client bidi stream, and no GOAWAY forbids it."
  (and (h3-pool-conn-ready conn)
       (not (h3-pool-conn-closed conn))
       (not (h3-pool-conn-goaway-received-p conn))
       (cl-pnet-http3:h3-client-capacity-p (h3-pool-conn-h3 conn))))

(defun %h3-select-connection (key owner)
  "Pick a live connection for KEY: one ready with capacity, else one still
connecting, else the fullest-capacity ready connection whose capacity a
queued request waits for.  NIL means the caller must open a new one."
  (let* ((pool (%h3-pool-for owner))
         (all (remove-if #'h3-pool-conn-closed (gethash key pool))))
    (or (find-if #'%h3-connection-capacity-p all)
        (find-if (lambda (conn)
                   (and (h3-pool-conn-connecting conn)
                        (not (h3-pool-conn-closed conn))))
                 all)
        (let ((best nil) (best-count nil))
          (dolist (conn all)
            (let ((n (hash-table-count (h3-pool-conn-streams conn))))
              (when (or (null best) (< n best-count))
                (setf best conn best-count n))))
          best))))

;;; ---- shared request state ----

(defun %h3-state-stop-timer (state)
  (let ((timer (h3-request-state-timer state)))
    (when timer
      (setf (h3-request-state-timer state) nil)
      (ignore-errors (cl-pnet:timer-stop timer)))))

(defun %h3-state-cancelled-p (state)
  (and (h3-request-state-handle state)
       (balkort.http1:request-handle-cancelled
        (h3-request-state-handle state))))

(defun %h3-state-clear-handle-abort (state)
  (let ((handle (h3-request-state-handle state)))
    (when handle
      (setf (balkort.http1::request-handle-abort handle) nil))))

(defun %h3-state-current-stream (state)
  "Return the one-cell current-stream slot shared by all attempts of STATE."
  (or (h3-request-state-current-stream state)
      (setf (h3-request-state-current-stream state) (list nil))))

(defun %h3-state-settle (state)
  "The request is over: stop its deadline and release its abort once."
  (unless (h3-request-state-settled state)
    (setf (h3-request-state-settled state) t)
    (%h3-state-stop-timer state)
    (%h3-state-clear-handle-abort state)
    (setf (h3-request-state-abort state) nil
          (h3-request-state-abandon state) nil)
    t))

(defun %h3-state-fail (state reason)
  (unless (or (h3-request-state-settled state)
              (%h3-state-cancelled-p state))
    (%h3-state-settle state)
    (let ((on-error (h3-request-state-on-error state)))
      (when on-error (funcall on-error reason)))))

(defun %h3-state-respond (state status headers body trailers)
  (unless (or (h3-request-state-settled state)
              (%h3-state-cancelled-p state))
    (%h3-state-settle state)
    (let ((on-response (h3-request-state-on-response state)))
      (when on-response
        (funcall on-response status headers body trailers)))))

(defun %h3-state-timeout (state)
  (unless (or (h3-request-state-settled state)
              (%h3-state-cancelled-p state))
    (let ((abandon (h3-request-state-abandon state)))
      (%h3-state-fail state :timeout)
      (when abandon (ignore-errors (funcall abandon))))))

(defun %h3-retryable-method-p (method)
  (member (string-upcase method) '("GET" "HEAD" "OPTIONS" "TRACE")
          :test #'string=))

(defun %copy-response-octets (body)
  "BODY as a fresh simple octet vector."
  (let ((out (make-array (length body) :element-type '(unsigned-byte 8))))
    (replace out body)
    out))

(defun %h3-stream-stopped-p (stream)
  "True when STREAM may run no more callbacks."
  (or (car (h3-pool-stream-delivered stream))
      (let ((handle (h3-pool-stream-handle stream)))
        (and handle
             (balkort.http1:request-handle-cancelled handle)))))

;;; ---- connection lifecycle ----

(defun %h3-stop-conn-timers (conn)
  (when (h3-pool-conn-poll-timer conn)
    (let ((timer (h3-pool-conn-poll-timer conn)))
      (setf (h3-pool-conn-poll-timer conn) nil)
      (ignore-errors (cl-pnet:timer-stop timer))))
  (when (h3-pool-conn-handshake-timer conn)
    (let ((timer (h3-pool-conn-handshake-timer conn)))
      (setf (h3-pool-conn-handshake-timer conn) nil)
      (ignore-errors (cl-pnet:timer-stop timer)))))

(defun %h3-fail-conn-streams (conn reason)
  "Detach and fail every stream on CONN with REASON, including requests
still queued for the handshake to finish."
  (let ((streams (copy-list (h3-pool-conn-pending conn))))
    (maphash (lambda (sid stream)
               (declare (ignore sid))
               (push stream streams))
             (h3-pool-conn-streams conn))
    (clrhash (h3-pool-conn-streams conn))
    (setf (h3-pool-conn-pending conn) nil)
    (dolist (stream (nreverse streams))
      (unless (car (h3-pool-stream-delivered stream))
        (when (h3-pool-stream-timer stream)
          (ignore-errors (cl-pnet:timer-stop (h3-pool-stream-timer stream))))
        (let ((sid (h3-pool-stream-stream-id stream))
              (h3 (h3-pool-stream-h3 stream)))
          (when (and sid h3)
            (ignore-errors
              (cl-pnet-http3:h3-client-forget-stream h3 sid))))
        (let ((cb (h3-pool-stream-on-error-fn stream)))
          (when cb (funcall cb reason)))))))

(defun %h3-abandon-connection (conn)
  "Drop CONN without reporting errors (for a caller that will retry, or a
GOAWAY connection whose work is done)."
  (unless (h3-pool-conn-closed conn)
    (setf (h3-pool-conn-closed conn) t
          (h3-pool-conn-connecting conn) nil)
    (%h3-stop-conn-timers conn)
    (%h3-pool-remove conn)
    (let ((qc (h3-pool-conn-quic-conn conn))
          (h3 (h3-pool-conn-h3 conn)))
      (when h3
        (maphash (lambda (sid stream)
                   (declare (ignore stream))
                   (ignore-errors
                     (cl-pnet-http3:h3-client-forget-stream h3 sid)))
                 (h3-pool-conn-streams conn)))
      (setf (h3-pool-conn-pending conn) nil)
      (clrhash (h3-pool-conn-streams conn))
      (when qc
        (ignore-errors (cl-pnet-quic:quic-client-close qc))))))

(defun %h3-fail-connection (conn reason)
  "Take CONN out of service and fail every in-flight stream on it."
  (unless (h3-pool-conn-closed conn)
    (setf (h3-pool-conn-closed conn) t
          (h3-pool-conn-connecting conn) nil)
    (%h3-stop-conn-timers conn)
    (%h3-pool-remove conn)
    (%h3-fail-conn-streams conn reason)
    (when (h3-pool-conn-quic-conn conn)
      (ignore-errors
        (cl-pnet-quic:quic-client-close (h3-pool-conn-quic-conn conn))))))

(defun %h3-finish-goaway-connection (conn)
  "Close a GOAWAY connection once its remaining processed streams finish."
  (when (and (h3-pool-conn-goaway-received-p conn)
             (not (h3-pool-conn-closed conn))
             (zerop (hash-table-count (h3-pool-conn-streams conn)))
             (null (h3-pool-conn-pending conn)))
    (%h3-abandon-connection conn))
  nil)

(defun %h3-cancel-stream (conn stream &key close-on-sole)
  "Stop STREAM for a cancelled or timed-out request: no callback of it runs,
and the server is told to stop with RESET_STREAM when the request went out.
The shared connection stays for its other streams; CLOSE-ON-SOLE drops it
when STREAM was its only work."
  (unless (car (h3-pool-stream-delivered stream))
    (setf (car (h3-pool-stream-delivered stream)) t)
    (when (h3-pool-stream-timer stream)
      (ignore-errors (cl-pnet:timer-stop (h3-pool-stream-timer stream))))
    (let ((sid (h3-pool-stream-stream-id stream))
          (h3 (h3-pool-stream-h3 stream)))
      (remhash sid (h3-pool-conn-streams conn))
      (setf (h3-pool-conn-pending conn)
            (remove stream (h3-pool-conn-pending conn) :test #'eq))
      (cond
        ((h3-pool-conn-closed conn) nil)
        ((and sid h3)
         (ignore-errors (cl-pnet-http3:h3-cancel-request h3 sid 0)))
        (t nil))
      (cond
        ((h3-pool-conn-closed conn) nil)
        ((h3-pool-conn-connecting conn)
         (when (and (zerop (hash-table-count (h3-pool-conn-streams conn)))
                    (null (h3-pool-conn-pending conn)))
           (%h3-abandon-connection conn)))
        ((h3-pool-conn-goaway-received-p conn)
         (%h3-finish-goaway-connection conn)
         (%h3-pool-dispatch conn))
        ((and close-on-sole
              (zerop (hash-table-count (h3-pool-conn-streams conn)))
              (null (h3-pool-conn-pending conn)))
         (%h3-abandon-connection conn))
        (t
         (%h3-pool-put conn)
         (%h3-pool-dispatch conn)
         (%h3-pool-flush-uploads conn))))))

(defun %h3-retire-stream (stream conn)
  "Remove a completed STREAM from CONN, keep CONN pooled, and let the next
queued request use the freed room before calling any response callback."
  (let ((sid (h3-pool-stream-stream-id stream)))
    (remhash sid (h3-pool-conn-streams conn))
    (setf (h3-pool-conn-pending conn)
          (remove stream (h3-pool-conn-pending conn) :test #'eq)))
  (unless (h3-pool-conn-closed conn)
    (if (h3-pool-conn-goaway-received-p conn)
        (%h3-finish-goaway-connection conn)
        (progn
          (%h3-pool-put conn)
          (%h3-pool-dispatch conn)
          (%h3-pool-flush-uploads conn)))))

(defun %h3-handle-goaway (conn last-stream-id)
  "Apply RFC 9114 section 7.2.6 to a GOAWAY on CONN.

CONN leaves the pool immediately.  Streams above LAST-STREAM-ID (and queued
streams that never got an ID) were not processed and are reissued on a fresh
connection regardless of method.  Streams at or below LAST-STREAM-ID may
still finish on CONN; CONN closes when the last of them completes."
  (when (h3-pool-conn-closed conn)
    (return-from %h3-handle-goaway nil))
  (let ((reason (make-condition
                 'simple-error
                 :format-control "connection closed by GOAWAY")))
    (setf (h3-pool-conn-goaway-received-p conn) t
          (h3-pool-conn-goaway-last-stream-id conn) last-stream-id
          (h3-pool-conn-goaway-reason conn) reason)
    (%h3-pool-remove conn)
    (let ((retry (copy-list (h3-pool-conn-pending conn))))
      (maphash (lambda (sid stream)
                 (when (or (> sid last-stream-id)
                           (not (h3-pool-stream-request-sent stream)))
                   (push stream retry)))
               (h3-pool-conn-streams conn))
      (setf retry (sort retry
                        (lambda (a b)
                          (< (or (h3-pool-stream-stream-id a) -1)
                             (or (h3-pool-stream-stream-id b) -1)))))
      (dolist (stream retry)
        (let ((sid (h3-pool-stream-stream-id stream))
              (h3 (h3-pool-conn-h3 conn)))
          (remhash sid (h3-pool-conn-streams conn))
          (when (and sid h3)
            (ignore-errors
              (cl-pnet-http3:h3-client-forget-stream h3 sid)))))
      (setf (h3-pool-conn-pending conn) nil)
      (%h3-finish-goaway-connection conn)
      (dolist (stream retry)
        (let ((resend (h3-pool-stream-resend stream))
              (state (h3-pool-stream-request-state stream)))
          (when (h3-pool-stream-timer stream)
            (ignore-errors
              (cl-pnet:timer-stop (h3-pool-stream-timer stream))))
          (cond
            ((and resend
                  (not (car (h3-pool-stream-delivered stream)))
                  (not (and state
                            (h3-request-state-settled state)))
                  (not (and (h3-pool-stream-handle stream)
                            (balkort.http1:request-handle-cancelled
                             (h3-pool-stream-handle stream)))))
             (setf (car (h3-pool-stream-delivered stream)) t)
             (funcall resend))
            ((not (car (h3-pool-stream-delivered stream)))
             (let ((cb (h3-pool-stream-on-error-fn stream)))
               (when cb (funcall cb reason))))))))
    nil))

;;; ---- sending ----

(defun %h3-pool-flush-uploads (conn)
  "Resume prepared request bodies fairly: one chunk per stream per round,
so a large upload cannot starve another sharing the connection."
  (when (or (h3-pool-conn-closed conn)
            (not (h3-pool-conn-ready conn)))
    (return-from %h3-pool-flush-uploads nil))
  (let ((h3 (h3-pool-conn-h3 conn))
        (streams nil))
    (maphash (lambda (sid stream)
               (declare (ignore sid))
               (when (and (not (%h3-stream-stopped-p stream))
                          (h3-pool-stream-framed stream)
                          (< (h3-pool-stream-send-offset stream)
                             (length (h3-pool-stream-framed stream))))
                 (push stream streams)))
             (h3-pool-conn-streams conn))
    (setf streams (sort streams #'< :key #'h3-pool-stream-stream-id))
    (loop
      (let ((sent nil))
        (when streams
          (let* ((last (h3-pool-conn-body-last-stream-id conn))
                 (start (or (position-if
                             (lambda (s)
                               (> (h3-pool-stream-stream-id s) last))
                             streams)
                            0))
                 (ordered (append (subseq streams start)
                                  (subseq streams 0 start))))
            (dolist (stream ordered)
              (when (and (not (%h3-stream-stopped-p stream))
                         (h3-pool-stream-framed stream)
                         (< (h3-pool-stream-send-offset stream)
                            (length (h3-pool-stream-framed stream))))
                (let* ((sid (h3-pool-stream-stream-id stream))
                       (framed (h3-pool-stream-framed stream))
                       (old (h3-pool-stream-send-offset stream))
                       (new (ignore-errors
                              (cl-pnet-http3:h3-client-send-request-chunk
                               h3 sid framed :offset old :fin t))))
                  (when (and new (> new old))
                    (setf (h3-pool-stream-send-offset stream) new
                          (h3-pool-conn-body-last-stream-id conn) sid
                          sent t)
                    (unless (h3-pool-stream-request-sent stream)
                      (setf (h3-pool-stream-request-sent stream) t)
                      (let ((cb (h3-pool-stream-on-request-sent stream)))
                        (when cb (funcall cb sid))))
                    (let ((total (h3-pool-stream-body-total stream))
                          (progress (h3-pool-stream-on-upload-progress stream)))
                      (when (and progress (plusp total))
                        (let ((done (min total
                                         (max 0 (- new (h3-pool-stream-header-length
                                                        stream))))))
                          (when (> done (h3-pool-stream-upload-reported stream))
                            (setf (h3-pool-stream-upload-reported stream) done)
                            (funcall progress done total)))))))))))
        (unless sent (return)))))
  nil)

(defun %h3-pool-register-prepared-stream (conn stream sid framed
                                          body-total header-length)
  "Attach a prepared stream to CONN, or cancel it if it settled meanwhile."
  (if (%h3-stream-stopped-p stream)
      (ignore-errors
        (cl-pnet-http3:h3-cancel-request (h3-pool-conn-h3 conn) sid 0))
      (progn
        (setf (h3-pool-stream-stream-id stream) sid
              (h3-pool-stream-h3 stream) (h3-pool-conn-h3 conn)
              (h3-pool-stream-framed stream) framed
              (h3-pool-stream-header-length stream) header-length
              (h3-pool-stream-body-total stream) body-total
              (h3-pool-stream-send-offset stream) 0
              (h3-pool-stream-upload-reported stream) 0)
        (setf (gethash sid (h3-pool-conn-streams conn)) stream)
        t)))

(defun %h3-pool-dispatch (conn)
  "Prepare and send queued requests on CONN as peer capacity allows.
No stream ID is consumed before the QUIC handshake is complete and
H3-CLIENT-CAPACITY-P grants room."
  (when (or (h3-pool-conn-closed conn)
            (not (h3-pool-conn-ready conn))
            (h3-pool-conn-goaway-received-p conn))
    (return-from %h3-pool-dispatch nil))
  (let ((h3 (h3-pool-conn-h3 conn))
        (sent-any nil))
    (loop while (and (h3-pool-conn-pending conn)
                     (cl-pnet-http3:h3-client-capacity-p h3))
          do (let* ((stream (pop (h3-pool-conn-pending conn))))
               (when (%h3-stream-stopped-p stream)
                 (return))
               (multiple-value-bind (sid framed body-total header-length)
                   (ignore-errors
                     (cl-pnet-http3:h3-client-prepare-request
                      (h3-pool-conn-quic-conn conn)
                      (h3-pool-stream-method stream)
                      (h3-pool-stream-path stream)
                      :headers (h3-pool-stream-headers stream)
                      :body (h3-pool-stream-body stream)
                      :callback (h3-pool-stream-on-response-fn stream)
                      :on-headers (h3-pool-stream-on-headers-fn stream)
                      :on-data (h3-pool-stream-on-data-fn stream)
                      :on-error (h3-pool-stream-on-error-fn stream)
                      :collect-body (h3-pool-stream-collect-body stream)
                      :body-limit (h3-pool-stream-body-limit stream)
                      :authority (h3-pool-stream-authority stream)))
                 (cond
                   ((null sid)
                    (let ((cb (h3-pool-stream-on-error-fn stream)))
                      (when cb (funcall cb :stream-limit))))
                   (t
                    (when (%h3-pool-register-prepared-stream
                           conn stream sid framed body-total header-length)
                      (setf sent-any t)))))))
    (when (and sent-any (not (h3-pool-conn-closed conn)))
      (%h3-pool-flush-uploads conn))
    ;; A peer that stopped granting stream IDs has to hear STREAMS_BLOCKED
    ;; before it will raise MAX_STREAMS (RFC 9000 19.14).  Report sparingly:
    ;; only once per limit value, and only when no active stream can finish
    ;; and free our side of the queue.
    (when (and (h3-pool-conn-pending conn)
               (not (cl-pnet-http3:h3-client-capacity-p h3))
               (zerop (hash-table-count (h3-pool-conn-streams conn)))
               (not (equal (h3-pool-conn-streams-blocked-limit conn)
                           (cl-pnet-http3:h3-client-opened-bidi-count h3))))
      (setf (h3-pool-conn-streams-blocked-limit conn)
            (cl-pnet-http3:h3-client-opened-bidi-count h3))
      (ignore-errors
        (cl-pnet-quic:quic-send-streams-blocked
         (h3-pool-conn-quic-conn conn) :bidi
         (cl-pnet-http3:h3-client-opened-bidi-count h3))))
    nil))

(defun %h3-pool-wake (conn)
  "Called from QUIC's maintenance pass (and a handshake poll timer) to make
progress on handshake completion, peer flow-control grants and MAX_STREAMS."
  (when (h3-pool-conn-closed conn)
    (return-from %h3-pool-wake nil))
  (let ((qc (h3-pool-conn-quic-conn conn)))
    (cond
      ((cl-pnet-quic:quic-connection-error qc)
       (%h3-fail-connection conn (cl-pnet-quic:quic-connection-error qc)))
      ((and (not (h3-pool-conn-ready conn))
            (member (cl-pnet-quic:quic-connection-state qc)
                    '(:1rtt :confirmed)))
       (setf (h3-pool-conn-ready conn) t
             (h3-pool-conn-connecting conn) nil)
       (when (h3-pool-conn-poll-timer conn)
         (let ((timer (h3-pool-conn-poll-timer conn)))
           (setf (h3-pool-conn-poll-timer conn) nil)
           (ignore-errors (cl-pnet:timer-stop timer))))
       (when (h3-pool-conn-handshake-timer conn)
         (let ((timer (h3-pool-conn-handshake-timer conn)))
           (setf (h3-pool-conn-handshake-timer conn) nil)
           (ignore-errors (cl-pnet:timer-stop timer))))
       (%h3-pool-put conn)
       (%h3-pool-dispatch conn))
      ((h3-pool-conn-ready conn)
       (%h3-pool-dispatch conn)
       (%h3-pool-flush-uploads conn))))
  nil)

(defun %h3-start-handshake-timer (conn timeout)
  "Bound the QUIC handshake of a still-connecting CONN. A later request
with a shorter HANDSHAKE-TIMEOUT can tighten an already running timer."
  (when (and timeout (plusp timeout)
             (not (h3-pool-conn-closed conn))
             (not (h3-pool-conn-ready conn)))
    (when (h3-pool-conn-handshake-timer conn)
      (let ((old (h3-pool-conn-handshake-timer conn)))
        (setf (h3-pool-conn-handshake-timer conn) nil)
        (ignore-errors (cl-pnet:timer-stop old))))
    (setf (h3-pool-conn-handshake-timer conn)
          (cl-pnet:timer-start
           timeout 0
           (lambda ()
             (when (and (h3-pool-conn-handshake-timer conn)
                        (not (h3-pool-conn-closed conn))
                        (not (h3-pool-conn-ready conn)))
               (let ((timer (h3-pool-conn-handshake-timer conn)))
                 (setf (h3-pool-conn-handshake-timer conn) nil)
                 (ignore-errors (cl-pnet:timer-stop timer)))
               (%h3-fail-connection conn :handshake-timeout)))))))

(defun %h3-open-pooled-connection (key owner stream handshake-timeout)
  "Open one QUIC/H3 connection for KEY and attach STREAM to it."
  (let* ((host (h3-pool-stream-target-host stream))
         (address (or (h3-pool-stream-connect-address stream) host))
         (port (h3-pool-stream-port stream))
         (server-name (or (h3-pool-stream-server-name stream)
                          (h3-pool-stream-target-host stream)))
         (verify (h3-pool-stream-verify stream))
         (trust-store (when (h3-pool-stream-ca-certificates stream)
                        (if (listp (h3-pool-stream-ca-certificates stream))
                            (h3-pool-stream-ca-certificates stream)
                            (list (h3-pool-stream-ca-certificates stream)))))
         (qc (handler-case
                 (cl-pnet-quic:quic-client-connect
                  address port
                  :alpn '("h3")
                  :server-name server-name
                  :allow-untrusted (not verify)
                  :trust-store trust-store)
               (error () nil))))
    (when (null qc)
      (%h3-stream-fail stream :connect-failed)
      (return-from %h3-open-pooled-connection nil))
    (setf (cl-pnet-quic:quic-connection-allow-untrusted qc) (not verify))
    (when trust-store
      (setf (cl-pnet-quic:quic-connection-trust-store qc) trust-store))
    (let* ((h3 (cl-pnet-http3:h3-client-ensure-conn qc))
           (conn (make-h3-pool-conn
                  :quic-conn qc :h3 h3
                  :pool-key key :pool-owner owner)))
      (setf (cl-pnet-http3:h3-connection-client-goaway-callback h3)
            (lambda (last-stream-id)
              (%h3-handle-goaway conn last-stream-id)))
      (setf (cl-pnet-quic:quic-connection-blocked-send-resume-hook qc)
            (lambda (q)
              (declare (ignore q))
              (%h3-pool-wake conn)))
      (%h3-pool-put conn)
      (setf (h3-pool-stream-conn stream) conn
            (h3-pool-stream-h3 stream) h3)
      (setf (h3-pool-conn-pending conn) (list stream))
      (setf (h3-pool-conn-poll-timer conn)
            (cl-pnet:timer-start 0.01 0.01
                                 (lambda () (%h3-pool-wake conn))))
      (%h3-start-handshake-timer conn handshake-timeout)
      (%h3-pool-wake conn)
      conn)))

;;; ---- stream callbacks ----

(defun %h3-stream-fail (stream reason)
  "Deliver a stream error once, honouring stale-pool retry before response."
  (unless (car (h3-pool-stream-delivered stream))
    (let* ((state (h3-pool-stream-request-state stream))
           (conn (h3-pool-stream-conn stream))
           (method (h3-pool-stream-method stream))
           (started (h3-pool-stream-response-started stream))
           (pooled (h3-pool-stream-pooled-established-p stream))
           (actual (if (and conn
                            (h3-pool-conn-goaway-received-p conn)
                            (not started))
                       (h3-pool-conn-goaway-reason conn)
                       reason)))
      (setf (car (h3-pool-stream-delivered stream)) t)
      (when (h3-pool-stream-timer stream)
        (ignore-errors (cl-pnet:timer-stop (h3-pool-stream-timer stream))))
      (when conn
        (remhash (h3-pool-stream-stream-id stream)
                 (h3-pool-conn-streams conn))
        (setf (h3-pool-conn-pending conn)
              (remove stream (h3-pool-conn-pending conn) :test #'eq)))
      (cond
        ((or (and state (h3-request-state-settled state))
             (and (h3-pool-stream-handle stream)
                  (balkort.http1:request-handle-cancelled
                   (h3-pool-stream-handle stream)))
             started
             (not (%h3-retryable-method-p method)))
         (%h3-state-fail state actual))
        ((and pooled conn
              (or (h3-pool-conn-closed conn)
                  (cl-pnet-quic:quic-connection-error
                   (h3-pool-conn-quic-conn conn))))
         (let ((resend (h3-pool-stream-resend stream)))
           (if resend
               (cl-pnet:timer-start 0 0
                                    (lambda ()
                                      (unless (or (and state
                                                     (h3-request-state-settled state))
                                                  (and (h3-pool-stream-handle stream)
                                                       (balkort.http1:request-handle-cancelled
                                                        (h3-pool-stream-handle stream))))
                                        (funcall resend))))
               (%h3-state-fail state actual))))
        (t (%h3-state-fail state actual))))))

(defun %h3-stream-redirect-location (stream status headers)
  (and (h3-pool-stream-follow-redirects stream)
       (integerp status)
       (plusp (h3-pool-stream-max-redirects stream))
       (member status '(301 302 303 307 308))
       (cdr (assoc "location" headers :test #'string-equal))))

(defun %h3-stream-complete (stream status headers body)
  "A response finished on STREAM: retire it before running caller callbacks
so a callback starting a new request finds this connection available."
  (let ((state (h3-pool-stream-request-state stream))
        (conn (h3-pool-stream-conn stream)))
    (setf (car (h3-pool-stream-delivered stream)) t)
    (when (h3-pool-stream-timer stream)
      (ignore-errors (cl-pnet:timer-stop (h3-pool-stream-timer stream))))
    (%h3-retire-stream stream conn)
    (let ((location (%h3-stream-redirect-location stream status headers)))
      (if location
          (handler-case
              (multiple-value-bind (next-method next-url next-headers next-body)
                  (balkort.url:next-redirect-request
                   status (h3-pool-stream-method stream)
                   (h3-pool-stream-url stream)
                   (h3-pool-stream-headers stream)
                   (h3-pool-stream-body stream)
                   location)
                (let ((balkort.http1:*request-handle*
                        (h3-pool-stream-handle stream))
                      (balkort.http1::*pool-owner*
                        (h3-request-state-owner state)))
                  (%h3-state-clear-handle-abort state)
                  (%h3-request
                   next-method next-url
                   :headers next-headers :body next-body
                   :on-response (h3-request-state-on-response state)
                   :on-error (h3-request-state-on-error state)
                   :on-headers (h3-request-state-on-headers state)
                   :on-data (h3-request-state-on-data state)
                   :on-upload-progress
                   (h3-request-state-on-upload-progress state)
                   :collect-body (h3-pool-stream-collect-body stream)
                   :body-limit (h3-pool-stream-body-limit stream)
                   :timeout (h3-pool-stream-timeout stream)
                   :verify (h3-pool-stream-verify stream)
                   :server-name (h3-pool-stream-server-name stream)
                   :ca-certificates (h3-pool-stream-ca-certificates stream)
                   :resolver (h3-pool-stream-resolver stream)
                   :handle (h3-pool-stream-handle stream)
                   :follow-redirects (h3-pool-stream-follow-redirects stream)
                   :max-redirects (1- (h3-pool-stream-max-redirects stream))
                   :handshake-timeout (h3-pool-stream-handshake-timeout stream)
                   :raw-response-body (h3-pool-stream-raw-response-body stream)
                   :request-state state)))
              (error (e)
                (%h3-state-fail state e)))
          (let* ((body-value
                   (when (h3-pool-stream-collect-body stream)
                     (if (h3-pool-stream-raw-response-body stream)
                         (%copy-response-octets (or body #()))
                         (map 'string #'code-char (or body #()))))))
            (%h3-state-respond state status headers body-value nil))))))

;;; ---- request entry point ----

(defun %h3-request (method url &key headers body on-response on-error
                                  on-headers on-data on-upload-progress
                                  on-request-sent
                                  (collect-body t)
                                  (body-limit cl-http1-codec:+default-body-limit+)
                                  (timeout 5) (verify t) server-name
                                  ca-certificates connect-address
                                  connect-addresses resolver
                                  (handle balkort.http1:*request-handle*)
                                  (follow-redirects t) (max-redirects 5)
                                  handshake-timeout raw-response-body
                                  request-state)
  "Internal pooled HTTP/3 request. REQUEST-STATE carries the deadline and
callbacks across redirects, retries and GOAWAY resends; CONNECT-ADDRESS and
CONNECT-ADDRESSES carry a resolved address across those hops."
  (let* ((handle (or handle
                     (and request-state
                          (h3-request-state-handle request-state))))
         (state (or request-state
                    (make-h3-request-state
                     :on-response on-response :on-error on-error
                     :on-headers on-headers :on-data on-data
                     :on-upload-progress on-upload-progress
                     :handle handle :owner (%current-thread))))
         (owner (or (h3-request-state-owner state) (%current-thread)))
         (current-stream (%h3-state-current-stream state)))
    (labels ((cancelled ()
               (or (h3-request-state-settled state)
                   (%h3-state-cancelled-p state)
                   (and handle
                        (balkort.http1:request-handle-cancelled handle))))
             (abort-current ()
               (let ((stream (car current-stream)))
                 (when (and stream
                            (not (car (h3-pool-stream-delivered stream)))
                            (h3-pool-stream-conn stream))
                   (%h3-cancel-stream (h3-pool-stream-conn stream) stream))))
             (recall (&key new-connect-address new-connect-addresses)
               (%h3-request
                method url
                :headers headers :body body
                :on-response on-response :on-error on-error
                :on-headers on-headers :on-data on-data
                :on-upload-progress on-upload-progress
                :on-request-sent on-request-sent
                :collect-body collect-body :body-limit body-limit
                :timeout timeout :verify verify
                :server-name server-name :ca-certificates ca-certificates
                :connect-address new-connect-address
                :connect-addresses new-connect-addresses
                :resolver resolver :handle handle
                :follow-redirects follow-redirects
                :max-redirects max-redirects
                :handshake-timeout handshake-timeout
                :raw-response-body raw-response-body
                :request-state state)))
      (unless request-state
        (when (and timeout (plusp timeout))
          (setf (h3-request-state-deadline state)
                (+ (get-internal-real-time)
                   (round (* timeout internal-time-units-per-second)))
                (h3-request-state-timer state)
                (cl-pnet:timer-start
                 timeout 0
                 (lambda () (%h3-state-timeout state))))))
      (setf (h3-request-state-abort state)
            (lambda ()
              (setf (h3-request-state-settled state) t)
              (%h3-state-stop-timer state)
              (abort-current))
            (h3-request-state-abandon state)
            (lambda ()
              (abort-current)))
      (when handle
        (let ((balkort.http1:*request-handle* handle))
          (balkort.http1:note-request-abort
           (lambda ()
             (setf (h3-request-state-settled state) t)
             (%h3-state-stop-timer state)
             (abort-current)))))
      (handler-case
          (multiple-value-bind (scheme host port path &optional userinfo)
              (balkort.url:parse-url url)
            (declare (ignore scheme userinfo))
            (cond
              ((cancelled) nil)
              ((and (null connect-address)
                    (not (burzay:numeric-address-p host)))
               (burzay:resolve-host-addresses
                host
                (lambda (addresses)
                  (unless (cancelled)
                    (recall :new-connect-address (first addresses)
                            :new-connect-addresses (rest addresses))))
                (lambda (e) (%h3-state-fail state e))
                :resolver resolver))
              (t
               (let* ((authority (balkort.url:host-header-value host port "https"))
                      (address (or connect-address host))
                      (key (%h3-pool-key address port host port verify
                                         server-name ca-certificates
                                         connect-address resolver))
                      (conn (%h3-select-connection key owner))
                      (new-connection (null conn))
                      (pooled-established-p
                        (and conn (h3-pool-conn-ready conn))))
                 (let ((stream
                         (make-h3-pool-stream
                          :method method :path path :authority authority
                          :headers (%headers headers) :body body
                          :url url
                          :collect-body collect-body :body-limit body-limit
                          :raw-response-body raw-response-body
                          :follow-redirects follow-redirects
                          :max-redirects max-redirects
                          :timeout timeout :handshake-timeout handshake-timeout
                          :verify verify
                          :server-name server-name
                          :ca-certificates ca-certificates
                          :resolver resolver
                          :connect-address connect-address
                          :connect-addresses connect-addresses
                          :target-host host :port port
                          :handle handle :request-state state
                          :pooled-established-p pooled-established-p)))
                   (when conn
                     (setf (h3-pool-stream-conn stream) conn
                           (h3-pool-stream-h3 stream) (h3-pool-conn-h3 conn)))
                   (setf (car current-stream) stream)
                   (setf (h3-pool-stream-on-request-sent stream)
                         (when on-request-sent
                           (lambda (sid) (funcall on-request-sent sid)))
                         (h3-pool-stream-on-upload-progress stream)
                         on-upload-progress)
                   (setf (h3-pool-stream-resend stream)
                         (lambda ()
                           (recall :new-connect-address connect-address
                                   :new-connect-addresses connect-addresses)))
                   (setf (h3-pool-stream-on-response-fn stream)
                         (lambda (sid status response-headers response-body)
                           (declare (ignore sid))
                           (when (not (%h3-stream-stopped-p stream))
                             (%h3-stream-complete
                              stream status response-headers response-body)))
                         (h3-pool-stream-on-error-fn stream)
                         (lambda (reason)
                           (%h3-stream-fail stream reason))
                         (h3-pool-stream-on-headers-fn stream)
                         (lambda (status response-headers)
                           (unless (%h3-stream-stopped-p stream)
                             (let ((location
                                     (%h3-stream-redirect-location
                                      stream status response-headers)))
                               (setf (h3-pool-stream-redirect-p stream)
                                     (not (null location)))
                               (unless location
                                 (setf (h3-pool-stream-response-started stream) t)
                                 (when on-headers
                                   (funcall on-headers status response-headers))
                                 (when (%h3-stream-stopped-p stream)
                                   (let ((sid (h3-pool-stream-stream-id stream))
                                         (h3 (h3-pool-stream-h3 stream)))
                                     (when (and sid h3)
                                       (ignore-errors
                                         (cl-pnet-http3:h3-cancel-request
                                          h3 sid 0)))))))))
                         (h3-pool-stream-on-data-fn stream)
                         (when on-data
                           (lambda (payload)
                             (unless (or (%h3-stream-stopped-p stream)
                                         (h3-pool-stream-redirect-p stream))
                               (funcall on-data payload)
                               (when (%h3-stream-stopped-p stream)
                                 (let ((sid (h3-pool-stream-stream-id stream))
                                       (h3 (h3-pool-stream-h3 stream)))
                                   (when (and sid h3)
                                     (ignore-errors
                                       (cl-pnet-http3:h3-cancel-request
                                        h3 sid 0)))))))))
                   (cond
                     ((cancelled) nil)
                     (new-connection
                      (%h3-open-pooled-connection key owner stream
                                                  handshake-timeout))
                     (t
                      (setf (h3-pool-conn-pending conn)
                            (append (h3-pool-conn-pending conn) (list stream)))
                      (%h3-start-handshake-timer conn handshake-timeout)
                      (%h3-pool-wake conn)))
                   t)))))
        (error (e)
          (%h3-state-fail state e))))))

(defun %h3-call-on-loop (thunk)
  "Run THUNK on this thread's event loop, keeping the caller's request handle
and pool owner.

A pooled connection belongs to the loop: QUIC's receive and maintenance passes
dispatch and flush its requests there.  A caller on another thread doing the
same work races them, and both can send one request's bytes, which the server
answers with FLOW_CONTROL_ERROR for data past the stream's final size.  When
no loop runs yet there is nothing to race, so THUNK runs here."
  (let* ((handle balkort.http1:*request-handle*)
         (owner (%current-thread))
         (task (lambda ()
                 (let ((balkort.http1:*request-handle* handle)
                       (balkort.http1::*pool-owner* owner))
                   (funcall thunk)))))
    (unless (cl-pnet:call-on-loop task)
      (funcall task))))

(defun http3-request (method url &key headers body on-response on-error
                                 on-headers on-upload-progress on-data
                                 on-request-sent
                                 (collect-body t)
                                 (body-limit cl-http1-codec:+default-body-limit+)
                                 (timeout 5) (verify t) server-name
                                 ca-certificates connect-address resolver
                                 (handle balkort.http1:*request-handle*)
                                 (follow-redirects t) (max-redirects 5)
                                 handshake-timeout raw-response-body)
  "Send an HTTP/3 request asynchronously on a pooled QUIC connection.

ON-RESPONSE is called as (STATUS HEADERS BODY TRAILERS); BODY is a latin-1
string unless RAW-RESPONSE-BODY is true, in which case it is an octet vector.
ON-HEADERS is called once with (STATUS HEADERS) when the final response head
arrives, before any ON-DATA.  ON-UPLOAD-PROGRESS, when given, is called with
(SENT TOTAL) as request body chunks are sent.  ON-DATA gets each DATA payload
as it arrives.  ON-REQUEST-SENT, when given, is called as (ON-REQUEST-SENT
STREAM-ID) once the request has been handed to QUIC; a connection failure
before that point did not deliver the request anywhere.  ON-ERROR gets a
reason. Returns T when the request was started, NIL when the request could
not be started (including a cancelled HANDLE). The event loop must be
running. HANDSHAKE-TIMEOUT, when given, bounds the QUIC handshake alone and
reports :HANDSHAKE-TIMEOUT before the request is sent if it is incomplete.

FOLLOW-REDIRECTS (default T) follows 301/302/303/307/308 responses up to
MAX-REDIRECTS hops, using the shared redirect policy of BALKORT.URL. A
followed redirect's head and body are not passed to ON-HEADERS or ON-DATA.

COLLECT-BODY NIL leaves the response body uncollected: ON-DATA receives the
body, ON-RESPONSE gets NIL, and BODY-LIMIT does not apply. BODY-LIMIT bounds
a collected response body and fails the request with a condition whose
message contains \"body exceeds\".

HANDLE (the request handle being started, by default) is what a cancel
stops: only this request's stream is reset and none of its callbacks runs.
One deadline covers name resolution, the QUIC connect/handshake, redirects
and the response."
  (let ((initial-parts nil))
    (handler-case
        (setf initial-parts (multiple-value-list (balkort.url:parse-url url)))
      (error (e)
        (when on-error (funcall on-error e))
        (return-from http3-request nil)))
    (when (and handle (balkort.http1:request-handle-cancelled handle))
      (return-from http3-request nil))
    (%h3-call-on-loop
     (lambda ()
       (%h3-request
        method url
        :headers headers :body body
        :on-response on-response :on-error on-error
        :on-headers on-headers :on-data on-data
        :on-upload-progress on-upload-progress
        :on-request-sent on-request-sent
        :collect-body collect-body :body-limit body-limit
        :timeout timeout :verify verify
        :server-name server-name :ca-certificates ca-certificates
        :connect-address connect-address :resolver resolver
        :handle handle :follow-redirects follow-redirects
        :max-redirects max-redirects
        :handshake-timeout handshake-timeout
        :raw-response-body raw-response-body)))
    t))
