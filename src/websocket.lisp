(in-package #:balkort.websocket)

;;; WebSocket client over HTTP/3 Extended CONNECT (RFC 9220).
;;;
;;; The QUIC transport and the HTTP/3 field section come from cl-pnet-quic;
;;; this file is only the WebSocket framing on top of the tunnel the Extended
;;; CONNECT opens. One QUIC connection serves one WebSocket: the stream is a
;;; tunnel from the 101 onwards, and its DATA frames carry WebSocket frames
;;; rather than an HTTP body.

(defparameter +websocket-magic+ "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")

(defparameter +websocket-max-payload-length+ 16777216
  "Largest accepted WebSocket payload: 16MB, the most a 24-bit length can say.")

(defun %utf8-octets (string)
  (flexi-streams:string-to-octets string :external-format :utf-8))

(defun %utf8-to-string (octets)
  (flexi-streams:octets-to-string octets :external-format :utf-8))

(defun %parse-url (url)
  "Return (values scheme host port path), PATH including any query string."
  (let* ((scheme "http")
         (rest url))
    (when (search "://" url)
      (setf scheme (subseq url 0 (search "://" url))
            rest (subseq url (+ (search "://" url) 3))))
    (let* ((slash (position #\/ rest))
           (hostport (if slash (subseq rest 0 slash) rest))
           (path (if slash (subseq rest slash) "/"))
           (colon (position #\: hostport))
           (host (if colon (subseq hostport 0 colon) hostport))
           (port (if colon (parse-integer (subseq hostport (1+ colon)))
                     (if (string= scheme "https") 443 80))))
      (values scheme host port (if (string= path "") "/" path)))))

(defun %random-key ()
  "A fresh Sec-WebSocket-Key: 16 random octets, base64 (RFC 6455 section 4.1)."
  (let ((bytes (make-array 16 :element-type '(unsigned-byte 8))))
    (dotimes (i 16 bytes)
      (setf (aref bytes i) (random 256)))
    (cl-base64:usb8-array-to-base64-string bytes)))

(defun %accept-key (key)
  "The Sec-WebSocket-Accept for KEY (RFC 6455 section 4.2.2)."
  (let* ((concat (concatenate 'string key +websocket-magic+))
         (digest (ironclad-unsafe:digest-sequence :sha1 (%utf8-octets concat))))
    (cl-base64:usb8-array-to-base64-string digest)))

(defun %frame (opcode payload)
  "A client WebSocket frame: FIN | opcode, then the masked length and payload.
Clients mask every frame they send (RFC 6455 section 5.3); the mask key is
four fresh random octets."
  (let* ((len (length payload))
         (mask-key (make-array 4 :element-type '(unsigned-byte 8)))
         (masked (make-array len :element-type '(unsigned-byte 8))))
    (dotimes (i 4)
      (setf (aref mask-key i) (random 256)))
    (dotimes (i len)
      (setf (aref masked i)
            (logxor (aref payload i) (aref mask-key (mod i 4)))))
    (let ((header
            (cond
              ((<= len 125)
               (vector (logior #x80 opcode) (logior #x80 len)))
              ((<= len 65535)
               (vector (logior #x80 opcode) (logior #x80 126)
                       (ldb (byte 8 8) len) (ldb (byte 8 0) len)))
              (t
               (let ((out (make-array 10 :element-type '(unsigned-byte 8))))
                 (setf (aref out 0) (logior #x80 opcode)
                       (aref out 1) (logior #x80 127))
                 (loop for i below 8
                       do (setf (aref out (- 9 i))
                                (ldb (byte 8 (* 8 i)) len)))
                 out)))))
      (cl-pnet:concat-octets header mask-key masked))))

(defun %parse-frame (data &optional (start 0))
  "Parse one server-to-client WebSocket frame.
Returns (values fin opcode payload new-start), or NIL when the bytes so far do
not hold a whole frame. Signals an error on a frame that violates the protocol."
  (let ((len (length data)))
    (when (< (- len start) 2)
      (return-from %parse-frame nil))
    (let* ((b0 (aref data start))
           (b1 (aref data (1+ start)))
           (fin (logtest b0 #x80))
           (opcode (logand b0 #x0F))
           (masked (logtest b1 #x80))
           (payload-len (logand b1 #x7F))
           (pos (+ start 2)))
      (when (logtest b0 #x70)
        (error "WebSocket RSV bits set without an extension"))
      (cond
        ((= payload-len 126)
         (when (< (- len pos) 2) (return-from %parse-frame nil))
         (setf payload-len (+ (ash (aref data pos) 8) (aref data (1+ pos)))
               pos (+ pos 2)))
        ((= payload-len 127)
         (when (< (- len pos) 8) (return-from %parse-frame nil))
         (setf payload-len 0)
         (loop for i below 8
               do (setf payload-len (+ (ash payload-len 8)
                                       (aref data (+ pos i)))))
         (incf pos 8)))
      (when (> payload-len +websocket-max-payload-length+)
        (error "WebSocket payload length ~D exceeds ~D" payload-len
               +websocket-max-payload-length+))
      (let ((mask-len (if masked 4 0)))
        (when (< (- len pos) (+ mask-len payload-len))
          (return-from %parse-frame nil))
        (let ((mask-key (when masked (subseq data pos (+ pos 4)))))
          (incf pos mask-len)
          (let ((payload (make-array payload-len
                                     :element-type '(unsigned-byte 8))))
            (if mask-key
                (loop for i below payload-len
                      do (setf (aref payload i)
                               (logxor (aref data (+ pos i))
                                       (aref mask-key (mod i 4)))))
                (replace payload data :start2 pos :end2 (+ pos payload-len)))
            (values fin opcode payload (+ pos payload-len))))))))

(defstruct ws
  connection
  stream-id
  h3
  buffer
  (open nil)
  (close-sent nil)
  (closed nil)
  subprotocol
  (on-open nil)
  (on-message nil)
  (on-close nil)
  (on-error nil)
  (on-ping nil)
  on-handshake
  (handshake-done nil)
  (frag-opcode nil)
  (frag-parts nil)
  (frag-size 0)
  (max-message-size (* 16 1024 1024)))

(defun %deliver-message (ws opcode payload)
  (let ((textp (= opcode #x1)))
    (when (ws-on-message ws)
      (funcall (ws-on-message ws) ws
               (if textp (%utf8-to-string payload) payload)
               :opcode opcode :textp textp))))

(defun %handle-frame (ws fin opcode payload)
  (case opcode
    ((#x1 #x2)
     (if fin
         (%deliver-message ws opcode payload)
         (progn
           (setf (ws-frag-opcode ws) opcode
                 (ws-frag-parts ws) (list payload)
                 (ws-frag-size ws) (length payload))
           (when (> (ws-frag-size ws) (ws-max-message-size ws))
             (error "WebSocket message too large")))))
    (#x0
     (unless (ws-frag-opcode ws)
       (error "unexpected continuation frame"))
     (push payload (ws-frag-parts ws))
     (incf (ws-frag-size ws) (length payload))
     (when (> (ws-frag-size ws) (ws-max-message-size ws))
       (error "WebSocket message too large"))
     (when fin
       (let* ((parts (nreverse (ws-frag-parts ws)))
              (total (ws-frag-size ws))
              (out (make-array total :element-type '(unsigned-byte 8)))
              (fop (ws-frag-opcode ws))
              (pos 0))
         (dolist (p parts)
           (replace out p :start1 pos)
           (incf pos (length p)))
         (setf (ws-frag-opcode ws) nil
               (ws-frag-parts ws) nil
               (ws-frag-size ws) 0)
         (%deliver-message ws fop out))))
    (#x9
     (if (ws-on-ping ws)
         (funcall (ws-on-ping ws) ws payload)
         ;; A client answers a ping with a pong carrying the same payload
         ;; (RFC 6455 section 5.5.3).
         (ignore-errors
           (cl-pnet-quic:h3-ws-send-data (ws-h3 ws) (ws-stream-id ws)
                                         (%frame #xA payload)))))
    (#xA nil)
    (#x8
     (setf (ws-closed ws) t)
     (let ((code (when (>= (length payload) 2)
                   (+ (ash (aref payload 0) 8) (aref payload 1))))
           (reason (when (>= (length payload) 3)
                     (%utf8-to-string (subseq payload 2)))))
       (when (ws-on-close ws)
         (funcall (ws-on-close ws) ws code reason))))
    (otherwise (error "unknown WebSocket opcode ~D" opcode))))

(defun %buffer-append (buf data)
  (loop for b across data do (vector-push-extend b buf)))

(defun %handle-data (ws data)
  "Feed one DATA frame payload of the tunnel to the WebSocket parser."
  (unless (ws-closed ws)
    (%buffer-append (ws-buffer ws) data)
    (handler-case
        (loop
          (multiple-value-bind (fin opcode payload consumed)
              (%parse-frame (ws-buffer ws) 0)
            (unless opcode (return))
            (%handle-frame ws fin opcode payload)
            (let* ((buf (ws-buffer ws))
                   (remaining (- (length buf) consumed)))
              (if (plusp remaining)
                  (progn
                    (replace buf buf :start1 0 :start2 consumed
                             :end2 (length buf))
                    (setf (fill-pointer buf) remaining))
                  (setf (fill-pointer buf) 0)))
            (when (ws-closed ws) (return))))
      (error (e)
        (setf (ws-closed ws) t)
        (when (ws-on-error ws)
          (ignore-errors (funcall (ws-on-error ws) ws e)))))))

(defun websocket-send-text (ws text)
  "Send TEXT as one WebSocket frame."
  (unless (ws-closed ws)
    (cl-pnet-quic:h3-ws-send-data
     (ws-h3 ws) (ws-stream-id ws)
     (%frame #x1 (%utf8-octets text)))))

(defun websocket-send-binary (ws data)
  "Send DATA as one binary WebSocket frame."
  (unless (ws-closed ws)
    (cl-pnet-quic:h3-ws-send-data
     (ws-h3 ws) (ws-stream-id ws) (%frame #x2 data))))

(defun websocket-send-ping (ws &optional payload)
  "Send a ping frame."
  (unless (ws-closed ws)
    (cl-pnet-quic:h3-ws-send-data
     (ws-h3 ws) (ws-stream-id ws)
     (%frame #x9 (or payload (%utf8-octets "ping"))))))

(defun websocket-close (ws &optional (code 1000) (reason "Normal closure"))
  "Send a close frame and end the tunnel. The socket is not marked closed
until the peer's close frame (or the stream's end) arrives, so the reply is
still processed."
  (unless (or (ws-closed ws) (ws-close-sent ws))
    (setf (ws-close-sent ws) t)
    (let* ((code-bytes (vector (ldb (byte 8 8) code) (ldb (byte 8 0) code)))
           (reason-bytes (if reason (%utf8-octets reason) #()))
           (payload (cl-pnet:concat-octets code-bytes reason-bytes)))
      (ignore-errors
        (cl-pnet-quic:h3-ws-send-data (ws-h3 ws) (ws-stream-id ws)
                                      (%frame #x8 payload)))
      (ignore-errors
        (cl-pnet-quic:h3-ws-close-stream (ws-h3 ws) (ws-stream-id ws))))))

(defun websocket-connect (url &key on-open on-message on-close on-error
                                 on-handshake on-ping subprotocol
                                 headers (timeout 10) (verify nil)
                                 server-name ca-certificates
                                 connect-address resolver
                                 (max-message-size (* 16 1024 1024)))
  "Open a WebSocket over HTTP/3 Extended CONNECT (RFC 9220) to URL.

The URL is an https:// origin; the path is the WebSocket endpoint. The request
is CONNECT with :protocol = websocket and the RFC 6455 handshake fields; a 101
with a correct Sec-WebSocket-Accept opens the tunnel, and every DATA frame on
the stream after it carries WebSocket frames.

Callbacks:
  ON-OPEN        (lambda (ws)) once the handshake succeeds
  ON-MESSAGE     (lambda (ws payload &key opcode textp)) per message; payload
                 is a string for TEXT and an octet vector for BINARY
  ON-CLOSE       (lambda (ws code reason)) when the peer closes or the stream
                 ends
  ON-ERROR       (lambda (ws condition)) on a protocol or transport error
  ON-HANDSHAKE   (lambda (ws status headers)) after the response field section
                 is decoded, before the tunnel is installed; returning NIL
                 rejects the upgrade
  ON-PING        (lambda (ws payload)) when a ping arrives; the client replies
                 with a pong automatically when this is NIL

Returns the WS handle, or NIL when the connection could not be made. The QUIC
handshake is polled on a short repeating timer, so the event loop must run."
  (multiple-value-bind (scheme host port path) (%parse-url url)
    (declare (ignore scheme))
    (when (and (null connect-address)
               (not (balkort.resolve:numeric-address-p host)))
      (return-from websocket-connect
        (balkort.resolve:resolve-host
         host
         (lambda (address)
           (websocket-connect url
                              :on-open on-open :on-message on-message
                              :on-close on-close :on-error on-error
                              :on-handshake on-handshake :on-ping on-ping
                              :subprotocol subprotocol :headers headers
                              :timeout timeout :verify verify
                              :server-name server-name
                              :ca-certificates ca-certificates
                              :connect-address address :resolver resolver
                              :max-message-size max-message-size))
         (lambda (e) (when on-error (funcall on-error nil e)))
         :resolver resolver)))
    (let ((connection (handler-case
                          (let ((conn (cl-pnet-quic:quic-client-connect
                                       (or connect-address host) port
                                       :alpn '("h3")
                                       :server-name (or server-name host))))
                            (setf (cl-pnet-quic:quic-connection-allow-untrusted conn)
                                  (not verify))
                            (when ca-certificates
                              (setf (cl-pnet-quic:quic-connection-trust-store conn)
                                    (if (listp ca-certificates)
                                        ca-certificates
                                        (list ca-certificates))))
                            conn)
                        (error () nil))))
      (if (null connection)
          (progn (when on-error (funcall on-error nil :connect-failed)) nil)
          (let* ((key (%random-key))
                 (h3 (cl-pnet-quic::h3-client-ensure-conn connection))
                 (ws (make-ws :connection connection :h3 h3
                              :buffer (make-array 0 :element-type '(unsigned-byte 8)
                                                  :fill-pointer 0 :adjustable t)
                              :on-open on-open :on-message on-message
                              :on-close on-close :on-error on-error
                              :on-ping on-ping :subprotocol subprotocol
                              :max-message-size max-message-size))
                 (poll-timer nil)
                 (timeout-timer nil)
                 (sent nil)
                 (finished nil))
            (labels ((stop-timers ()
                     (when poll-timer (ignore-errors (cl-pnet:timer-stop poll-timer)))
                     (when timeout-timer (ignore-errors (cl-pnet:timer-stop timeout-timer))))
                   (fail (reason)
                     (unless finished
                       (setf finished t)
                       (stop-timers)
                       (ignore-errors (cl-pnet-quic:quic-client-close connection))
                       (when on-error (funcall on-error ws reason))))
                   (send-request ()
                     (setf sent t)
                     (let ((sid (cl-pnet-quic:h3-client-ws-request
                                 connection "CONNECT" path
                                 :headers
                                 (append
                                  ;; RFC 9114 4.4 / RFC 9220 3: Extended
                                  ;; CONNECT carries :protocol alongside the
                                  ;; ordinary pseudo-header fields.
                                  (list (cons ":protocol" "websocket")
                                        (cons "sec-websocket-key" key)
                                        (cons "sec-websocket-version" "13"))
                                  (when subprotocol
                                    (list (cons "sec-websocket-protocol"
                                                subprotocol)))
                                  (or headers '()))
                                 :callback
                                 (lambda (sid status response-headers
                                          &optional body)
                                   (declare (ignore body))
                                   ;; RFC 6455 section 4.1: the accept must be
                                   ;; the SHA-1 of our key plus the magic.
                                   (let* ((accept (cdr (assoc "sec-websocket-accept"
                                                              response-headers
                                                              :test #'string-equal)))
                                          (expected (%accept-key key))
                                          ;; RFC 6455 4.1: the server answers
                                          ;; the upgrade with 101; some
                                          ;; deployments accept with 2xx.
                                          (ok (and status
                                                   (or (= status 101)
                                                       (and (>= status 200)
                                                            (< status 300)))
                                                   (stringp accept)
                                                   (string= accept expected))))
                                     (if (not ok)
                                         (progn
                                           (fail (list :handshake-rejected
                                                       status response-headers))
                                           nil)
                                         (progn
                                           (setf (ws-handshake-done ws) t
                                                 (ws-open ws) t
                                                 (ws-stream-id ws) sid)
                                           (when on-handshake
                                             (ignore-errors
                                               (funcall on-handshake ws status
                                                        response-headers)))
                                           (when on-open
                                             (ignore-errors (funcall on-open ws)))
                                           t))))
                                 :data-callback
                                 (lambda (payload) (%handle-data ws payload))
                                 :close-callback
                                 (lambda ()
                                   (unless (ws-closed ws)
                                     (setf (ws-closed ws) t)
                                     (when (ws-on-close ws)
                                       (funcall (ws-on-close ws) ws nil
                                                "stream closed")))))))
                       (unless sid
                         (fail :stream-limit))))
                   (poll ()
                     (cond (finished nil)
                           ((member (cl-pnet-quic:quic-connection-state connection)
                                    '(:1rtt :confirmed))
                            (unless sent (send-request)))
                           (t nil))))
              (setf poll-timer (cl-pnet:timer-start 0.01 0.01 #'poll))
              (when (and timeout (plusp timeout))
                (setf timeout-timer
                      (cl-pnet:timer-start timeout 0
                                            (lambda () (fail :timeout)))))
              ws))))))
