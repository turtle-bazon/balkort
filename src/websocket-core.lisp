(in-package #:balkort.websocket)

;;; Protocol-agnostic WebSocket core: framing, handshake helpers, message handling.
;;; The RFC 6455 wire format itself is cl-websocket-codec; this file is the
;;; client session built on it.

(defun %utf8-octets (string)
  (cl-websocket-codec:utf8-octets string))

(defun %utf8-to-string (octets)
  (cl-websocket-codec:utf8-octets-to-string octets))

(defun %parse-url (url)
  "Return (values scheme host port path), PATH including any query string."
  (let* ((scheme "http")
         (rest url))
    (when (search "://" url)
      (setf scheme (string-downcase (subseq url 0 (search "://" url)))
            rest (subseq url (+ (search "://" url) 3))))
    (let* ((slash (position #\/ rest))
           (hostport (if slash (subseq rest 0 slash) rest))
           (path (if slash (subseq rest slash) "/"))
           (colon (position #\: hostport))
           (host (if colon (subseq hostport 0 colon) hostport))
           (port (if colon (parse-integer (subseq hostport (1+ colon)))
                     (cond
                       ((string= scheme "https") 443)
                       ((string= scheme "wss") 443)
                       ((string= scheme "ws") 80)
                       (t 80)))))
      (values scheme host port (if (string= path "") "/" path)))))

(defun %random-key ()
  "A fresh Sec-WebSocket-Key: 16 random octets, base64 (RFC 6455 section 4.1)."
  (cl-websocket-codec:random-key))

(defun %accept-key (key)
  "The Sec-WebSocket-Accept for KEY (RFC 6455 section 4.2.2)."
  (cl-websocket-codec:accept-key key))

(defun %ws-accept-response-p (key status headers)
  "T when STATUS and HEADERS complete the RFC 6455 handshake for KEY.

Shared by both multiplexed transports: RFC 8441 (HTTP/2) and RFC 9220
(HTTP/3) extended CONNECT answer with 101 or a 2xx - the servers in this
tree send 101 - and both carry the same SEC-WEBSOCKET-ACCEPT."
  (let ((accept (cdr (assoc "sec-websocket-accept" headers :test #'string-equal))))
    (and status
         (or (= status 101)
             (and (>= status 200) (< status 300)))
         (stringp accept)
         (string= accept (%accept-key key)))))

(defun %ws-upgrade-complete (ws status headers transport send-fn close-fn)
  "Install TRANSPORT/SEND-FN/CLOSE-FN and run the handshake and open callbacks.

The per-transport code differs only in what these three things are: a TCP
connection, an H2 tunnel or an H3 stream pair.  Everything after the
handshake is the same ws-conn and frame parser."
  (setf (ws-conn-handshake-done ws) t
        (ws-conn-open ws) t
        (ws-conn-transport ws) transport
        (ws-conn-send-fn ws) send-fn
        (ws-conn-close-fn ws) close-fn)
  (when (ws-conn-on-handshake ws)
    (ignore-errors (funcall (ws-conn-on-handshake ws) ws status headers)))
  (when (ws-conn-on-open ws)
    (ignore-errors (funcall (ws-conn-on-open ws) ws)))
  t)

(defun ws-frame-client (opcode payload)
  "A client WebSocket frame: FIN | opcode, masked (RFC 6455 section 5.3)."
  (cl-websocket-codec:make-frame opcode payload :mask t))

(defun ws-parse-frame (data &optional (start 0))
  "Parse one server-to-client WebSocket frame.
Returns (values fin opcode payload new-start), or NIL when incomplete.
Signals error on protocol violation."
  (multiple-value-bind (frame end)
      (cl-websocket-codec:parse-frame data start)
    (when frame
      (when (or (cl-websocket-codec:ws-frame-rsv1 frame)
                (cl-websocket-codec:ws-frame-rsv2 frame)
                (cl-websocket-codec:ws-frame-rsv3 frame))
        (error "WebSocket RSV bits set without an extension"))
      (values (cl-websocket-codec:ws-frame-fin frame)
              (cl-websocket-codec:ws-frame-opcode frame)
              (cl-websocket-codec:ws-frame-payload frame)
              end))))

(defstruct ws-conn
  transport          ; transport backend object/handle
  transport-type     ; :h1 :h2 :h3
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
  (max-message-size (* 16 1024 1024))
  send-fn            ; function to send raw bytes on tunnel
  close-fn)

;;; Compatibility aliases
(setf (fdefinition 'ws) #'make-ws-conn)
(setf (fdefinition 'make-ws) #'make-ws-conn)
(setf (fdefinition 'ws-open-p) #'ws-conn-open)
(setf (fdefinition 'ws-closed-p) #'ws-conn-closed)
(setf (fdefinition 'ws-subprotocol) #'ws-conn-subprotocol)
(setf (fdefinition 'ws-connection) #'ws-conn-transport)
(setf (fdefinition 'ws-stream-id) (lambda (x) (when (consp (ws-conn-transport x)) (cdr (ws-conn-transport x)))))
(setf (fdefinition 'ws-h3) (lambda (x) (if (consp (ws-conn-transport x)) (car (ws-conn-transport x)) (ws-conn-transport x))))

(defun %ws-buffer-append (buf data)
  (loop for b across data do (vector-push-extend b buf)))

(defun %ws-deliver-message (ws opcode payload)
  (let ((textp (= opcode #x1)))
    (when (ws-conn-on-message ws)
      (funcall (ws-conn-on-message ws) ws
               (if textp (%utf8-to-string payload) payload)
               :opcode opcode :textp textp))))

(defun %ws-handle-frame (ws fin opcode payload)
  (case opcode
    ((#x1 #x2)
     (if fin
         (%ws-deliver-message ws opcode payload)
         (progn
           (setf (ws-conn-frag-opcode ws) opcode
                 (ws-conn-frag-parts ws) (list payload)
                 (ws-conn-frag-size ws) (length payload))
           (when (> (ws-conn-frag-size ws) (ws-conn-max-message-size ws))
             (error "WebSocket message too large")))))
    (#x0
     (unless (ws-conn-frag-opcode ws)
       (error "unexpected continuation frame"))
     (push payload (ws-conn-frag-parts ws))
     (incf (ws-conn-frag-size ws) (length payload))
     (when (> (ws-conn-frag-size ws) (ws-conn-max-message-size ws))
       (error "WebSocket message too large"))
     (when fin
       (let* ((parts (nreverse (ws-conn-frag-parts ws)))
              (total (ws-conn-frag-size ws))
              (out (make-array total :element-type '(unsigned-byte 8)))
              (fop (ws-conn-frag-opcode ws))
              (pos 0))
         (dolist (p parts)
           (replace out p :start1 pos)
           (incf pos (length p)))
         (setf (ws-conn-frag-opcode ws) nil
               (ws-conn-frag-parts ws) nil
               (ws-conn-frag-size ws) 0)
         (%ws-deliver-message ws fop out))))
    (#x9
     (if (ws-conn-on-ping ws)
         (funcall (ws-conn-on-ping ws) ws payload)
         ;; Auto-reply pong with same payload
         (when (ws-conn-send-fn ws)
           (ignore-errors
             (funcall (ws-conn-send-fn ws) (ws-frame-client #xA payload))))))
    (#xA nil)
    (#x8
     (setf (ws-conn-closed ws) t)
     (let ((code (when (>= (length payload) 2)
                   (+ (ash (aref payload 0) 8) (aref payload 1))))
           (reason (when (>= (length payload) 3)
                     (%utf8-to-string (subseq payload 2)))))
       (when (ws-conn-on-close ws)
         (funcall (ws-conn-on-close ws) ws code reason))))
    (otherwise (error "unknown WebSocket opcode ~D" opcode))))

(defun ws-feed-data (ws data)
  "Feed tunnel data into the WebSocket parser.
NIL means the transport reached EOF: report 1006 once, not a parse error."
  (cond
    ((null data)
     (unless (ws-conn-closed ws)
       (setf (ws-conn-closed ws) t)
       (when (ws-conn-on-close ws)
         (ignore-errors (funcall (ws-conn-on-close ws) ws 1006 "abnormal closure")))))
    ((ws-conn-closed ws) nil)
    (t
     (%ws-buffer-append (ws-conn-buffer ws) data)
     (handler-case
         (loop
           (multiple-value-bind (fin opcode payload consumed)
               (ws-parse-frame (ws-conn-buffer ws) 0)
             (unless opcode (return))
             (%ws-handle-frame ws fin opcode payload)
             (let* ((buf (ws-conn-buffer ws))
                    (remaining (- (length buf) consumed)))
               (if (plusp remaining)
                   (progn
                     (replace buf buf :start1 0 :start2 consumed
                              :end2 (length buf))
                     (setf (fill-pointer buf) remaining))
                   (setf (fill-pointer buf) 0)))
             (when (ws-conn-closed ws) (return))))
       (error (e)
         (setf (ws-conn-closed ws) t)
         (when (ws-conn-on-error ws)
           (ignore-errors (funcall (ws-conn-on-error ws) ws e))))))))

(defun websocket-send-text (ws text)
  (unless (or (ws-conn-closed ws) (null (ws-conn-send-fn ws)))
    (funcall (ws-conn-send-fn ws) (ws-frame-client #x1 (%utf8-octets text)))))

(defun websocket-send-binary (ws data)
  (unless (or (ws-conn-closed ws) (null (ws-conn-send-fn ws)))
    (funcall (ws-conn-send-fn ws) (ws-frame-client #x2 data))))

(defun websocket-send-ping (ws &optional payload)
  (unless (or (ws-conn-closed ws) (null (ws-conn-send-fn ws)))
    (funcall (ws-conn-send-fn ws)
             (ws-frame-client #x9 (or payload (%utf8-octets "ping"))))))

(defun websocket-close (ws &optional (code 1000) (reason "Normal closure"))
  (unless (or (ws-conn-closed ws) (ws-conn-close-sent ws))
    (setf (ws-conn-close-sent ws) t)
    (let* ((code-bytes (vector (ldb (byte 8 8) code) (ldb (byte 8 0) code)))
           (reason-bytes (if reason (%utf8-octets reason) #()))
           (payload (cl-websocket-codec:concat-octets code-bytes reason-bytes)))
      (when (ws-conn-send-fn ws)
        (ignore-errors
          (funcall (ws-conn-send-fn ws) (ws-frame-client #x8 payload))))
      (when (ws-conn-close-fn ws)
        (ignore-errors (funcall (ws-conn-close-fn ws)))))))
