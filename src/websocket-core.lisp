(in-package #:balkort.websocket)

;;; Protocol-agnostic WebSocket core: framing, handshake helpers, message handling.
;;; The RFC 6455 wire format itself is cl-websocket-codec; this file is the
;;; client session built on it.

(defparameter +max-ws-response-head-size+ (* 64 1024)
  "Largest HTTP/1.1 response head accepted before the blank line, in bytes.")

(defstruct ws-attempt
  ws
  (cancel-fn nil)
  (done nil))

(defstruct ws-conn
  transport          ; transport backend object/handle
  transport-type     ; :h1 :h2 :h3
  buffer
  (open nil)
  (close-sent nil)
  (closed nil)
  subprotocol        ; server-selected subprotocol, or NIL
  offered-subprotocol ; normalized Sec-WebSocket-Protocol request value
  offered-protocols   ; offered tokens as a list of strings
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
  close-fn
  ;; Transport claim / race state
  (claimed nil)
  (cancelled nil)
  attempts
  (race-opening nil)
  last-failure
  ;; Callback/send bookkeeping
  (error-reported nil)
  (close-reported nil)
  (transport-closed nil)
  (close-received nil)
  close-timer
  (close-timeout 5)
  (buffered 0)
  buffered-fn)

(defun %ws-invalid-header-value-p (string)
  "T when STRING contains a character that must not appear in a header value:
CR, LF, NUL, other controls except horizontal tab, or DEL."
  (loop for ch across string
        for code = (char-code ch)
        thereis (or (= code 0) (= code 10) (= code 13)
                    (and (< code 32) (/= code 9))
                    (= code 127))))

(defun %ws-token-char-p (ch)
  "T when CH is an HTTP token character (RFC 9110 tchar)."
  (let ((code (char-code ch)))
    (or (and (<= (char-code #\0) code) (<= code (char-code #\9)))
        (and (<= (char-code #\A) code) (<= code (char-code #\Z)))
        (and (<= (char-code #\a) code) (<= code (char-code #\z)))
        (find ch "!#$%&'*+-.^_`|~" :test #'char=))))

(defun %ws-valid-token-p (string)
  (and (stringp string)
       (plusp (length string))
       (loop for ch across string always (%ws-token-char-p ch))))

(defun %ws-split-comma-tokens (string)
  (let ((parts nil) (start 0))
    (loop for i from 0 below (length string)
          when (char= (char string i) #\,)
            do (push (subseq string start i) parts)
               (setf start (1+ i)))
    (push (subseq string start) parts)
    (nreverse parts)))

(defun %ws-normalize-subprotocol (subprotocol)
  "Validate and normalize an offered subprotocol specification.
SUBPROTOCOL may be a string (one token or comma-separated tokens) or a list
of such strings. Returns (values TOKENS HEADER-VALUE), with both NIL when no
protocol is offered. Signals SIMPLE-ERROR on an invalid or CR/LF-bearing
token - rejection happens before anything is written onto the wire."
  (if (null subprotocol)
      (values nil nil)
      (let ((pieces
              (cond
                ((stringp subprotocol) (%ws-split-comma-tokens subprotocol))
                ((listp subprotocol)
                 (loop for item in subprotocol
                       append (if (stringp item)
                                  (%ws-split-comma-tokens item)
                                  (error 'simple-error
                                         :format-control "invalid WebSocket subprotocol ~S"
                                         :format-arguments (list item)))))
                (t
                 (error 'simple-error
                        :format-control "invalid WebSocket subprotocol ~S"
                        :format-arguments (list subprotocol))))))
        (let ((tokens
                (loop for piece in pieces
                      for token = (string-trim '(#\Space #\Tab) piece)
                      do (unless (and (plusp (length token))
                                      (not (%ws-invalid-header-value-p token))
                                      (%ws-valid-token-p token))
                           (error 'simple-error
                                  :format-control "invalid WebSocket subprotocol ~S"
                                  :format-arguments (list piece)))
                      collect token)))
          (when (null tokens)
            (error 'simple-error
                   :format-control "invalid WebSocket subprotocol ~S"
                   :format-arguments (list subprotocol)))
          (values tokens
                  (with-output-to-string (out)
                    (loop for token in tokens
                          for first = t then nil
                          do (unless first (write-string ", " out))
                             (write-string token out))))))))

(defun %ws-normalize-headers (headers)
  "Validate HEADERS as a list of (NAME . VALUE) / (NAME VALUE) pairs.
Returns a fresh alist of (downcased-name . value) strings, ready for any
transport. Signals SIMPLE-ERROR when a name/value is malformed or contains a
CR/LF (header injection)."
  (unless (or (null headers) (listp headers))
    (error 'simple-error :format-control "invalid HTTP headers ~S"
                         :format-arguments (list headers)))
  (loop for entry in headers
        for name-raw = (progn
                         (unless (consp entry)
                           (error 'simple-error
                                  :format-control "invalid HTTP header ~S"
                                  :format-arguments (list entry)))
                         (car entry))
        for name = (cond ((stringp name-raw) name-raw)
                         ((symbolp name-raw) (symbol-name name-raw))
                         (t (error 'simple-error
                                   :format-control "invalid HTTP header name ~S"
                                   :format-arguments (list name-raw))))
        for value-raw = (if (consp (cdr entry))
                            (if (and (null (cddr entry))
                                     (stringp (cadr entry)))
                                (cadr entry)
                                (if (null (cdr entry))
                                    ""
                                    (error 'simple-error
                                           :format-control "invalid HTTP header value ~S"
                                           :format-arguments (list (cdr entry)))))
                            (cdr entry))
        for value = (cond ((stringp value-raw) value-raw)
                          ((null value-raw) "")
                          ((numberp value-raw) (princ-to-string value-raw))
                          (t (error 'simple-error
                                    :format-control "invalid HTTP header value ~S"
                                    :format-arguments (list value-raw))))
        do (unless (and (plusp (length name))
                        (not (%ws-invalid-header-value-p name))
                        (%ws-valid-token-p name))
             (error 'simple-error
                    :format-control "invalid HTTP header name ~S"
                    :format-arguments (list name)))
           (when (%ws-invalid-header-value-p value)
             (error 'simple-error
                    :format-control "invalid HTTP header value ~S"
                    :format-arguments (list value)))
        collect (cons (string-downcase name) value)))

(defun %ws-new-conn (&key transport transport-type buffer
                                  on-open on-message on-close on-error
                                  on-ping on-handshake subprotocol
                                  offered-subprotocol offered-protocols
                                  (close-timeout 5)
                                  (max-message-size (* 16 1024 1024)))
  (multiple-value-bind (tokens header)
      (if (or offered-protocols offered-subprotocol (null subprotocol))
          (values offered-protocols offered-subprotocol)
          (%ws-normalize-subprotocol subprotocol))
    (make-ws-conn :transport transport
                  :transport-type transport-type
                  :buffer (or buffer
                              (make-array 0 :element-type '(unsigned-byte 8)
                                            :fill-pointer 0 :adjustable t))
                  :on-open on-open :on-message on-message
                  :on-close on-close :on-error on-error
                  :on-ping on-ping :on-handshake on-handshake
                  :subprotocol nil
                  :offered-protocols tokens
                  :offered-subprotocol header
                  :close-timeout close-timeout
                  :max-message-size max-message-size)))

(defun %utf8-octets (string)
  (cl-websocket-codec:utf8-octets string))

(defun %utf8-to-string (octets)
  (cl-websocket-codec:utf8-octets-to-string octets))

(defun %random-key ()
  "A fresh Sec-WebSocket-Key: 16 random octets, base64 (RFC 6455 section 4.1)."
  (cl-websocket-codec:random-key))

(defun %accept-key (key)
  "The Sec-WebSocket-Accept for KEY (RFC 6455 section 4.2.2)."
  (cl-websocket-codec:accept-key key))

(defun %ws-header-values (headers name)
  "All values of header NAME (case-insensitive) in HEADERS.
Entries may be (NAME . VALUE), (NAME VALUE), or (NAME . (VALUE))."
  (loop for h in headers
        when (and (consp h)
                  (string-equal (if (stringp (car h))
                                    (car h)
                                    (princ-to-string (car h)))
                                name))
          collect (let ((tail (cdr h)))
                    (cond
                      ((stringp tail) tail)
                      ((null tail) "")
                      ((and (consp tail) (stringp (car tail))) (car tail))
                      (t (princ-to-string tail))))))

(defun %ws-header-value (headers name)
  (first (%ws-header-values headers name)))

(defun %ws-header-token-present-p (headers name token)
  "T when one of the comma-separated tokens of header NAME equals TOKEN
case-insensitively."
  (loop for value in (%ws-header-values headers name)
        thereis (loop for piece in (%ws-split-comma-tokens value)
                      for part = (string-trim '(#\Space #\Tab #\Return #\Newline)
                                              piece)
                      thereis (string-equal part token))))

(defun %ws-accept-response-p (key status headers)
  "T when STATUS and HEADERS complete an RFC 8441/9220 extended CONNECT
handshake for KEY.

Shared by the multiplexed transports: HTTP/2 and HTTP/3 answer with 101 or
a 2xx and carry SEC-WEBSOCKET-ACCEPT.  HTTP/1.1 uses the stricter
%WS-H1-ACCEPT-RESPONSE-P below."
  (let ((expected (%accept-key key))
        (accepts (%ws-header-values headers "sec-websocket-accept")))
    (and status
         (or (= status 101)
             (and (>= status 200) (< status 300)))
         (consp accepts)
         (every (lambda (accept) (stringp accept)
                                     (string= accept expected))
                accepts))))

(defun %ws-h1-accept-response-p (key status headers)
  "T when an HTTP/1.1 upgrade response STATUS/HEADERS satisfies RFC 6455
section 4.1 for KEY: exact status 101, Upgrade: websocket,
Connection containing the Upgrade token, and the right Sec-WebSocket-Accept."
  (let ((expected (%accept-key key))
        (accepts (%ws-header-values headers "sec-websocket-accept")))
    (and (eql status 101)
         (%ws-header-token-present-p headers "upgrade" "websocket")
         (%ws-header-token-present-p headers "connection" "upgrade")
         (consp accepts)
         (every (lambda (accept) (stringp accept)
                                     (string= accept expected))
                accepts))))

(defun %ws-select-subprotocol (ws headers)
  "Select the server's Sec-WebSocket-Protocol value from HEADERS.
Returns (values SELECTED OK). OK is NIL when the server sent more than one
value, an empty/list token, or a token the client did not offer. An omitted
header is valid and yields (values NIL T) - the server may decline to pick."
  (let ((values (%ws-header-values headers "sec-websocket-protocol")))
    (cond
      ((null values) (values nil t))
      ((not (= (length values) 1)) (values nil nil))
      (t
       (let* ((raw (first values))
              (selected (if (stringp raw)
                            (string-trim '(#\Space #\Tab) raw)
                            nil)))
         (if (and selected
                  (plusp (length selected))
                  (not (%ws-invalid-header-value-p selected))
                  (not (find #\, selected))
                  (%ws-valid-token-p selected)
                  (member selected (ws-conn-offered-protocols ws)
                          :test #'string=))
             (values selected t)
             (values nil nil)))))))

;;; ---- attempt / claim / failure coordination ----

(defun %ws-fire-error (ws condition)
  "Report CONDITION to WS's ON-ERROR at most once."
  (unless (ws-conn-error-reported ws)
    (setf (ws-conn-error-reported ws) t)
    (when (ws-conn-on-error ws)
      (ignore-errors (funcall (ws-conn-on-error ws) ws condition)))))

(defun %ws-fire-close (ws code reason)
  "Report the WebSocket closure to WS's ON-CLOSE at most once."
  (unless (ws-conn-close-reported ws)
    (setf (ws-conn-close-reported ws) t)
    (when (ws-conn-on-close ws)
      (ignore-errors (funcall (ws-conn-on-close ws) ws code reason)))))

(defun %ws-register-attempt (ws attempt)
  (setf (ws-attempt-ws attempt) ws)
  (push attempt (ws-conn-attempts ws))
  attempt)

(defun %ws-unregister-attempt (ws attempt)
  (setf (ws-conn-attempts ws)
        (remove attempt (ws-conn-attempts ws) :test #'eq)))

(defun %ws-cancel-attempt (attempt)
  (setf (ws-attempt-done attempt) t)
  (let ((cancel (ws-attempt-cancel-fn attempt)))
    (setf (ws-attempt-cancel-fn attempt) nil)
    (when cancel
      (handler-case (funcall cancel)
        (error () nil)))))

(defun %ws-finalize-if-failed (ws)
  (unless (or (ws-conn-claimed ws)
              (ws-conn-closed ws)
              (ws-conn-cancelled ws)
              (ws-conn-race-opening ws)
              (ws-conn-attempts ws))
    (setf (ws-conn-closed ws) t)
    (let ((reason (ws-conn-last-failure ws)))
      (unless (ws-conn-error-reported ws)
        (setf (ws-conn-error-reported ws) t)
        (when (ws-conn-on-error ws)
          (ignore-errors (funcall (ws-conn-on-error ws) ws reason)))))))

(defun %ws-attempt-fail (ws attempt reason)
  "Record a pre-upgrade failure of ATTEMPT.
Resources are torn down now; the user's ON-ERROR fires only once every
attempt in a race has failed."
  (unless (or (ws-conn-claimed ws)
              (ws-conn-closed ws)
              (ws-conn-cancelled ws)
              (ws-attempt-done attempt))
    (setf (ws-attempt-done attempt) t
          (ws-conn-last-failure ws) reason)
    (%ws-unregister-attempt ws attempt)
    (let ((cancel (ws-attempt-cancel-fn attempt)))
      (setf (ws-attempt-cancel-fn attempt) nil)
      (when cancel
        (handler-case (funcall cancel)
          (error () nil))))
    (%ws-finalize-if-failed ws)))

(defun %ws-cancel-attempts (ws)
  "Cancel every still-active attempt without invoking callbacks."
  (let ((attempts (ws-conn-attempts ws)))
    (setf (ws-conn-attempts ws) nil)
    (dolist (attempt attempts)
      (%ws-cancel-attempt attempt))))

(defun %ws-stop-close-timer (ws)
  (let ((timer (ws-conn-close-timer ws)))
    (when timer
      (setf (ws-conn-close-timer ws) nil)
      (ignore-errors (cl-pnet:timer-stop timer)))))

(defun %ws-close-transport (ws)
  "Close WS's underlying transport exactly once."
  (unless (ws-conn-transport-closed ws)
    (setf (ws-conn-transport-closed ws) t
          (ws-conn-buffered ws) 0)
    (let ((close-fn (ws-conn-close-fn ws)))
      (when close-fn
        (handler-case (funcall close-fn)
          (error (e) (%ws-fire-error ws e)))))))

(defun %ws-transport-error (ws condition)
  "A post-open transport failure: report CONDITION, close the transport, and
report the connection as abnormally closed (1006) exactly once."
  (unless (or (ws-conn-closed ws) (ws-conn-cancelled ws))
    (setf (ws-conn-closed ws) t)
    (%ws-stop-close-timer ws)
    (%ws-close-transport ws)
    (%ws-fire-error ws condition)
    (%ws-fire-close ws 1006 "connection error")))

(defun %ws-upgrade-complete (ws status headers transport send-fn close-fn
                             &key attempt transport-type buffered-fn)
  "Install TRANSPORT/SEND-FN/CLOSE-FN, select the subprotocol, and claim WS.

Returns T when this attempt wins, :BAD-SUBPROTOCOL when the server selected
an invalid/unoffered protocol, or NIL when another attempt already claimed
the shared connection or it was cancelled.  Only the first successful
handshake claims WS; all losing attempts are cancelled silently."
  (when (or (ws-conn-claimed ws)
            (ws-conn-closed ws)
            (ws-conn-cancelled ws))
    (return-from %ws-upgrade-complete nil))
  (multiple-value-bind (selected ok) (%ws-select-subprotocol ws headers)
    (unless ok
      (return-from %ws-upgrade-complete :bad-subprotocol))
    (setf (ws-conn-claimed ws) t
          (ws-conn-subprotocol ws) selected
          (ws-conn-transport ws) transport
          (ws-conn-send-fn ws) send-fn
          (ws-conn-close-fn ws) close-fn
          (ws-conn-buffered-fn ws) buffered-fn
          (ws-conn-handshake-done ws) t
          (ws-conn-open ws) t)
    (when transport-type
      (setf (ws-conn-transport-type ws) transport-type))
    (when attempt
      (setf (ws-attempt-done attempt) t)
      (%ws-unregister-attempt ws attempt))
    (let ((others (remove attempt (ws-conn-attempts ws) :test #'eq)))
      (setf (ws-conn-attempts ws) nil)
      (dolist (other others)
        (%ws-cancel-attempt other)))
    (when (ws-conn-on-handshake ws)
      (ignore-errors (funcall (ws-conn-on-handshake ws) ws status headers)))
    (when (ws-conn-on-open ws)
      (ignore-errors (funcall (ws-conn-on-open ws) ws)))
    t))

(defun %ws-valid-close-code-p (code)
  "T when CODE may appear in a WebSocket close frame (RFC 6455 section 7.4)."
  (and (integerp code)
       (or (<= 1000 code 1003)
           (<= 1007 code 1011)
           (<= 3000 code 4999))))

(defun %ws-close-payload (code reason)
  "A close-frame payload: two-byte CODE plus optional UTF-8 REASON (<=123 bytes)."
  (let* ((code (or code 1000))
         (code-bytes (vector (ldb (byte 8 8) code) (ldb (byte 8 0) code)))
         (reason-bytes
           (if (and (stringp reason) (plusp (length reason)))
               (let* ((bytes (%utf8-octets reason))
                      (len (min (length bytes) 123)))
                 (loop while (and (plusp len)
                                  (not (cl-websocket-codec:valid-utf8-octets-p
                                        bytes :end len)))
                       do (decf len))
                 (if (= len (length bytes)) bytes (subseq bytes 0 len)))
               #())))
    (if (plusp (length reason-bytes))
        (cl-websocket-codec:concat-octets code-bytes reason-bytes)
        code-bytes)))

(defun %ws-send-close-frame-safe (ws code reason)
  "Send a close frame on WS if possible, without letting a send error hide the
closure being reported. Returns the send result."
  (let ((send-fn (ws-conn-send-fn ws)))
    (when send-fn
      (handler-case
          (funcall send-fn (ws-frame-client #x8 (%ws-close-payload code reason)))
        (error () nil)))))

(defun %ws-close-timeout (ws)
  (unless (ws-conn-closed ws)
    (setf (ws-conn-close-timer ws) nil
          (ws-conn-closed ws) t)
    (%ws-close-transport ws)
    (%ws-fire-close ws 1006 "close timeout")))

(defun %ws-fail-protocol (ws condition)
  "Fail WS because of a protocol violation: send a close frame with the
appropriate code, close the transport, and report the condition."
  (unless (ws-conn-closed ws)
    (let* ((protocol-error-p
             (typep condition 'cl-websocket-codec:websocket-protocol-error))
           (raw-code (and protocol-error-p
                          (cl-websocket-codec:websocket-protocol-error-code
                           condition)))
           (code (cond ((and (integerp raw-code)
                             (%ws-valid-close-code-p raw-code))
                        raw-code)
                       (protocol-error-p 1002)
                       (t 1011)))
           (message (if protocol-error-p
                        (or (cl-websocket-codec:websocket-protocol-error-message
                             condition)
                            "")
                        (princ-to-string condition))))
      (%ws-stop-close-timer ws)
      (unless (ws-conn-close-sent ws)
        (setf (ws-conn-close-sent ws) t)
        (%ws-send-close-frame-safe ws code message))
      (setf (ws-conn-closed ws) t
            (ws-conn-frag-opcode ws) nil
            (ws-conn-frag-parts ws) nil
            (ws-conn-frag-size ws) 0)
      (%ws-close-transport ws)
      (%ws-fire-error ws condition)
      (%ws-fire-close ws code message))))

(defun ws-frame-client (opcode payload)
  "A client WebSocket frame: FIN | opcode, masked (RFC 6455 section 5.3)."
  (cl-websocket-codec:make-frame opcode payload :mask t))

(defun ws-parse-frame (data &optional (start 0))
  "Parse one server-to-client WebSocket frame.
Returns (values fin opcode payload new-start), or NIL when incomplete.
Signals a WEBSOCKET-PROTOCOL-ERROR on a protocol violation."
  (multiple-value-bind (frame end)
      (cl-websocket-codec:parse-frame data start)
    (when frame
      (cl-websocket-codec:validate-frame frame :masked nil)
      (values (cl-websocket-codec:ws-frame-fin frame)
              (cl-websocket-codec:ws-frame-opcode frame)
              (cl-websocket-codec:ws-frame-payload frame)
              end))))

;;; Compatibility aliases
(setf (fdefinition 'ws) #'make-ws-conn)
(setf (fdefinition 'make-ws) #'make-ws-conn)
(setf (fdefinition 'ws-open-p) #'ws-conn-open)
(setf (fdefinition 'ws-closed-p) #'ws-conn-closed)
(setf (fdefinition 'ws-open) #'ws-conn-open)
(setf (fdefinition 'ws-closed) #'ws-conn-closed)
(setf (fdefinition 'ws-subprotocol) #'ws-conn-subprotocol)
(setf (fdefinition 'ws-connection) #'ws-conn-transport)
(setf (fdefinition 'ws-stream-id) (lambda (x) (when (consp (ws-conn-transport x)) (cdr (ws-conn-transport x)))))
(setf (fdefinition 'ws-h3) (lambda (x) (if (consp (ws-conn-transport x)) (car (ws-conn-transport x)) (ws-conn-transport x))))

(defun %ws-buffer-append (ws data)
  "Append DATA to WS's receive buffer in one copy, growing it geometrically."
  (let* ((buffer (ws-conn-buffer ws))
         (old (fill-pointer buffer))
         (count (length data))
         (new (+ old count))
         (capacity (array-total-size buffer)))
    (when (> new capacity)
      (let ((grown (make-array (max new (* 2 (max capacity 256)))
                               :element-type '(unsigned-byte 8)
                               :adjustable t :fill-pointer old)))
        (replace grown buffer :end2 old)
        (setf buffer grown
              (ws-conn-buffer ws) grown)))
    (setf (fill-pointer buffer) new)
    (replace buffer data :start1 old :end1 new :start2 0 :end2 count)
    buffer))

(defun %ws-deliver-message (ws opcode payload)
  (let ((textp (= opcode #x1)))
    (when (ws-conn-on-message ws)
      (funcall (ws-conn-on-message ws) ws
               (if textp (%utf8-to-string payload) payload)
               :opcode opcode :textp textp))))

(defun %ws-protocol-error (code message)
  (error 'cl-websocket-codec:websocket-protocol-error
         :code code :message message))

(defun %ws-handle-frame (ws fin opcode payload)
  (case opcode
    ((#x1 #x2)
     (when (ws-conn-frag-opcode ws)
       (%ws-protocol-error 1002 "expected continuation frame"))
     (let ((textp (= opcode #x1)))
       (if fin
           (progn
             ;; Limit the message size before decoding text so an oversized
             ;; frame always fails with 1009, never 1007/1000 for its payload.
             (when (> (length payload) (ws-conn-max-message-size ws))
               (%ws-protocol-error 1009 "message too large"))
             (when (and textp
                        (not (cl-websocket-codec:valid-utf8-octets-p payload)))
               (%ws-protocol-error 1007 "invalid UTF-8"))
             (%ws-deliver-message ws opcode payload))
           (progn
             (setf (ws-conn-frag-opcode ws) opcode
                   (ws-conn-frag-parts ws) (list payload)
                   (ws-conn-frag-size ws) (length payload))
             (when (> (ws-conn-frag-size ws) (ws-conn-max-message-size ws))
               (%ws-protocol-error 1009 "message too large"))))))
    (#x0
     (unless (ws-conn-frag-opcode ws)
       (%ws-protocol-error 1002 "unexpected continuation frame"))
     (push payload (ws-conn-frag-parts ws))
     (incf (ws-conn-frag-size ws) (length payload))
     (when (> (ws-conn-frag-size ws) (ws-conn-max-message-size ws))
       (%ws-protocol-error 1009 "message too large"))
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
         (when (and (= fop #x1)
                    (not (cl-websocket-codec:valid-utf8-octets-p out)))
           (%ws-protocol-error 1007 "invalid UTF-8"))
         (%ws-deliver-message ws fop out))))
    (#x9
     (if (ws-conn-on-ping ws)
         (funcall (ws-conn-on-ping ws) ws payload)
         ;; Auto-reply pong with the same payload.
         (when (ws-conn-send-fn ws)
           (handler-case
               (funcall (ws-conn-send-fn ws) (ws-frame-client #xA payload))
             (error (e) (%ws-fire-error ws e))))))
    (#xA nil)
    (#x8
     (setf (ws-conn-close-received ws) t)
     (let* ((code (or (cl-websocket-codec:close-code payload) 1000))
            (reason (or (cl-websocket-codec:close-reason payload) "")))
       (unless (ws-conn-close-sent ws)
         (setf (ws-conn-close-sent ws) t)
         (%ws-send-close-frame-safe ws code ""))
       (%ws-stop-close-timer ws)
       (setf (ws-conn-closed ws) t)
       (%ws-close-transport ws)
       (%ws-fire-close ws code reason)))
    (otherwise
     (%ws-protocol-error 1002 (format nil "unknown WebSocket opcode ~D" opcode)))))

(defun ws-feed-data (ws data)
  "Feed tunnel data into the WebSocket parser.
NIL means the transport reached EOF: report 1006 once, not a parse error."
  (cond
    ((null data)
     (unless (ws-conn-closed ws)
       (%ws-stop-close-timer ws)
       (setf (ws-conn-closed ws) t)
       (%ws-fire-close ws 1006 "abnormal closure")))
    ((ws-conn-closed ws) nil)
    (t
     (%ws-buffer-append ws data)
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
       (cl-websocket-codec:websocket-protocol-error (e)
         (%ws-fail-protocol ws e))
       (error (e)
         (%ws-fail-protocol ws e))))))

(defun websocket-send-text (ws text)
  (unless (or (ws-conn-closed ws)
              (null (ws-conn-send-fn ws))
              (not (ws-conn-open ws)))
    (funcall (ws-conn-send-fn ws) (ws-frame-client #x1 (%utf8-octets text)))))

(defun websocket-send-binary (ws data)
  (unless (or (ws-conn-closed ws)
              (null (ws-conn-send-fn ws))
              (not (ws-conn-open ws)))
    (funcall (ws-conn-send-fn ws) (ws-frame-client #x2 data))))

(defun websocket-send-ping (ws &optional payload)
  (unless (or (ws-conn-closed ws)
              (null (ws-conn-send-fn ws))
              (not (ws-conn-open ws)))
    (funcall (ws-conn-send-fn ws)
             (ws-frame-client #x9 (or payload (%utf8-octets "ping"))))))

(defun websocket-buffered-amount (ws)
  "Number of outgoing bytes accepted by the WebSocket layer that have not
yet been delivered to the network (flow-control queued bytes)."
  (if (or (ws-conn-closed ws) (not (ws-conn-open ws)))
      0
      (let ((fn (ws-conn-buffered-fn ws)))
        (if fn
            (or (funcall fn) 0)
            (max 0 (ws-conn-buffered ws))))))

(setf (fdefinition 'ws-buffered-amount) #'websocket-buffered-amount)

(defun websocket-cancel (ws &optional reason)
  "Cancel WS, including before the handshake completes.

Any in-flight transports are torn down without invoking ON-OPEN or reporting
a connection error.  No close frame is sent when the handshake has not
finished."
  (declare (ignore reason))
  (unless (ws-conn-closed ws)
    (%ws-stop-close-timer ws)
    (setf (ws-conn-cancelled ws) t
          (ws-conn-closed ws) t
          (ws-conn-buffered ws) 0)
    (if (ws-conn-claimed ws)
        (progn
          (%ws-cancel-attempts ws)
          (%ws-close-transport ws))
        (%ws-cancel-attempts ws)))
  nil)

(defun websocket-close (ws &optional (code 1000) (reason "Normal closure"))
  "Start a WebSocket close handshake on WS.

Sends a close frame and waits (up to WS's close timeout) for the server's
close reply before closing the transport.  When the close handshake completes
- by the server's reply, EOF, or timeout - ON-CLOSE fires with the peer's
code/reason (or 1006 on an abnormal/timeout close).  Calling this before the
handshake completes cancels the pending connection instead."
  (cond
    ((ws-conn-closed ws) nil)
    ((or (not (ws-conn-open ws)) (not (ws-conn-handshake-done ws)))
     (websocket-cancel ws :close-before-open)
     nil)
    ((ws-conn-close-sent ws) nil)
    (t
     (setf (ws-conn-close-sent ws) t)
     (let* ((code (or code 1000))
            (send-fn (ws-conn-send-fn ws))
            (sent (if send-fn
                      (handler-case
                          (funcall send-fn
                                   (ws-frame-client #x8 (%ws-close-payload code reason)))
                        (error (e)
                          (%ws-fire-error ws e)
                          nil))
                      nil)))
       (cond
         ((ws-conn-closed ws) nil)
         ((null sent)
          ;; No transport accepted the close frame: finish now rather than wait
          ;; for a reply that cannot arrive.
          (%ws-stop-close-timer ws)
          (setf (ws-conn-closed ws) t)
          (%ws-close-transport ws)
          (%ws-fire-close ws 1006 "close failed"))
         (t
          (let ((timeout (or (ws-conn-close-timeout ws) 5)))
            (setf (ws-conn-close-timer ws)
                  (cl-pnet:timer-start
                   timeout 0
                   (lambda () (%ws-close-timeout ws)))))))
       nil))))
