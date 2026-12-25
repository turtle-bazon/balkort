(in-package #:balkort.websocket)

(defparameter +crlf+ (vector 13 10))
(defparameter +crlfcrlf+ (vector 13 10 13 10))
(defparameter +crlf-str+ (format nil "~C~C" #\Return #\Linefeed)
  "CRLF as text for the request head.
A Lisp string literal does not interpret escapes: writing \\r\\n there yields
the letters r and n, which is what made every handshake one unterminated
line.")

(defun %ws-valid-token-string-p (string)
  (and (stringp string)
       (plusp (length string))
       (loop for ch across string always (%ws-token-char-p ch))))

(defun %h1-response-head (head)
  "Parse a raw HTTP/1.1 response head into (values status headers).
HEAD is the text before the blank line that ends the head.  STATUS is the
numeric code off the first line, HEADERS an alist of downcased name/value
strings - the shape ON-HANDSHAKE gets from the other transports.

Malformed status lines and header lines signal SIMPLE-ERROR; the caller
turns that into a rejected handshake.  Header values retain everything after
the colon's optional whitespace."
  (unless (stringp head)
    (error 'simple-error :format-control "malformed HTTP/1.1 response head"))
  (let ((lines nil)
        (pos 0)
        (len (length head)))
    (loop while (< pos len)
          do (let ((eol (search +crlf-str+ head :start2 pos)))
               (if eol
                   (progn
                     (push (subseq head pos eol) lines)
                     (setf pos (+ eol 2)))
                   (progn
                     (push (subseq head pos) lines)
                     (setf pos len)))))
    (setf lines (nreverse lines))
    (when (null lines)
      (error 'simple-error :format-control "malformed HTTP/1.1 response head"))
    ;; Reject bare CR/LF and folded lines: only the CRLF separators we split
    ;; on may occur, and every line must be a complete status or field line.
    (dolist (line lines)
      (when (or (find #\Return line) (find #\Linefeed line))
        (error 'simple-error :format-control "malformed HTTP/1.1 response line"))
      (when (and (plusp (length line))
                 (or (char= (char line 0) #\Space)
                     (char= (char line 0) #\Tab)))
        (error 'simple-error :format-control "obsolete HTTP header folding")))
    (let* ((status-line (first lines))
           (rest-lines (rest lines)))
      (unless (and (>= (length status-line) 12)
                   (string= "HTTP/1.1" status-line :end1 8 :end2 8)
                   (char= (char status-line 8) #\Space)
                   (every #'digit-char-p (subseq status-line 9 12))
                   (or (= (length status-line) 12)
                       (char= (char status-line 12) #\Space)))
        (error 'simple-error
               :format-control "malformed HTTP/1.1 status line ~S"
               :format-arguments (list status-line)))
      (let ((status (parse-integer status-line :start 9 :end 12))
            (headers nil))
        (dolist (line rest-lines)
          (when (zerop (length line))
            (error 'simple-error :format-control "empty line inside HTTP response head"))
          (let ((colon (position #\: line)))
            (unless (and colon (plusp colon))
              (error 'simple-error
                     :format-control "malformed HTTP header line ~S"
                     :format-arguments (list line)))
            (let* ((name (subseq line 0 colon))
                   (value (string-trim '(#\Space #\Tab)
                                       (subseq line (1+ colon)))))
              (when (%ws-invalid-header-value-p value)
                (error 'simple-error
                       :format-control "invalid HTTP header value ~S"
                       :format-arguments (list value)))
              (unless (%ws-valid-token-string-p name)
                (error 'simple-error
                       :format-control "malformed HTTP header name ~S"
                       :format-arguments (list name)))
              (push (cons (string-downcase name) value) headers))))
        (values status (nreverse headers))))))

(defun %ws-header-append (buffer data)
  "Append DATA to adjustable octet BUFFER, growing geometrically."
  (let* ((old (fill-pointer buffer))
         (count (length data))
         (new (+ old count))
         (capacity (array-total-size buffer)))
    (when (> new capacity)
      (let ((grown (make-array (max new (* 2 (max capacity 256)))
                               :element-type '(unsigned-byte 8)
                               :adjustable t :fill-pointer old)))
        (replace grown buffer :end2 old)
        (setf buffer grown)))
    (setf (fill-pointer buffer) new)
    (replace buffer data :start1 old :end1 new)
    buffer))

(defun %ws-connect-h1 (scheme host port path url orig-scheme is-tls
                        &key on-open on-message on-close on-error
                          on-handshake on-ping subprotocol
                          headers (timeout 10) (verify t)
                          server-name ca-certificates
                          connect-address
                          (max-message-size (* 16 1024 1024))
                          (close-timeout 5)
                          ws)
  (declare (ignore scheme url orig-scheme))
  (let* ((ws (or ws
                 (%ws-new-conn :transport-type :h1
                               :on-open on-open :on-message on-message
                               :on-close on-close :on-error on-error
                               :on-ping on-ping :on-handshake on-handshake
                               :subprotocol subprotocol
                               :close-timeout close-timeout
                               :max-message-size max-message-size)))
         (key (%random-key))
         (attempt (make-ws-attempt :ws ws))
         (finished nil)
         (upgraded nil)
         (cancelled nil)
         (timeout-timer nil)
         (tcp-conn nil)
         (tls-client nil)
         (transport-closed nil)
         (header-buf (make-array 0 :element-type '(unsigned-byte 8)
                                   :fill-pointer 0 :adjustable t))
         (host-header (balkort.url:host-header-value
                       host port (if is-tls "https" "http")))
         (extra-headers (with-output-to-string (s)
                          (when (ws-conn-offered-subprotocol ws)
                            (format s "Sec-WebSocket-Protocol: ~A~A"
                                    (ws-conn-offered-subprotocol ws) +crlf-str+))
                          (dolist (h headers)
                            (format s "~A: ~A~A" (car h) (cdr h) +crlf-str+))))
         (req (format nil "GET ~A HTTP/1.1~AHost: ~A~AUpgrade: websocket~AConnection: Upgrade~ASec-WebSocket-Key: ~A~ASec-WebSocket-Version: 13~A~A~A"
                      path
                      +crlf-str+
                      host-header
                      +crlf-str+
                      +crlf-str+
                      +crlf-str+
                      key
                      +crlf-str+
                      +crlf-str+
                      extra-headers
                      +crlf-str+))
         (req-bytes (map '(vector (unsigned-byte 8)) #'char-code req)))
    (labels ((stop-timers ()
               (when timeout-timer
                 (let ((timer timeout-timer))
                   (setf timeout-timer nil)
                   (ignore-errors (cl-pnet:timer-stop timer)))))
             (close-underlying ()
               (unless transport-closed
                 (setf transport-closed t)
                 (setf (ws-conn-buffered ws) 0)
                 (cond
                   (tls-client
                    (handler-case
                        (cl-pnet-tls-client:tls-client-close tls-client)
                      (error () nil)))
                   (tcp-conn
                    (handler-case
                        (cl-pnet:close-connection tcp-conn)
                      (error () nil))))))
             (cancel-attempt ()
               (setf cancelled t)
               (unless upgraded (setf finished t))
               (stop-timers)
               (close-underlying))
             (fail (reason)
               (unless (or finished cancelled
                           (ws-conn-claimed ws)
                           (ws-conn-cancelled ws))
                 (setf finished t)
                 (stop-timers)
                 (%ws-attempt-fail ws attempt reason)))
             (make-send-fn (transport tls-p)
               (if tls-p
                   (lambda (bytes)
                     (unless (or (ws-conn-closed ws) (null tls-client))
                       (handler-case
                           (let ((ok (cl-pnet-tls-client:tls-client-send
                                      tls-client bytes)))
                             (unless ok
                               (%ws-fire-error
                                ws
                                (make-condition
                                 'simple-error
                                 :format-control "WebSocket send failed")))
                             ok)
                         (error (e)
                           (%ws-fire-error ws e)
                           nil))))
                   (lambda (bytes)
                     (unless (or (ws-conn-closed ws) (null transport))
                       (let* ((len (length bytes))
                              (settled nil)
                              (on-write
                                (lambda (n)
                                  (unless settled
                                    (setf settled t)
                                    (setf (ws-conn-buffered ws)
                                          (max 0 (- (ws-conn-buffered ws) n))))))
                              (on-error
                                (lambda (status)
                                  (unless settled
                                    (setf settled t)
                                    (setf (ws-conn-buffered ws)
                                          (max 0 (- (ws-conn-buffered ws) len)))
                                    (%ws-fire-error
                                     ws
                                     (make-condition
                                      'simple-error
                                      :format-control "WebSocket send failed: ~A"
                                      :format-arguments (list status)))))))
                         (incf (ws-conn-buffered ws) len)
                         (let ((ok (handler-case
                                       (cl-pnet:send-data
                                        transport bytes
                                        :on-write on-write
                                        :on-error on-error)
                                     (error (e)
                                       (unless settled
                                         (setf settled t)
                                         (setf (ws-conn-buffered ws)
                                               (max 0 (- (ws-conn-buffered ws) len))))
                                       (%ws-fire-error ws e)
                                       nil))))
                           (cond
                             (ok t)
                             (t
                              (unless settled
                                (setf settled t)
                                (setf (ws-conn-buffered ws)
                                      (max 0 (- (ws-conn-buffered ws) len)))
                                (%ws-fire-error
                                 ws
                                 (make-condition
                                  'simple-error
                                  :format-control "WebSocket send failed")))
                              nil))))))))
             (make-close-fn ()
               (lambda ()
                 (close-underlying)))
             (start-upgrade (status response-headers rest)
               (unless (or finished cancelled
                           (ws-conn-claimed ws)
                           (ws-conn-cancelled ws))
                 (let* ((tls-p (not (null tls-client)))
                        (transport (or tls-client tcp-conn))
                        (send-fn (make-send-fn transport tls-p))
                        (close-fn (make-close-fn)))
                   (let ((result
                           (%ws-upgrade-complete
                            ws status response-headers transport
                            send-fn close-fn
                            :attempt attempt
                            :transport-type :h1
                            :buffered-fn
                            (unless tls-p
                              (lambda ()
                                (max 0 (ws-conn-buffered ws)))))))
                     (cond
                       ((eq result t)
                        (setf upgraded t finished t)
                        (stop-timers)
                        (when (and rest (plusp (length rest))
                                   (not (ws-conn-closed ws)))
                          (ws-feed-data ws rest)))
                       ((eq result :bad-subprotocol)
                        (fail (list :handshake-rejected status response-headers)))
                       (t
                        (setf finished t cancelled t)
                        (stop-timers)
                        (close-underlying)))))))
             (on-raw-data (data)
               (cond
                 ((or cancelled (ws-conn-cancelled ws)) nil)
                 ((ws-conn-closed ws) nil)
                 (upgraded (ws-feed-data ws data))
                 (finished nil)
                 (t
                  (let* ((old (fill-pointer header-buf)))
                    (setf header-buf (%ws-header-append header-buf data))
                    (let* ((new (fill-pointer header-buf))
                           (search-start (max 0 (- old 3)))
                           (idx (search +crlfcrlf+ header-buf
                                        :start2 search-start)))
                      (cond
                        ((and idx (> idx +max-ws-response-head-size+))
                         (setf (fill-pointer header-buf) 0)
                         (fail (list :handshake-rejected :response-head-too-large)))
                        (idx
                         (let* ((head-bytes (subseq header-buf 0 idx))
                                (rest (if (> new (+ idx 4))
                                          (subseq header-buf (+ idx 4) new)
                                          #()))
                                (head-str (map 'string #'code-char head-bytes)))
                           (setf (fill-pointer header-buf) 0)
                           (handler-case
                               (multiple-value-bind (status headers)
                                   (%h1-response-head head-str)
                                 (if (not (%ws-h1-accept-response-p
                                           key status headers))
                                     (fail (list :handshake-rejected
                                                 status headers))
                                     (start-upgrade status headers rest)))
                             (error (e)
                               (fail (list :handshake-rejected
                                           :malformed-response e))))))
                        ((> new +max-ws-response-head-size+)
                         (setf (fill-pointer header-buf) 0)
                         (fail (list :handshake-rejected
                                     :response-head-too-large)))))))))
             (connect-fn ()
               (if is-tls
                   (let ((client
                           (handler-case
                               (cl-pnet-tls-client:make-tls-client
                                (or connect-address host) port
                                :verify-mode (if verify :peer :none)
                                :ca-certificates
                                (when verify
                                  (or ca-certificates
                                      (probe-file "/etc/ssl/certs/ca-certificates.crt")
                                      (probe-file "/etc/pki/tls/certs/ca-bundle.crt")))
                                :hostname (or server-name host)
                                :alpn '("http/1.1")
                                :on-open
                                (lambda (c alpn)
                                  (declare (ignore alpn))
                                  (unless (or finished cancelled
                                              (ws-conn-cancelled ws))
                                    (setf tls-client c tcp-conn c)
                                    (let ((ok (handler-case
                                                  (cl-pnet-tls-client:tls-client-send
                                                   c req-bytes)
                                                (error (e)
                                                  (fail e)
                                                  nil))))
                                      (unless ok (fail :send-failed)))))
                                :on-data
                                (lambda (c data)
                                  (declare (ignore c))
                                  (on-raw-data data))
                                :on-error
                                (lambda (c e)
                                  (declare (ignore c))
                                  (cond
                                    (upgraded
                                     (%ws-transport-error ws e))
                                    (t (fail e))))
                                :on-close
                                (lambda (c r)
                                  (declare (ignore c))
                                  (cond
                                    (upgraded
                                     (unless (or cancelled (ws-conn-closed ws))
                                       (ws-feed-data ws nil)))
                                    ((not (or finished cancelled
                                              (ws-conn-claimed ws)))
                                     (fail (list :closed r))))))
                             (error (e)
                               (fail e)
                               nil))))
                     (when client
                       (if (or finished cancelled
                               (ws-conn-cancelled ws)
                               (ws-conn-claimed ws))
                           (ignore-errors
                             (cl-pnet-tls-client:tls-client-close client))
                           (setf tls-client client tcp-conn client)))
                     (when (and (null client)
                                (not (or finished cancelled)))
                       (fail :connect-failed)))
                   (let ((conn
                           (handler-case
                               (cl-pnet:tcp-connect
                                (or connect-address host) port
                                :on-connect
                                (lambda (c)
                                  (unless (or finished cancelled
                                              (ws-conn-cancelled ws))
                                    (setf tcp-conn c)
                                    (let ((ok (handler-case
                                                  (cl-pnet:send-data c req-bytes)
                                                (error (e)
                                                  (fail e)
                                                  nil))))
                                      (if ok
                                          (handler-case
                                              (cl-pnet:tcp-read c #'on-raw-data)
                                            (error (e) (fail e)))
                                          (fail :send-failed)))))
                                :on-error
                                (lambda (e)
                                  (cond
                                    (upgraded
                                     (%ws-transport-error ws e))
                                    (t (fail e)))))
                             (error (e)
                               (fail e)
                               nil))))
                     (cond
                       ((or finished cancelled) nil)
                       (conn (setf tcp-conn conn))
                       (t (fail :connect-failed)))))))
      (setf (ws-attempt-cancel-fn attempt) #'cancel-attempt)
      (%ws-register-attempt ws attempt)
      (connect-fn)
      (when (and (not finished) (not cancelled)
                 timeout (plusp timeout))
        (setf timeout-timer
              (cl-pnet:timer-start timeout 0
                                   (lambda () (fail :timeout)))))
      ws)))
