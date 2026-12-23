(in-package #:balkort.websocket)

(defparameter +crlf+ (vector 13 10))
(defparameter +crlfcrlf+ (vector 13 10 13 10))
(defparameter +crlf-str+ (format nil "~C~C" #\Return #\Linefeed)
  "CRLF as text for the request head.
A Lisp string literal does not interpret escapes: writing \\r\\n there yields
the letters r and n, which is what made every handshake one unterminated
line.")

(defun %h1-response-head (head)
  "Parse a raw HTTP/1.1 response head into (values status headers).
HEAD is the text before the blank line that ends the head. STATUS is the
numeric code off the first line, HEADERS an alist of downcased name/value
strings - the shape ON-HANDSHAKE gets from the H3 transport, so a callback
sees the same arguments whichever transport carried the handshake."
  (let* ((crlf (format nil "~C~C" #\Return #\Linefeed))
         (eol (search crlf head))
         (status-line (subseq head 0 (or eol (length head))))
         (first-space (position #\Space status-line))
         (status (when first-space
                   (parse-integer status-line :start (1+ first-space)
                                  :end (position #\Space status-line
                                                 :start (1+ first-space))
                                  :junk-allowed t)))
         (headers '())
         (pos (if eol (+ eol 2) (length head))))
    (loop while (< pos (length head))
          do (let* ((next (search crlf head :start2 pos))
                    (line (subseq head pos (or next (length head))))
                    (colon (position #\: line)))
               (setf pos (if next (+ next 2) (length head)))
               (when colon
                 (push (cons (string-downcase
                              (string-trim " " (subseq line 0 colon)))
                             (string-trim " " (subseq line (1+ colon))))
                       headers))))
    (values status (nreverse headers))))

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
                          (max-message-size (* 16 1024 1024)))
  (declare (ignore scheme url orig-scheme))
  (let ((key (%random-key))
        (ws (make-ws-conn :transport-type :h1
                          :buffer (make-array 0 :element-type '(unsigned-byte 8)
                                              :fill-pointer 0 :adjustable t)
                          :on-open on-open :on-message on-message
                          :on-close on-close :on-error on-error
                          :on-ping on-ping :subprotocol subprotocol
                          :max-message-size max-message-size))
        (finished nil)
        (upgraded nil)
        (timeout-timer nil)
        (tcp-conn nil)
        (header-buf (make-array 0 :element-type '(unsigned-byte 8)
                                  :fill-pointer 0 :adjustable t)))
    (labels ((stop-timers ()
               (when timeout-timer (ignore-errors (cl-pnet:timer-stop timeout-timer))))
             (fail (reason)
               (unless finished
                 (setf finished t)
                 (stop-timers)
                 (when tcp-conn (ignore-errors (cl-pnet:tcp-close tcp-conn)))
                 (when on-error (funcall on-error ws reason))))
             (start-raw (connection data-after)
               ;; The upgrade ends the connect phase.  The timeout bounds
               ;; connecting and the handshake, not the session: left armed,
               ;; it closed a healthy connection exactly TIMEOUT seconds
               ;; after it opened.  FINISHED also keeps a late connect error
               ;; from tearing down a connection already carrying frames.
               (setf upgraded t
                     finished t)
               (stop-timers)
               (setf tcp-conn connection)
               (setf (ws-conn-transport ws) connection)
               (setf (ws-conn-send-fn ws)
                     (lambda (bytes)
                       (ignore-errors (cl-pnet:send-data connection bytes))))
               (setf (ws-conn-close-fn ws)
                     (lambda ()
                       (ignore-errors (cl-pnet:tcp-close connection))))
               (setf (ws-conn-open ws) t)
               (setf (ws-conn-handshake-done ws) t)
               (when on-open (ignore-errors (funcall on-open ws)))
               ;; Feed whatever rode along behind the handshake headers, but
               ;; only while the connection is still open. The closed check was
               ;; a second body form whose value was discarded, so a connection
               ;; closed mid-handshake still got data pushed into it.
               (when (and data-after (plusp (length data-after))
                          (not (ws-conn-closed ws)))
                 (ws-feed-data ws data-after))))
      (let* ((host-header (balkort.url:host-header-value
                           host port (if is-tls "https" "http")))
             (extra-headers (with-output-to-string (s)
                              (when subprotocol
                                (format s "Sec-WebSocket-Protocol: ~A~A"
                                        subprotocol +crlf-str+))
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
                          +crlf-str+)))
        ;; LABELS, not FLET: CONNECT-FN's :on-open/:on-connect callbacks take
        ;; #'ON-RAW-DATA, and FLET sibling bindings cannot see each other -
        ;; only LABELS makes a later binding visible to an earlier one.
        (labels ((on-raw-data (data)
                 ;; A connection's read callback takes the octets alone; the
                 ;; connection is TCP-CONN, set by :ON-OPEN or :ON-CONNECT
                 ;; before the first read.
                 (if upgraded
                     (ws-feed-data ws data)
                     (progn
                       (setf header-buf (%ws-header-append header-buf data))
                       (let* ((raw (coerce header-buf '(vector (unsigned-byte 8))))
                              (idx (search +crlfcrlf+ raw)))
                         (when idx
                           (let* ((head-bytes (subseq raw 0 idx))
                                  (rest (if (> (length raw) (+ idx 4))
                                            (subseq raw (+ idx 4))
                                            #()))
                                  (head-str (map 'string #'code-char head-bytes)))
                             (if (search "101" head-str)
                                 (progn
                                   (setf (fill-pointer header-buf) 0)
                                   ;; The H3 transport reports the handshake
                                   ;; response to ON-HANDSHAKE before ON-OPEN;
                                   ;; do the same here with what the status line
                                   ;; and headers say (RFC 6455 1.3).
                                   (when on-handshake
                                     (multiple-value-bind (status response-headers)
                                         (%h1-response-head head-str)
                                       (ignore-errors
                                         (funcall on-handshake ws (or status 101)
                                                  response-headers))))
                                   (start-raw tcp-conn rest))
                                 (fail (list :handshake-rejected head-str)))))))))
               (connect-fn ()
                 (if is-tls
                     (cl-pnet-tls-client:make-tls-client
                      (or connect-address host) port
                      :verify-mode (if verify :peer :none)
                      :ca-certificates
                      (when verify
                        (or ca-certificates
                            (probe-file "/etc/ssl/certs/ca-certificates.crt")
                            (probe-file "/etc/pki/tls/certs/ca-bundle.crt")))
                      :hostname (or server-name host)
                      :alpn nil
                      :on-open (lambda (c alpn)
                                 (declare (ignore alpn))
                                 (setf tcp-conn c)
                                 (cl-pnet:send-data c (map '(vector (unsigned-byte 8)) #'char-code req))
                                 (cl-pnet:tcp-read c #'on-raw-data))
                      :on-error (lambda (c e) (declare (ignore c)) (fail e))
                      :on-close (lambda (c r) (declare (ignore c r))
                                  (unless (ws-conn-closed ws)
                                    (setf (ws-conn-closed ws) t)
                                    (when (ws-conn-on-close ws)
                                      (funcall (ws-conn-on-close ws) ws nil "closed")))))
                     (cl-pnet:tcp-connect
                      (or connect-address host) port
                      :on-connect (lambda (c)
                                    (setf tcp-conn c)
                                    (cl-pnet:send-data c (map '(vector (unsigned-byte 8)) #'char-code req))
                                    (cl-pnet:tcp-read c #'on-raw-data))
                      :on-error (lambda (e) (fail e))))))
          (connect-fn)
          (when (and timeout (plusp timeout))
            (setf timeout-timer
                  (cl-pnet:timer-start timeout 0 (lambda () (fail :timeout)))))
          ws)))))
