(in-package #:balkort.websocket)

(defparameter +crlf+ (vector 13 10))
(defparameter +crlfcrlf+ (vector 13 10 13 10))

(defun %ws-connect-h1 (scheme host port path url orig-scheme is-tls
                        &key on-open on-message on-close on-error
                          on-handshake on-ping subprotocol
                          headers (timeout 10) (verify nil)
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
        (poll-timer nil)
        (timeout-timer nil)
        (tcp-conn nil)
        (header-buf (make-array 0 :element-type '(unsigned-byte 8)
                                  :fill-pointer 0 :adjustable t)))
    (labels ((stop-timers ()
               (when poll-timer (ignore-errors (cl-pnet:timer-stop poll-timer)))
               (when timeout-timer (ignore-errors (cl-pnet:timer-stop timeout-timer))))
             (fail (reason)
               (unless finished
                 (setf finished t)
                 (stop-timers)
                 (when tcp-conn (ignore-errors (cl-pnet:tcp-close tcp-conn)))
                 (when on-error (funcall on-error ws reason))))
             (start-raw (connection data-after)
               (setf upgraded t)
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
               (when (and data-after (plusp (length data-after)))
                         (not (ws-conn-closed ws)))
                 (ws-feed-data ws data-after)))
      (let* ((host-header (if (and port (not (or (and (not is-tls) (= port 80))
                                                   (and is-tls (= port 443)))))
                              (format nil "~A:~A" host port)
                              host))
             (extra-headers (with-output-to-string (s)
                              (when subprotocol
                                (format s "Sec-WebSocket-Protocol: ~A\r\n" subprotocol))
                              (dolist (h headers)
                                (format s "~A: ~A\r\n" (car h) (cdr h)))))
             (req (format nil "GET ~A HTTP/1.1\r\nHost: ~A\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ~A\r\nSec-WebSocket-Version: 13\r\n~A\r\n"
                          path host-header key extra-headers)))
        (flet ((on-raw-data (c data)
                 (declare (ignore c))
                 (if upgraded
                     (ws-feed-data ws data)
                     (progn
                       (loop for b across data do (vector-push-extend b header-buf))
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
                                   (start-raw c rest))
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
