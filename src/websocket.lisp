(in-package #:balkort.websocket)

;;; Unified WebSocket client supporting HTTP/1.1 upgrade (RFC 6455),
;;; HTTP/2 Extended CONNECT (RFC 8441), and HTTP/3 Extended CONNECT (RFC 9220).

(defun websocket-connect (url &key on-open on-message on-close on-error
                                 on-handshake on-ping subprotocol
                                 headers (timeout 10) (verify t)
                                 server-name ca-certificates
                                 connect-address resolver
                                 (max-message-size (* 16 1024 1024))
                                 (version nil))
  "Open a WebSocket connection. Tries H3 by default for compatibility."
  (multiple-value-bind (scheme host port path) (%parse-url url)
    (let ((orig-scheme scheme)
          (is-tls (or (string-equal scheme "https") (string-equal scheme "wss"))))
      (when (or (string-equal scheme "ws") (string-equal scheme "wss"))
        (setf scheme (if is-tls "https" "http")))
      (when (and (null connect-address)
                 (not (burzay:numeric-address-p host)))
        (return-from websocket-connect
          (burzay:resolve-host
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
                                :max-message-size max-message-size
                                :version version))
           (lambda (e) (when on-error (funcall on-error nil e)))
           :resolver resolver)))
      (cond
        ((or (eq version :h1) (eq version :http/1.1))
         (%ws-connect-h1 scheme host port path url orig-scheme is-tls
                         :on-open on-open :on-message on-message
                         :on-close on-close :on-error on-error
                         :on-handshake on-handshake :on-ping on-ping
                         :subprotocol subprotocol :headers headers
                         :timeout timeout :verify verify
                         :server-name server-name
                         :ca-certificates ca-certificates
                         :connect-address connect-address
                         :max-message-size max-message-size))
        ((or (eq version :h2) (eq version :http/2))
         (%ws-connect-h2 scheme host port path url orig-scheme is-tls
                         :on-open on-open :on-message on-message
                         :on-close on-close :on-error on-error
                         :on-handshake on-handshake :on-ping on-ping
                         :subprotocol subprotocol :headers headers
                         :timeout timeout :verify verify
                         :server-name server-name
                         :ca-certificates ca-certificates
                         :connect-address connect-address
                         :max-message-size max-message-size))
        (t
         (or (handler-case
                 (%ws-connect-h3 scheme host port path url orig-scheme is-tls
                                 :on-open on-open :on-message on-message
                                 :on-close on-close :on-error on-error
                                 :on-handshake on-handshake :on-ping on-ping
                                 :subprotocol subprotocol :headers headers
                                 :timeout timeout :verify verify
                                 :server-name server-name
                                 :ca-certificates ca-certificates
                                 :connect-address connect-address
                                 :max-message-size max-message-size)
               (error () nil))
             (handler-case
                 (%ws-connect-h2 scheme host port path url orig-scheme is-tls
                                 :on-open on-open :on-message on-message
                                 :on-close on-close :on-error on-error
                                 :on-handshake on-handshake :on-ping on-ping
                                 :subprotocol subprotocol :headers headers
                                 :timeout timeout :verify verify
                                 :server-name server-name
                                 :ca-certificates ca-certificates
                                 :connect-address connect-address
                                 :max-message-size max-message-size)
               (error () nil))
             (%ws-connect-h1 scheme host port path url orig-scheme is-tls
                             :on-open on-open :on-message on-message
                             :on-close on-close :on-error on-error
                             :on-handshake on-handshake :on-ping on-ping
                             :subprotocol subprotocol :headers headers
                             :timeout timeout :verify verify
                             :server-name server-name
                             :ca-certificates ca-certificates
                             :connect-address connect-address
                             :max-message-size max-message-size)))))))

;;; HTTP/3 transport (Extended CONNECT, RFC 9220)
(defun %ws-connect-h3 (scheme host port path url orig-scheme is-tls
                        &key on-open on-message on-close on-error
                          on-handshake on-ping subprotocol
                          headers (timeout 10) (verify t)
                          server-name ca-certificates
                          connect-address
                          (max-message-size (* 16 1024 1024)))
  (declare (ignore scheme url orig-scheme is-tls))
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
               (ws (make-ws-conn :transport connection :transport-type :h3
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
                                  (list (cons ":protocol" "websocket")
                                        (cons "sec-websocket-key" key)
                                        (cons "sec-websocket-version" "13"))
                                  (when subprotocol
                                    (list (cons "sec-websocket-protocol" subprotocol)))
                                  headers)
                                 :callback
                                 (lambda (sid status response-headers
                                          &optional body)
                                   (declare (ignore body))
                                   (let* ((accept (cdr (assoc "sec-websocket-accept"
                                                              response-headers
                                                              :test #'string-equal)))
                                          (expected (%accept-key key))
                                          (ok (and status
                                                   (or (= status 101)
                                                       (and (>= status 200) (< status 300)))
                                                   (stringp accept)
                                                   (string= accept expected))))
                                     (if (not ok)
                                         (progn
                                           (fail (list :handshake-rejected status response-headers))
                                           nil)
                                         (progn
                                           ;; The handshake ends the connect
                                           ;; phase: stop the timeout so it
                                           ;; cannot close a live WebSocket,
                                           ;; and let FINISHED ignore a late
                                           ;; connect error.
                                           (setf finished t)
                                           (stop-timers)
                                           (setf (ws-conn-handshake-done ws) t
                                                 (ws-conn-open ws) t)
                                           (setf (ws-conn-transport ws) (cons connection sid))
                                           (setf (ws-conn-send-fn ws)
                                                 (lambda (bytes)
                                                   (cl-pnet-quic:h3-ws-send-data h3 sid bytes)))
                                           (setf (ws-conn-close-fn ws)
                                                 (lambda ()
                                                   (ignore-errors
                                                     (cl-pnet-quic:h3-ws-close-stream h3 sid))))
                                           (when on-handshake
                                             (ignore-errors
                                               (funcall on-handshake ws status response-headers)))
                                           (when on-open
                                             (ignore-errors (funcall on-open ws)))
                                           t))))
                                 :data-callback
                                 (lambda (payload) (ws-feed-data ws payload))
                                 :close-callback
                                 (lambda ()
                                   (unless (ws-conn-closed ws)
                                     (setf (ws-conn-closed ws) t)
                                     (when (ws-conn-on-close ws)
                                       (funcall (ws-conn-on-close ws) ws nil "stream closed")))))))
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
            ws)))))

(defun %ws-connect-h2 (scheme host port path url orig-scheme is-tls
                        &key on-open on-message on-close on-error
                          on-handshake on-ping subprotocol
                          headers (timeout 10) (verify t)
                          server-name ca-certificates
                          connect-address
                          (max-message-size (* 16 1024 1024)))
  (declare (ignore scheme host port path url orig-scheme is-tls on-open on-message on-close on-error
                   on-handshake on-ping subprotocol headers timeout verify
                   server-name ca-certificates connect-address max-message-size))
  (error "HTTP/2 WebSocket transport not yet implemented in unified API"))
