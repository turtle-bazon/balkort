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
  (let ((parts nil))
    (handler-case
        (setf parts (multiple-value-list (balkort.url:parse-url url)))
      (error (e)
        (when on-error (funcall on-error nil e))
        (return-from websocket-connect nil)))
    (destructuring-bind (scheme host port path &optional userinfo) parts
    (declare (ignore userinfo))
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
                             :max-message-size max-message-size))))))))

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
               (h3 (cl-pnet-http3::h3-client-ensure-conn connection))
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
                     (let ((sid (cl-pnet-http3:h3-client-ws-request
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
                                   (if (not (%ws-accept-response-p
                                             key status response-headers))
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
                                         (%ws-upgrade-complete
                                          ws status response-headers
                                          (cons connection sid)
                                          (lambda (bytes)
                                            (cl-pnet-http3:h3-ws-send-data h3 sid bytes))
                                          (lambda ()
                                            (ignore-errors
                                              (cl-pnet-http3:h3-ws-close-stream h3 sid))))
                                         t)))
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

;;; HTTP/2 transport (Extended CONNECT, RFC 8441)
(defun %ws-connect-h2 (scheme host port path url orig-scheme is-tls
                        &key on-open on-message on-close on-error
                          on-handshake on-ping subprotocol
                          headers (timeout 10) (verify t)
                          server-name ca-certificates
                          connect-address
                          (max-message-size (* 16 1024 1024)))
  (declare (ignore scheme url orig-scheme))
  (let* ((key (%random-key))
         (ws (make-ws-conn :transport-type :h2
                           :buffer (make-array 0 :element-type '(unsigned-byte 8)
                                               :fill-pointer 0 :adjustable t)
                           :on-open on-open :on-message on-message
                           :on-close on-close :on-error on-error
                           :on-ping on-ping :subprotocol subprotocol
                           :max-message-size max-message-size))
         (finished nil)
         (tunnel nil)
         (timeout-timer nil))
    (labels ((stop-timers ()
               (when timeout-timer
                 (ignore-errors (cl-pnet:timer-stop timeout-timer))))
             ;; The tunnel reports after it has already gone away: record the
             ;; close here, do not call back into it.
             (tunnel-error (reason)
               (unless finished
                 (setf finished t)
                 (stop-timers)
                 (setf (ws-conn-closed ws) t)
                 (when on-error (funcall on-error ws reason))))
             (tunnel-closed (reason)
               (unless finished
                 (setf finished t)
                 (stop-timers)
                 (setf (ws-conn-closed ws) t)
                 (when on-close (funcall on-close ws 1006 reason))))
             ;; The handshake was rejected: we own the tunnel, so end it.
             (fail (reason)
               (unless finished
                 (setf finished t)
                 (stop-timers)
                 (when tunnel
                   (ignore-errors
                     (balkort.http2:h2-tunnel-abort tunnel reason)))
                 (setf (ws-conn-closed ws) t)
                 (when on-error (funcall on-error ws reason))))
             (start-tunnel (status response-headers)
               (if (not (%ws-accept-response-p key status response-headers))
                   (fail (list :handshake-rejected status response-headers))
                   (progn
                     ;; The handshake ends the connect phase: the timeout
                     ;; must not close the session, and FINISHED ignores a
                     ;; late connect error.
                     (setf finished t)
                     (stop-timers)
                     (%ws-upgrade-complete
                      ws status response-headers tunnel
                      (lambda (bytes)
                        (balkort.http2:h2-tunnel-send tunnel bytes))
                      (lambda ()
                        (balkort.http2:h2-tunnel-close tunnel)))))))
      (setf tunnel
            (balkort.http2:h2-websocket-tunnel
             host port path
             :use-tls is-tls
             :verify verify
             :ca-certificates ca-certificates
             :server-name server-name
             :connect-address connect-address
             :headers (append
                       (list (cons ":protocol" "websocket")
                             (cons "sec-websocket-key" key)
                             (cons "sec-websocket-version" "13"))
                       (when subprotocol
                         (list (cons "sec-websocket-protocol" subprotocol)))
                       headers)
             :on-headers #'start-tunnel
             :on-data (lambda (bytes) (ws-feed-data ws bytes))
             :on-close #'tunnel-closed
             :on-error #'tunnel-error))
      (when (and timeout (plusp timeout))
        (setf timeout-timer
              (cl-pnet:timer-start
               timeout 0
               (lambda ()
                 (when tunnel
                   (ignore-errors
                     (balkort.http2:h2-tunnel-abort tunnel :timeout)))))))
      ws)))
