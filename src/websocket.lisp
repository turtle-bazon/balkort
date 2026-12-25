(in-package #:balkort.websocket)

;;; Unified WebSocket client supporting HTTP/1.1 upgrade (RFC 6455),
;;; HTTP/2 Extended CONNECT (RFC 8441), and HTTP/3 Extended CONNECT (RFC 9220).

(defun websocket-connect (url &key on-open on-message on-close on-error
                                 on-handshake on-ping subprotocol
                                 headers (timeout 10) (verify t)
                                 server-name ca-certificates
                                 connect-address resolver
                                 (max-message-size (* 16 1024 1024))
                                 (close-timeout 5)
                                 (version nil))
  "Open a WebSocket connection.

Without :VERSION the client races the transports suitable for the URL:
HTTP/3, HTTP/2 and HTTP/1.1 for wss://; HTTP/2 and HTTP/1.1 for ws://.
The first successful RFC 6455/8441/9220 handshake wins and cancels the
losing attempts; if every attempt fails ON-ERROR fires once."
  (let ((parts nil)
        (offered-tokens nil)
        (offered-header nil)
        (validated-headers nil))
    ;; Input validation happens before any URL resolution or connection so a
    ;; CR/LF in a header/subprotocol cannot reach the wire.
    (handler-case
        (multiple-value-setq (offered-tokens offered-header)
          (%ws-normalize-subprotocol subprotocol))
      (error (e)
        (when on-error (funcall on-error nil e))
        (return-from websocket-connect nil)))
    (handler-case
        (setf validated-headers (%ws-normalize-headers headers))
      (error (e)
        (when on-error (funcall on-error nil e))
        (return-from websocket-connect nil)))
    (handler-case
        (setf parts (multiple-value-list (balkort.url:parse-url url)))
      (error (e)
        (when on-error (funcall on-error nil e))
        (return-from websocket-connect nil)))
    (destructuring-bind (scheme host port path &optional userinfo) parts
      (declare (ignore userinfo))
      (let ((orig-scheme scheme)
            (is-tls (or (string-equal scheme "https")
                        (string-equal scheme "wss"))))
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
                                  :close-timeout close-timeout
                                  :version version))
             (lambda (e) (when on-error (funcall on-error nil e)))
             :resolver resolver)))
        (let ((ws (%ws-new-conn
                   :on-open on-open :on-message on-message
                   :on-close on-close :on-error on-error
                   :on-ping on-ping :on-handshake on-handshake
                   :offered-protocols offered-tokens
                   :offered-subprotocol offered-header
                   :close-timeout close-timeout
                   :max-message-size max-message-size)))
          (labels ((connect-kind (kind)
                     (case kind
                       (:h1
                        (%ws-connect-h1
                         scheme host port path url orig-scheme is-tls
                         :ws ws :headers validated-headers
                         :timeout timeout :verify verify
                         :server-name server-name
                         :ca-certificates ca-certificates
                         :connect-address connect-address
                         :max-message-size max-message-size
                         :close-timeout close-timeout))
                       (:h2
                        (%ws-connect-h2
                         scheme host port path url orig-scheme is-tls
                         :ws ws :headers validated-headers
                         :timeout timeout :verify verify
                         :server-name server-name
                         :ca-certificates ca-certificates
                         :connect-address connect-address
                         :max-message-size max-message-size
                         :close-timeout close-timeout))
                       (:h3
                        (%ws-connect-h3
                         scheme host port path url orig-scheme is-tls
                         :ws ws :headers validated-headers
                         :timeout timeout :verify verify
                         :server-name server-name
                         :ca-certificates ca-certificates
                         :connect-address connect-address
                         :max-message-size max-message-size
                         :close-timeout close-timeout)))))
            (cond
              ((or (eq version :h1) (eq version :http/1.1))
               (connect-kind :h1))
              ((or (eq version :h2) (eq version :http/2))
               (connect-kind :h2))
              ((or (eq version :h3) (eq version :http/3))
               (connect-kind :h3))
              (t
               ;; Default: race transports; first successful handshake claims
               ;; the shared ws-conn and cancels the rest.
               (setf (ws-conn-race-opening ws) t)
               (dolist (kind (if is-tls '(:h3 :h2 :h1) '(:h2 :h1)))
                 (unless (or (ws-conn-claimed ws)
                             (ws-conn-closed ws)
                             (ws-conn-cancelled ws))
                   (let ((before (ws-conn-attempts ws)))
                     (handler-case
                         (connect-kind kind)
                       (error (e)
                         ;; A synchronous transport setup error is a failed
                         ;; attempt, not a reason to skip the others.
                         (dolist (attempt (ws-conn-attempts ws))
                           (unless (member attempt before :test #'eq)
                             (%ws-attempt-fail ws attempt e))))))))
               (setf (ws-conn-race-opening ws) nil)
               (%ws-finalize-if-failed ws)))
            ws))))))

;;; HTTP/3 transport (Extended CONNECT, RFC 9220)
(defun %ws-connect-h3 (scheme host port path url orig-scheme is-tls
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
                 (%ws-new-conn :transport-type :h3
                               :on-open on-open :on-message on-message
                               :on-close on-close :on-error on-error
                               :on-ping on-ping :on-handshake on-handshake
                               :subprotocol subprotocol
                               :close-timeout close-timeout
                               :max-message-size max-message-size)))
         (key (%random-key))
         (attempt (make-ws-attempt :ws ws))
         (connection nil)
         (h3 nil)
         (sid nil)
         (poll-timer nil)
         (timeout-timer nil)
         (sent nil)
         (finished nil)
         (upgraded nil)
         (cancelled nil))
    (labels ((stop-timers ()
               (when poll-timer
                 (let ((timer poll-timer))
                   (setf poll-timer nil)
                   (ignore-errors (cl-pnet:timer-stop timer))))
               (when timeout-timer
                 (let ((timer timeout-timer))
                   (setf timeout-timer nil)
                   (ignore-errors (cl-pnet:timer-stop timer)))))
             (close-quic ()
               (when connection
                 (handler-case
                     (cl-pnet-quic:quic-client-close connection)
                   (error () nil))))
             (cancel-attempt ()
               (setf cancelled t)
               (unless upgraded (setf finished t))
               (stop-timers)
               (close-quic))
             (fail (reason)
               (unless (or finished cancelled
                           (ws-conn-claimed ws)
                           (ws-conn-cancelled ws))
                 (setf finished t)
                 (stop-timers)
                 (close-quic)
                 (%ws-attempt-fail ws attempt reason)))
             (h3-send (bytes)
               (cond
                 ((ws-conn-closed ws) nil)
                 ((or (null connection)
                      (member (cl-pnet-quic:quic-connection-state connection)
                              '(:closing :closed)))
                  (%ws-fire-error
                   ws
                   (make-condition 'simple-error
                                   :format-control "WebSocket send failed: connection closed"))
                  nil)
                 (t
                  (handler-case
                      (let ((result (cl-pnet-http3:h3-ws-send-data h3 sid bytes)))
                        (if result
                            t
                            ;; NIL from QUIC-SEND-BLOCKED-DATA can mean the
                            ;; remainder was stashed for flow-control resume.
                            (if (or (member (cl-pnet-quic:quic-connection-state
                                             connection)
                                            '(:closing :closed))
                                    (cl-pnet-quic:quic-stream-reset-p
                                     connection sid))
                                (progn
                                  (%ws-fire-error
                                   ws
                                   (make-condition
                                    'simple-error
                                    :format-control "WebSocket send failed"))
                                  nil)
                                t)))
                    (error (e)
                      (%ws-fire-error ws e)
                      nil)))))
             (send-request ()
               (setf sent t)
               (let ((new-sid
                       (cl-pnet-http3:h3-client-ws-request
                        connection "CONNECT" path
                        :headers
                        (append
                         (list (cons ":protocol" "websocket")
                               (cons "sec-websocket-key" key)
                               (cons "sec-websocket-version" "13"))
                         (when (ws-conn-offered-subprotocol ws)
                           (list (cons "sec-websocket-protocol"
                                       (ws-conn-offered-subprotocol ws))))
                         headers)
                        :callback
                        (lambda (stream-id status response-headers
                                 &optional body)
                          (declare (ignore body))
                          (cond
                            ((or finished cancelled)
                             nil)
                            ((or (not (%ws-accept-response-p
                                       key status response-headers))
                                 (not (setf sid stream-id)))
                             (fail (list :handshake-rejected
                                         status response-headers))
                             nil)
                            (t
                             (let ((result
                                     (%ws-upgrade-complete
                                      ws status response-headers
                                      (cons connection stream-id)
                                      (lambda (bytes)
                                        (h3-send bytes))
                                      (lambda ()
                                        (handler-case
                                            (cl-pnet-http3:h3-ws-close-stream
                                             h3 stream-id)
                                          (error (e)
                                            (%ws-fire-error ws e))))
                                      :attempt attempt
                                      :transport-type :h3
                                      :buffered-fn
                                      (lambda ()
                                        (let ((total 0))
                                          (dolist (entry
                                                   (cl-pnet-quic:quic-connection-blocked-sends
                                                    connection)
                                                   total)
                                            (when (and (consp entry)
                                                       (eql (first entry) stream-id))
                                              (incf total
                                                    (length (second entry))))))))))
                               (cond
                                 ((eq result t)
                                  (setf upgraded t finished t)
                                  (stop-timers)
                                  t)
                                 ((eq result :bad-subprotocol)
                                  (fail (list :handshake-rejected
                                              status response-headers))
                                  nil)
                                 (t nil))))))
                        :data-callback
                        (lambda (payload)
                          (when (and upgraded (not cancelled)
                                     (not (ws-conn-closed ws)))
                            (ws-feed-data ws payload)))
                        :close-callback
                        (lambda ()
                          (cond
                            (cancelled nil)
                            (upgraded
                             (unless (ws-conn-closed ws)
                               (ws-feed-data ws nil)))
                            ((not (or finished cancelled
                                      (ws-conn-claimed ws)))
                             (fail :stream-closed)))))))
                 (unless new-sid
                   (fail :stream-limit))))
             (poll ()
               (cond (finished nil)
                     ((member (cl-pnet-quic:quic-connection-state connection)
                              '(:1rtt :confirmed))
                      (unless sent (send-request)))
                     (t nil))))
      (setf (ws-attempt-cancel-fn attempt) #'cancel-attempt)
      (%ws-register-attempt ws attempt)
      (handler-case
          (setf connection
                (cl-pnet-quic:quic-client-connect
                 (or connect-address host) port
                 :alpn '("h3")
                 :server-name (or server-name host)))
        (error () (setf connection nil)))
      (cond
        ((null connection)
         (fail :connect-failed))
        (t
         (setf (cl-pnet-quic:quic-connection-allow-untrusted connection)
               (not verify))
         (when ca-certificates
           (setf (cl-pnet-quic:quic-connection-trust-store connection)
                 (if (listp ca-certificates)
                     ca-certificates
                     (list ca-certificates))))
         (setf h3 (cl-pnet-http3::h3-client-ensure-conn connection))
         (when (and (not finished) (not cancelled))
           (setf poll-timer (cl-pnet:timer-start 0.01 0.01 #'poll))
           (when (and timeout (plusp timeout))
             (setf timeout-timer
                   (cl-pnet:timer-start timeout 0
                                        (lambda () (fail :timeout))))))))
      ws)))

;;; HTTP/2 transport (Extended CONNECT, RFC 8441)
(defun %ws-connect-h2 (scheme host port path url orig-scheme is-tls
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
                 (%ws-new-conn :transport-type :h2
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
         (tunnel nil)
         (timeout-timer nil))
    (labels ((stop-timers ()
               (when timeout-timer
                 (let ((timer timeout-timer))
                   (setf timeout-timer nil)
                   (ignore-errors (cl-pnet:timer-stop timer)))))
             (cancel-attempt ()
               (setf cancelled t)
               (unless upgraded (setf finished t))
               (stop-timers)
               (when tunnel
                 (handler-case
                     (balkort.http2:h2-tunnel-abort tunnel :cancelled)
                   (error () nil))))
             (fail (reason)
               (unless (or finished cancelled
                           (ws-conn-claimed ws)
                           (ws-conn-cancelled ws))
                 (setf finished t)
                 (stop-timers)
                 (when tunnel
                   (handler-case
                       (balkort.http2:h2-tunnel-abort tunnel reason)
                     (error () nil)))
                 (%ws-attempt-fail ws attempt reason)))
             (tunnel-error (reason)
               (cond
                 (cancelled nil)
                 ((not upgraded)
                  (fail (if (typep reason 'condition)
                            reason
                            (list :tunnel-error reason))))
                 ((not (ws-conn-closed ws))
                  (%ws-transport-error
                   ws
                   (if (typep reason 'condition)
                       reason
                       (make-condition 'simple-error
                                       :format-control "~A"
                                       :format-arguments (list reason)))))))
             (tunnel-closed (reason)
               (cond
                 (cancelled nil)
                 (upgraded
                  (unless (ws-conn-closed ws)
                    (ws-feed-data ws nil)))
                 (t
                  (fail (list :tunnel-closed reason)))))
             (start-tunnel (status response-headers)
               (unless (or finished cancelled
                           (ws-conn-claimed ws)
                           (ws-conn-cancelled ws))
                 (if (not (%ws-accept-response-p key status response-headers))
                     (fail (list :handshake-rejected status response-headers))
                     (let ((result
                             (%ws-upgrade-complete
                              ws status response-headers tunnel
                              (lambda (bytes)
                                (balkort.http2:h2-tunnel-send tunnel bytes))
                              (lambda ()
                                (unless (balkort.http2::h2-tunnel-closed tunnel)
                                  (balkort.http2:h2-tunnel-close tunnel)))
                              :attempt attempt
                              :transport-type :h2
                              :buffered-fn
                              (lambda ()
                                (balkort.http2::h2-tunnel-buffered tunnel)))))
                       (cond
                         ((eq result t)
                          (setf finished t upgraded t)
                          (stop-timers))
                         ((eq result :bad-subprotocol)
                          (fail (list :handshake-rejected
                                      status response-headers)))
                         (t nil)))))))
      (setf (ws-attempt-cancel-fn attempt) #'cancel-attempt)
      (%ws-register-attempt ws attempt)
      (handler-case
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
                           (when (ws-conn-offered-subprotocol ws)
                             (list (cons "sec-websocket-protocol"
                                         (ws-conn-offered-subprotocol ws))))
                           headers)
                 :on-headers #'start-tunnel
                 :on-data (lambda (bytes)
                            (when (and upgraded (not cancelled)
                                       (not (ws-conn-closed ws)))
                              (ws-feed-data ws bytes)))
                 :on-close #'tunnel-closed
                 :on-error #'tunnel-error))
        (error (e)
          (setf tunnel nil)
          (fail e)))
      (cond
        ((or finished cancelled) nil)
        ((null tunnel) (fail :connect-failed))
        ((and timeout (plusp timeout))
         (setf timeout-timer
               (cl-pnet:timer-start
                timeout 0
                (lambda () (fail :timeout))))))
      ws)))
