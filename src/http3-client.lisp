(in-package #:balkort.http3)

;;; HTTP/3 over QUIC for balkort. The QUIC transport and request/response
;;; framing come from cl-pnet-quic. One connection serves one request here,
;;; which keeps the response callback unambiguous.

(defun %headers (headers)
  "HEADERS as the (name . value) pairs QPACK reads (the value from the
CDR), with HTTP/3's rules for request fields: lowercase names, no
connection-specific fields (see BALKORT.HTTP2::REQUEST-FIELDS)."
  (mapcar (lambda (f) (cons (first f) (second f)))
          (balkort.http2::request-fields headers)))

(defun http3-request (method url &key headers body on-response on-error
                                 (timeout 5) (verify t) server-name
                                 ca-certificates connect-address resolver
                                 (handle balkort.http1:*request-handle*)
                                 raw-response-body)
  "Send an HTTP/3 request asynchronously.

ON-RESPONSE is called as (STATUS HEADERS BODY TRAILERS); BODY is a latin-1
string unless RAW-RESPONSE-BODY is true, in which case it is an octet vector.
ON-ERROR gets a reason. Returns T when the request was started, NIL when the
request could not be started (including a cancelled HANDLE). The QUIC
handshake is polled on a short repeating timer, so the event loop must be
running.

HANDLE (the request handle being started, by default) is what a cancel
stops: the request's QUIC connection is closed and no callback runs. One
deadline covers name resolution, the QUIC connect/handshake and the response."
  (let ((parts nil))
    (handler-case
        (setf parts (multiple-value-list (balkort.url:parse-url url)))
      (error (e)
        (when on-error (funcall on-error e))
        (return-from http3-request nil)))
    (destructuring-bind (scheme host port path &optional userinfo) parts
      (declare (ignore scheme userinfo))
      (when (and handle (balkort.http1:request-handle-cancelled handle))
        (return-from http3-request nil))
      (let ((finished nil)
            (connection nil)
            (poll-timer nil)
            (timeout-timer nil))
        (labels ((stop-timers ()
                   (when poll-timer
                     (ignore-errors (cl-pnet:timer-stop poll-timer))
                     (setf poll-timer nil))
                   (when timeout-timer
                     (ignore-errors (cl-pnet:timer-stop timeout-timer))
                     (setf timeout-timer nil)))
                 (close-connection ()
                   (when connection
                     (let ((conn connection))
                       (setf connection nil)
                       (ignore-errors
                         (cl-pnet-quic:quic-client-close conn)))))
                 (cancelled-p ()
                   (and handle
                        (balkort.http1:request-handle-cancelled handle)))
                 (finish (callback &rest arguments)
                   (unless finished
                     (setf finished t)
                     (stop-timers)
                     (close-connection)
                     (when callback (apply callback arguments))))
                 (send ()
                   (unless finished
                     (when poll-timer
                       (ignore-errors (cl-pnet:timer-stop poll-timer))
                       (setf poll-timer nil))
                     (handler-case
                         (let ((stream-id
                                 (cl-pnet-http3:h3-client-request
                                  connection method path
                                  :headers (%headers headers)
                                  :body body
                                  :callback
                                  (lambda (sid status response-headers response-body)
                                    (declare (ignore sid))
                                    (let ((body-value
                                            (if raw-response-body
                                                (let* ((src (or response-body #()))
                                                       (out (make-array
                                                             (length src)
                                                             :element-type
                                                             '(unsigned-byte 8))))
                                                  (replace out src)
                                                  out)
                                                (map 'string #'code-char
                                                     (or response-body #())))))
                                      (finish on-response status response-headers
                                              body-value nil))))))
                           (unless stream-id
                             (finish on-error :stream-limit)))
                       (error (e)
                         (finish on-error e)))))
                 (poll ()
                   (cond (finished nil)
                         ((cancelled-p) (finish nil))
                         ((member (cl-pnet-quic:quic-connection-state connection)
                                  '(:1rtt :confirmed))
                          (send))
                         (t nil)))
                 (connect (address)
                   (unless finished
                     (cond
                       ((cancelled-p) (finish nil))
                       (t
                        (let ((conn (handler-case
                                        (let ((conn
                                                (cl-pnet-quic:quic-client-connect
                                                 address port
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
                          (cond
                            (finished
                             ;; Timeout or cancel fired while connecting.
                             (when conn
                               (ignore-errors
                                 (cl-pnet-quic:quic-client-close conn))))
                            ((null conn)
                             (finish on-error :connect-failed))
                            ((cancelled-p)
                             (ignore-errors
                               (cl-pnet-quic:quic-client-close conn))
                             (finish nil))
                            (t
                             (setf connection conn)
                             (setf poll-timer
                                   (cl-pnet:timer-start 0.01 0.01 #'poll))
                             t))))))))
          ;; Stop the request (cancel or an enclosing timeout) without
          ;; reporting an error: the handle's owner suppresses callbacks.
          (when handle
            (let ((balkort.http1:*request-handle* handle))
              (balkort.http1:note-request-abort
               (lambda ()
                 (unless finished
                   (setf finished t)
                   (stop-timers)
                   (close-connection))))))
          (when finished
            (return-from http3-request nil))
          ;; One deadline starts before DNS and also covers connect,
          ;; handshake and the response. It is stopped by FINISH.
          (when (and timeout (plusp timeout))
            (setf timeout-timer
                  (cl-pnet:timer-start
                   timeout 0
                   (lambda () (finish on-error :timeout)))))
          (if (and (null connect-address)
                   (not (burzay:numeric-address-p host)))
              (burzay:resolve-host
               host
               (lambda (address)
                 (unless (or finished (cancelled-p))
                   (connect address)))
               (lambda (e)
                 (unless finished (finish on-error e)))
               :resolver resolver)
              (connect (or connect-address host)))
          t)))))
