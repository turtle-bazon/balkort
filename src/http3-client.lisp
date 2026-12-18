(in-package #:balkort.http3)

;;; HTTP/3 over QUIC for balkort. The QUIC transport and request/response
;;; framing come from cl-pnet-quic. One connection serves one request here,
;;; which keeps the response callback unambiguous.

(defun %parse-url (url)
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
connection could not be made. The QUIC handshake is polled on a short
repeating timer, so the event loop must be running.

HANDLE (the request handle being started, by default) is what a cancel
stops: the request's QUIC connection is closed and no callback runs."
  (multiple-value-bind (scheme host port path) (%parse-url url)
    (declare (ignore scheme))
    (when (and (null connect-address)
               (not (burzay:numeric-address-p host)))
      (return-from http3-request
        (burzay:resolve-host
         host
         (lambda (address)
           (http3-request method url :handle handle
                          :headers headers :body body
                          :on-response on-response :on-error on-error
                          :timeout timeout :verify verify
                          :server-name server-name
                          :ca-certificates ca-certificates
                          :connect-address address
                          :resolver resolver
                          :raw-response-body raw-response-body))
         (lambda (e) (when on-error (funcall on-error e)))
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
          (progn (when on-error (funcall on-error :connect-failed)) nil)
          (let ((finished nil)
                (poll-timer nil)
                (timeout-timer nil))
            (labels ((stop-timers ()
                       (when poll-timer
                         (ignore-errors (cl-pnet:timer-stop poll-timer)))
                       (when timeout-timer
                         (ignore-errors (cl-pnet:timer-stop timeout-timer))))
                     (finish (callback &rest arguments)
                       (unless finished
                         (setf finished t)
                         (stop-timers)
                         (ignore-errors (cl-pnet-quic:quic-client-close connection))
                         (when callback (apply callback arguments))))
                     (send ()
                       (unless finished
                         (stop-timers)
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
                             (finish on-error :stream-limit)))))
                     (poll ()
                       (cond (finished nil)
                             ((member (cl-pnet-quic:quic-connection-state connection)
                                      '(:1rtt :confirmed))
                              (send))
                             (t nil))))
              (when handle
                (let ((balkort.http1:*request-handle* handle))
                  ;; one connection per request: closing it stops the request
                  (balkort.http1:note-request-abort (lambda () (finish nil)))))
              (when finished
                (return-from http3-request t))
              (setf poll-timer (cl-pnet:timer-start 0.01 0.01 #'poll))
              (when (and timeout (plusp timeout))
                (setf timeout-timer
                      (cl-pnet:timer-start
                       timeout 0
                       (lambda () (finish on-error :timeout)))))
              t))))))
