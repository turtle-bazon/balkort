(in-package #:balkort.http3)

;;; HTTP/3 over QUIC for balkort. The QUIC transport and request/response
;;; framing come from cl-pnet-quic. One connection serves one exchange here,
;;; which keeps the response callback unambiguous; a followed redirect starts
;;; a fresh exchange under the same request handle and deadline.

(defun %headers (headers)
  "HEADERS as the (name . value) pairs QPACK reads (the value from the
CDR), with HTTP/3's rules for request fields: lowercase names, no
connection-specific fields (see BALKORT.HTTP2::REQUEST-FIELDS)."
  (mapcar (lambda (f) (cons (first f) (second f)))
          (balkort.http2::request-fields headers)))

(defun http3-request (method url &key headers body on-response on-error
                                 on-headers on-upload-progress on-data
                                 on-request-sent
                                 (collect-body t)
                                 (body-limit cl-http1-codec:+default-body-limit+)
                                 (timeout 5) (verify t) server-name
                                 ca-certificates connect-address resolver
                                 (handle balkort.http1:*request-handle*)
                                 (follow-redirects t) (max-redirects 5)
                                 handshake-timeout raw-response-body)
  "Send an HTTP/3 request asynchronously.

ON-RESPONSE is called as (STATUS HEADERS BODY TRAILERS); BODY is a latin-1
string unless RAW-RESPONSE-BODY is true, in which case it is an octet vector.
ON-HEADERS is called once with (STATUS HEADERS) when the final response head
arrives, before any ON-DATA.  ON-UPLOAD-PROGRESS, when given, is called with
(SENT TOTAL) once the request body has been handed to QUIC.  ON-DATA gets
each DATA payload as it arrives.  ON-REQUEST-SENT, when given, is called as
(ON-REQUEST-SENT STREAM-ID) once the request has been handed to QUIC; a
connection failure before that point did not deliver the request anywhere.
ON-ERROR gets a reason. Returns T when the request was started, NIL when the
request could not be started (including a cancelled HANDLE). The QUIC
handshake is polled on a short repeating timer, so the event loop must be
running. HANDSHAKE-TIMEOUT, when given, bounds the QUIC handshake alone and
reports :HANDSHAKE-TIMEOUT before the request is sent if it is incomplete.

FOLLOW-REDIRECTS (default T) follows 301/302/303/307/308 responses up to
MAX-REDIRECTS hops, using the shared redirect policy of BALKORT.URL. A
followed redirect's head and body are not passed to ON-HEADERS or ON-DATA.

COLLECT-BODY NIL leaves the response body uncollected: ON-DATA receives the
body, ON-RESPONSE gets NIL, and BODY-LIMIT does not apply. BODY-LIMIT bounds
a collected response body and fails the request with a condition whose
message contains \"body exceeds\".

HANDLE (the request handle being started, by default) is what a cancel
stops: the request's QUIC connection is closed and no callback runs. One
deadline covers name resolution, the QUIC connect/handshake, redirects and
the response."
  (let ((initial-parts nil))
    (handler-case
        (setf initial-parts (multiple-value-list (balkort.url:parse-url url)))
      (error (e)
        (when on-error (funcall on-error e))
        (return-from http3-request nil)))
    (when (and handle (balkort.http1:request-handle-cancelled handle))
      (return-from http3-request nil))
    (let ((finished nil)
          (timeout-timer nil)
          (abort-exchange nil)
          (current-token nil))
      (labels ((stop-timeout ()
                 (when timeout-timer
                   (ignore-errors (cl-pnet:timer-stop timeout-timer))
                   (setf timeout-timer nil)))
               (abort-current ()
                 (when abort-exchange
                   (let ((abort abort-exchange))
                     (setf abort-exchange nil)
                     (ignore-errors (funcall abort)))))
               (finish (callback &rest arguments)
                 (unless finished
                   (setf finished t
                         current-token nil)
                   (stop-timeout)
                   (abort-current)
                   (when callback (apply callback arguments))))
               (redirect-location (status response-headers depth)
                 (and follow-redirects
                      (integerp depth)
                      (plusp depth)
                      (member status '(301 302 303 307 308))
                      (cdr (assoc "location" response-headers
                                  :test #'string-equal))))
               (start-exchange (req-method req-url req-headers req-body parts depth initial-p)
                 (unless finished
                   (destructuring-bind (scheme host port path &optional userinfo)
                       parts
                     (declare (ignore userinfo))
                     (let ((connection nil)
                           (h3-state nil)
                           (stream-id nil)
                           (poll-timer nil)
                           (handshake-timer nil)
                           (redirect-response-p nil)
                           (token (list :exchange)))
                       (labels ((current-p ()
                                  (and (not finished)
                                       (eq token current-token)))
                                (cancelled-p ()
                                  (and handle
                                       (balkort.http1:request-handle-cancelled
                                        handle)))
                                (stop-handshake-timer ()
                                  (when handshake-timer
                                    (let ((timer handshake-timer))
                                      (setf handshake-timer nil)
                                      (ignore-errors
                                        (cl-pnet:timer-stop timer)))))
                                (close-exchange ()
                                  (when poll-timer
                                    (ignore-errors
                                      (cl-pnet:timer-stop poll-timer))
                                    (setf poll-timer nil))
                                  (stop-handshake-timer)
                                  (when connection
                                    (let ((conn connection))
                                      (setf connection nil)
                                      (ignore-errors
                                        (cl-pnet-quic:quic-client-close conn)))))
                                (mark-stopped ()
                                  "Stop the HTTP/3 stream state after a callback cancelled it."
                                  (when (and h3-state stream-id)
                                    (ignore-errors
                                      (cl-pnet-http3:h3-cancel-request
                                       h3-state stream-id 0))))
                                (follow-redirect (location status)
                                  (handler-case
                                      (multiple-value-bind
                                            (next-method next-url next-headers
                                             next-body)
                                          (balkort.url:next-redirect-request
                                           status req-method req-url req-headers
                                           req-body location)
                                        (let ((next-parts
                                                (multiple-value-list
                                                 (balkort.url:parse-url next-url))))
                                          (setf current-token nil
                                                abort-exchange nil)
                                          (close-exchange)
                                          (start-exchange next-method next-url next-headers
                                                          next-body next-parts
                                                          (1- depth) nil)))
                                    (error (e) (finish on-error e))))
                                (send ()
                                  (unless (or finished (not (current-p)))
                                    (stop-handshake-timer)
                                    (when poll-timer
                                      (ignore-errors
                                        (cl-pnet:timer-stop poll-timer))
                                      (setf poll-timer nil))
                                    (handler-case
                                        (multiple-value-bind (sid body-total)
                                            (cl-pnet-http3:h3-client-request
                                             connection req-method path
                                             :authority
                                             (balkort.url:host-header-value
                                              host port scheme)
                                             :headers (%headers req-headers)
                                             :body req-body
                                             :collect-body collect-body
                                             :body-limit body-limit
                                             :on-headers
                                             (lambda (status response-headers)
                                               (when (current-p)
                                                 (setf redirect-response-p
                                                       (not (null
                                                             (redirect-location
                                                              status response-headers
                                                              depth))))
                                                 (unless redirect-response-p
                                                   (when on-headers
                                                     (funcall on-headers status
                                                              response-headers))
                                                   (when (or finished (cancelled-p))
                                                     (mark-stopped)))))
                                             :on-data
                                             (lambda (payload)
                                               (when (current-p)
                                                 (unless redirect-response-p
                                                   (when on-data
                                                     (funcall on-data payload))
                                                   (when (or finished (cancelled-p))
                                                     (mark-stopped)))))
                                             :on-error
                                             (lambda (reason)
                                               (when (current-p)
                                                 (finish on-error reason)))
                                             :callback
                                             (lambda (sid status response-headers
                                                      response-body)
                                               (declare (ignore sid))
                                               (when (current-p)
                                                 (let ((location
                                                         (redirect-location
                                                          status response-headers
                                                          depth)))
                                                   (if location
                                                       (follow-redirect location
                                                                        status)
                                                       (let ((body-value
                                                               (when collect-body
                                                                 (if raw-response-body
                                                                     (let* ((src
                                                                             (or response-body
                                                                                 #()))
                                                                            (out
                                                                              (make-array
                                                                               (length src)
                                                                               :element-type
                                                                               '(unsigned-byte 8))))
                                                                       (replace out src)
                                                                       out)
                                                                     (map 'string
                                                                          #'code-char
                                                                          (or response-body
                                                                              #()))))))
                                                         (finish on-response status
                                                                 response-headers
                                                                 body-value
                                                                 nil)))))))
                                          (setf stream-id sid)
                                          (when sid
                                            (setf h3-state
                                                  (cl-pnet-quic:quic-connection-application-state
                                                   connection)))
                                          (cond
                                            ((null sid)
                                             (finish on-error :stream-limit))
                                            (t
                                             (when (and on-request-sent
                                                        (current-p)
                                                        (not finished))
                                               (funcall on-request-sent sid))
                                             (when (and on-upload-progress
                                                        body-total
                                                        (plusp body-total)
                                                        (current-p)
                                                        (not finished)
                                                        (not (cancelled-p)))
                                               (funcall on-upload-progress
                                                        body-total body-total))
                                             (when (or finished (cancelled-p))
                                               (mark-stopped)))))
                                      (error (e)
                                        (finish on-error e)))))
                                (poll ()
                                  (cond ((or finished (not (current-p))) nil)
                                        ((cancelled-p) (finish nil))
                                        ((cl-pnet-quic:quic-connection-error
                                          connection)
                                         ;; A handshake abort, certificate
                                         ;; refusal, peer CONNECTION_CLOSE or
                                         ;; Stateless Reset must reach
                                         ;; ON-ERROR now rather than waiting
                                         ;; for the request deadline to expire.
                                         (finish on-error
                                                 (cl-pnet-quic:quic-connection-error
                                                  connection)))
                                        ((member
                                          (cl-pnet-quic:quic-connection-state
                                           connection)
                                          '(:1rtt :confirmed))
                                         (send))
                                        ((eq
                                          (cl-pnet-quic:quic-connection-state
                                           connection)
                                          :closing)
                                         (finish on-error
                                                 (or (cl-pnet-quic:quic-connection-error
                                                      connection)
                                                     (make-condition
                                                      'simple-error
                                                      :format-control
                                                      "QUIC connection closing"))))
                                        (t nil)))
                                (connect (address)
                                  (unless (or finished (not (current-p)))
                                    (cond
                                      ((cancelled-p) (finish nil))
                                      (t
                                       (let ((trust-store
                                               (when ca-certificates
                                                 (if (listp ca-certificates)
                                                     ca-certificates
                                                     (list ca-certificates)))))
                                         (let ((conn
                                                 (handler-case
                                                     (cl-pnet-quic:quic-client-connect
                                                      address port
                                                      :alpn '("h3")
                                                      :server-name
                                                      (or server-name host)
                                                      :allow-untrusted
                                                      (not verify)
                                                      :trust-store
                                                      trust-store)
                                                   (error () nil))))
                                           (cond
                                             ((or finished (not (current-p)))
                                              ;; Timeout, cancel or a redirect
                                              ;; fired while connecting.
                                              (when conn
                                                (ignore-errors
                                                  (cl-pnet-quic:quic-client-close
                                                   conn))))
                                             ((null conn)
                                              (finish on-error
                                                      :connect-failed))
                                             ((cancelled-p)
                                              (ignore-errors
                                                (cl-pnet-quic:quic-client-close
                                                 conn))
                                              (finish nil))
                                             (t
                                              (setf (cl-pnet-quic:quic-connection-allow-untrusted
                                                     conn)
                                                    (not verify))
                                              (when trust-store
                                                (setf (cl-pnet-quic:quic-connection-trust-store
                                                       conn)
                                                      trust-store))
                                              (setf connection conn)
                                              (setf poll-timer
                                                    (cl-pnet:timer-start
                                                     0.01 0.01 #'poll))
                                              (when (and handshake-timeout
                                                         (plusp handshake-timeout))
                                                (setf handshake-timer
                                                      (cl-pnet:timer-start
                                                       handshake-timeout 0
                                                       (lambda ()
                                                         (when (and handshake-timer
                                                                    (current-p)
                                                                    (not finished))
                                                           (setf handshake-timer nil)
                                                           (unless (member
                                                                    (cl-pnet-quic:quic-connection-state
                                                                     connection)
                                                                    '(:1rtt :confirmed))
                                                             (finish on-error
                                                                     :handshake-timeout)))))))
                                              t)))))))))
                         (setf current-token token
                               abort-exchange
                               (lambda ()
                                 (setf current-token nil)
                                 (close-exchange)))
                         (cond
                           ((cancelled-p) (finish nil))
                           (t
                            (let ((address (and initial-p connect-address)))
                              (if (and (null address)
                                       (not (burzay:numeric-address-p host)))
                                  (burzay:resolve-host
                                   host
                                   (lambda (resolved)
                                     (unless (or finished (cancelled-p)
                                                 (not (current-p)))
                                       (connect resolved)))
                                   (lambda (e)
                                     (when (current-p)
                                       (finish on-error e)))
                                   :resolver resolver)
                                  (connect (or address host))))))))))))
        ;; Stop the request (cancel or an enclosing timeout) without
        ;; reporting an error: the handle's owner suppresses callbacks.
        (when handle
          (let ((balkort.http1:*request-handle* handle))
            (balkort.http1:note-request-abort
             (lambda ()
               (unless finished
                 (setf finished t
                       current-token nil)
                 (stop-timeout)
                 (abort-current))))))
        (when finished
          (return-from http3-request nil))
        ;; One deadline starts before DNS and also covers connect,
        ;; handshake, redirects and the response. It is stopped by FINISH.
        (when (and timeout (plusp timeout))
          (setf timeout-timer
                (cl-pnet:timer-start
                 timeout 0
                 (lambda () (finish on-error :timeout)))))
        (start-exchange method url headers body initial-parts max-redirects t)
        t))))
