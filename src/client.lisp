(in-package #:balkort)

;;; Protocol selection
;;;
;;; :AUTO (the default) behaves the way a browser does over TLS:
;;;
;;;   * offer "h2" and "http/1.1" through ALPN and speak whichever the server
;;;     selected, remembering the answer per origin;
;;;   * learn an HTTP/3 alternative from an Alt-Svc response header and, on a
;;;     later request to that origin, try QUIC first;
;;;   * over cleartext use HTTP/1.1 - browsers do not negotiate h2c.
;;;
;;; There is no silent retry after a request has been sent: a fallback could
;;; duplicate a request the server already acted on. The only fallback is from
;;; a QUIC connection that could not be established at all (:connect-failed).

(defparameter *negotiated-version*
  (cl-cht:make-cht :test 'equal :size 64 :mode :auto)
  "Origin (\"host:port\") -> :2 or :1.1, learned through TLS ALPN in :AUTO.")

(defparameter *alt-svc*
  (cl-cht:make-cht :test 'equal :size 64 :mode :auto)
  "Origin (\"host:port\") -> (ALT-HOST ALT-PORT EXPIRY) from Alt-Svc.")

(defun %origin-key (host port)
  (format nil "~A:~A" host port))

(defun %url-parts (url)
  "Return (values SCHEME HOST PORT PATH), PATH including any query string."
  (let ((scheme "http")
        (rest url))
    (when (search "://" url)
      (setf scheme (string-downcase (subseq url 0 (search "://" url)))
            rest (subseq url (+ (search "://" url) 3))))
    (let* ((slash (position #\/ rest))
           (hostport (if slash (subseq rest 0 slash) rest))
           (path (if slash (subseq rest slash) "/"))
           (colon (position #\: hostport))
           (host (if colon (subseq hostport 0 colon) hostport))
           (port (if colon
                     (parse-integer (subseq hostport (1+ colon)))
                     (if (string= scheme "https") 443 80))))
      (values scheme host port (if (string= path "") "/" path)))))

(defun %resolve-location (base location)
  "LOCATION from a redirect, absolute, or resolved against BASE."
  (cond
    ((search "://" location) location)
    (t
     (multiple-value-bind (scheme host port path) (%url-parts base)
       (cond
         ((and (>= (length location) 2)
               (char= (aref location 0) #\/)
               (char= (aref location 1) #\/))
          (format nil "~A:~A" scheme location))
         ((and (plusp (length location)) (char= (aref location 0) #\/))
          (format nil "~A://~A:~A~A" scheme host port location))
         (t
          (let* ((slash (position #\/ path :from-end t))
                 (dir (if slash (subseq path 0 (1+ slash)) "/")))
            (format nil "~A://~A:~A~A~A" scheme host port dir location))))))))

(defun %trim-space (string)
  (string-trim '(#\Space #\Tab) string))

(defun %split-commas (string)
  (let ((parts nil) (start 0))
    (loop for i from 0 below (length string)
          when (char= (char string i) #\,)
            do (push (subseq string start i) parts)
               (setf start (1+ i)))
    (push (subseq string start) parts)
    (nreverse parts)))

(defun %note-alt-svc (origin origin-host headers)
  "Remember (or forget) the HTTP/3 alternative HEADERS advertise for ORIGIN."
  (let ((value (cdr (assoc "alt-svc" headers :test #'string-equal))))
    (when value
      (if (search "clear" value :test #'char-equal)
          (cl-cht:cht-remhash origin *alt-svc*)
          (dolist (alternative (%split-commas value))
            (let* ((alt (%trim-space alternative))
                   (semi (position #\; alt))
                   (pair (%trim-space (if semi (subseq alt 0 semi) alt))))
              ;; "h3=..." but not "h3-29=...": the version is the whole token.
              (when (and (> (length pair) 3)
                         (string-equal (subseq pair 0 2) "h3")
                         (char= (char pair 2) #\=))
                (let* ((quoted (subseq pair 3))
                       (q1 (position #\" quoted))
                       (q2 (and q1 (position #\" quoted :start (1+ q1))))
                       (authority (and q1 q2 (subseq quoted (1+ q1) q2)))
                       (ma-pos (search "ma=" alt :test #'char-equal))
                       (ma (if ma-pos
                               (or (parse-integer alt :start (+ ma-pos 3)
                                                  :junk-allowed t)
                                   86400)
                               86400)))
                  (when authority
                    (multiple-value-bind (alt-host alt-port)
                        (if (and (plusp (length authority))
                                 (char= (aref authority 0) #\:))
                            (values origin-host
                                    (parse-integer authority :start 1))
                            (let ((colon (position #\: authority :from-end t)))
                              (if colon
                                  (values (subseq authority 0 colon)
                                          (parse-integer authority
                                                         :start (1+ colon)))
                                  (values authority 443))))
                      (setf (cl-cht:cht-gethash origin *alt-svc*)
                            (list alt-host alt-port
                                  (+ (get-universal-time) ma)))))))))))))

(defun %alt-svc-fresh (origin)
  (let ((entry (cl-cht:cht-gethash origin *alt-svc*)))
    (when (and entry (> (third entry) (get-universal-time)))
      entry)))

(defun %alt-url (path alt)
  (format nil "https://~A:~A~A" (first alt) (second alt) path))

(defun %dispatch (version method url &key headers body on-response on-error
                                   timeout cookie-jar verify on-data proxy
                                   keep-alive follow-redirects max-redirects
                                   retries ca-certificates server-name resolver
                                   raw-response-body)
  (ecase version
    (:1.1
     (balkort.http1:http1-request method url
                                  :headers headers :body body
                                  :on-response on-response :on-error on-error
                                  :timeout timeout :cookie-jar cookie-jar
                                  :verify verify :on-data on-data :proxy proxy
                                  :keep-alive keep-alive
                                  :follow-redirects follow-redirects
                                  :max-redirects max-redirects
                                  :retries retries
                                  :ca-certificates ca-certificates
                                  :server-name server-name
                                  :resolver resolver
                                  :raw-response-body raw-response-body))
    (:2
     (balkort.http2:http2-request method url
                                  :headers headers :body body
                                  :on-response on-response :on-error on-error
                                  :timeout timeout :cookie-jar cookie-jar
                                  :verify verify :on-data on-data :proxy proxy
                                  :keep-alive keep-alive
                                  :follow-redirects follow-redirects
                                  :max-redirects max-redirects
                                  :retries retries
                                  :ca-certificates ca-certificates
                                  :server-name server-name
                                  :resolver resolver
                                  :raw-response-body raw-response-body))
    (:3
     (balkort.http3:http3-request method url
                                  :headers headers :body body
                                  :on-response on-response :on-error on-error
                                  :timeout timeout :verify verify
                                  :ca-certificates ca-certificates
                                  :server-name server-name
                                  :resolver resolver
                                  :raw-response-body raw-response-body))))

(defun %auto-https (method url &key headers body on-response on-error timeout
                                 cookie-jar verify on-data proxy keep-alive
                                 follow-redirects max-redirects retries
                                 ca-certificates server-name connect-address
                                 connect-addresses resolver raw-response-body
                                 (handle *request-handle*))
  "Negotiate the protocol, then run the request on the result.

An Alt-Svc h3 alternative is tried first when fresh; if the QUIC connection
cannot be made at all, drop the alternative and fall back to ALPN. A request
with ON-DATA never takes it: the HTTP/3 client hands over the body only once
complete, and a streamed answer would arrive all at the end.

HANDLE is the request a cancel stops, on whichever protocol and connection
it ends up - also after DNS, a redirect or a fallback, which run later from
callbacks."
  (multiple-value-bind (scheme host port path) (%url-parts url)
    (declare (ignore scheme))
    (when (and (null connect-address)
               (not (burzay:numeric-address-p host)))
      (return-from %auto-https
        (burzay:resolve-host-addresses
         host
         (lambda (addresses)
           (%auto-https method url :handle handle
                        :headers headers :body body
                        :on-response on-response :on-error on-error
                        :timeout timeout :cookie-jar cookie-jar :verify verify
                        :on-data on-data :proxy proxy :keep-alive keep-alive
                        :follow-redirects follow-redirects
                        :max-redirects max-redirects :retries retries
                        :ca-certificates ca-certificates
                        :server-name server-name
                        :connect-address (first addresses)
                        :connect-addresses (rest addresses)
                        :resolver resolver
                        :raw-response-body raw-response-body))
         (lambda (e) (when on-error (funcall on-error e)))
         :resolver resolver)))
    (let* ((origin (%origin-key host port))
           (alt (%alt-svc-fresh origin)))
      (labels ((note-response (status resp-headers resp-body)
                 (%note-alt-svc origin host resp-headers)
                 (when on-response
                   (funcall on-response status resp-headers resp-body)))
               (wrap-response (status resp-headers resp-body &optional trailers)
                 (declare (ignore trailers))
                 (let ((location (and follow-redirects
                                      (member status '(301 302 303 307 308))
                                      (cdr (assoc "location" resp-headers
                                                  :test #'string-equal)))))
                   (if (and location (plusp max-redirects))
                       (let ((next-url (%resolve-location url location))
                             (next-method (if (= status 303) "GET" method))
                             (next-headers (if (= status 303) nil headers))
                             (next-body (if (= status 303) nil body)))
                         ;; the same request, so the same handle: a
                         ;; cancel stops the redirected exchange too
                         (let ((*request-handle* handle))
                           (%http-request-start next-method next-url :auto
                                                :headers next-headers :body next-body
                                                :on-response on-response :on-error on-error
                                                :timeout timeout :cookie-jar cookie-jar
                                                :verify verify :on-data on-data
                                                :proxy proxy :keep-alive keep-alive
                                                :follow-redirects follow-redirects
                                                :max-redirects (1- max-redirects)
                                                :retries retries
                                                :ca-certificates ca-certificates
                                                :server-name server-name
                                                :resolver resolver
                                                :raw-response-body raw-response-body)))
                       (note-response status resp-headers resp-body))))
               (alpn-path ()
                 (let ((cached (cl-cht:cht-gethash origin *negotiated-version*))
                       (*request-handle* handle))
                   (if cached
                       (%dispatch (if (eq cached :2) :2 :1.1) method url
                                  :headers headers :body body
                                  :on-response
                                  (lambda (status resp-headers resp-body
                                           &optional trailers)
                                    (declare (ignore trailers))
                                    (note-response status resp-headers resp-body))
                                  :on-error on-error :timeout timeout
                                  :cookie-jar cookie-jar :verify verify
                                  :on-data on-data :proxy proxy
                                  :keep-alive keep-alive
                                  :follow-redirects follow-redirects
                                  :max-redirects max-redirects
                                  :retries retries
                                  :ca-certificates ca-certificates
                                  :server-name server-name
                                  :resolver resolver
                                  :raw-response-body raw-response-body)
                       (let ((handler nil)
                             (client nil)
                             ;; the response or the error was handed over:
                             ;; a cancel after that must not close a
                             ;; connection the pool may have reused
                             (settled nil))
                         (flet ((respond (status resp-headers resp-body &optional trailers)
                                  (setf settled t)
                                  (wrap-response status resp-headers resp-body trailers))
                                (fail (e)
                                  (setf settled t)
                                  (when on-error (funcall on-error e))))
                           (setf client
                                 (cl-pnet-tls-client:make-tls-client
                                  (or connect-address host) port
                                  :verify-mode (if verify :peer :none)
                                  :ca-certificates
                                  (when verify
                                    (or ca-certificates
                                        (probe-file "/etc/ssl/certs/ca-certificates.crt")
                                        (probe-file "/etc/pki/tls/certs/ca-bundle.crt")))
                                  :hostname (or server-name host)
                                  :alpn '("h2" "http/1.1")
                                  :timeout timeout
                                  :on-open
                                  (lambda (client alpn)
                                    (let ((version (if (string= alpn "h2") :2 :1.1)))
                                      (setf (cl-cht:cht-gethash origin *negotiated-version*) version)
                                      (setf handler
                                            (if (eq version :2)
                                                (balkort.http2:http2-request-on-client
                                                 client method host port path
                                                 :headers headers :body body
                                                 :on-response #'respond
                                                 :on-error #'fail :on-data on-data
                                                 :timeout timeout :cookie-jar cookie-jar
                                                 :verify verify
                                                 :ca-certificates ca-certificates
                                                 :server-name server-name
                                                 :follow-redirects nil :max-redirects 0
                                                 :raw-response-body raw-response-body)
                                                (balkort.http1:http1-request-on-client
                                                 client method host port path
                                                 :headers headers :body body
                                                 :on-response #'respond
                                                 :on-error #'fail :on-data on-data
                                                 :timeout timeout :cookie-jar cookie-jar
                                                 :verify verify
                                                 :raw-response-body raw-response-body)))))
                                  :on-data (lambda (client data)
                                             (declare (ignore client))
                                             (when handler (funcall handler :data data)))
                                  :on-error (lambda (client e)
                                              (declare (ignore client))
                                              (cond
                                                (handler
                                                 (funcall handler :error e))
                                                ((and connect-addresses
                                                      (not (and handle
                                                                (balkort.http1:request-handle-cancelled
                                                                 handle))))
                                                 ;; The first address was
                                                 ;; refused before the
                                                 ;; connection opened, so
                                                 ;; nothing reached a
                                                 ;; server: try the next one
                                                 ;; the resolver returned.
                                                 (setf settled t)
                                                 (let ((*request-handle* handle))
                                                   (%auto-https
                                                    method url :handle handle
                                                    :headers headers :body body
                                                    :on-response on-response
                                                    :on-error on-error
                                                    :timeout timeout
                                                    :cookie-jar cookie-jar
                                                    :verify verify
                                                    :on-data on-data :proxy proxy
                                                    :keep-alive keep-alive
                                                    :follow-redirects follow-redirects
                                                    :max-redirects max-redirects
                                                    :retries retries
                                                    :ca-certificates ca-certificates
                                                    :server-name server-name
                                                    :connect-address (first connect-addresses)
                                                    :connect-addresses (rest connect-addresses)
                                                    :resolver resolver
                                                    :raw-response-body raw-response-body)))
                                                (t (fail e))))
                                  :on-close (lambda (client reason)
                                              (declare (ignore client reason))
                                              (when handler (funcall handler :close nil)))))
                           ;; a fresh connection of this request alone:
                           ;; closing it stops the exchange at the server
                           (note-request-abort
                            (lambda ()
                              (unless settled
                                (setf settled t)
                                (ignore-errors
                                  (cl-pnet-tls-client:tls-client-close client)))))
                           t))))))
        (if (and alt (null on-data))
            (let ((done nil))
              (balkort.http3:http3-request
               method (%alt-url path alt) :handle handle
               :headers headers :body body :timeout timeout :verify verify
               :ca-certificates ca-certificates
               :server-name (or server-name host)
               :resolver resolver
               :raw-response-body raw-response-body
               :on-response
               (lambda (status resp-headers resp-body &optional trailers)
                 (declare (ignore trailers))
                 (unless done
                   (setf done t)
                   (note-response status resp-headers resp-body)))
               :on-error
               (lambda (reason)
                 (unless done
                   (setf done t)
                   ;; The advertisement is not paying off; forget it. Only a
                   ;; connection that never opened is safe to retry, because
                   ;; nothing reached the server.
                   (cl-cht:cht-remhash origin *alt-svc*)
                   (if (eq reason :connect-failed)
                       (alpn-path)
                       (when on-error (funcall on-error reason)))))))
            (alpn-path))))))

(defun cancel-request (handle)
  "Cancel the request HANDLE (what HTTP-REQUEST returned): none of its
callbacks runs after this, and its connection is closed - fully on the
HTTP/1.1 path; over HTTP/2 and HTTP/3 the callbacks stop but the exchange
runs on. Idempotent; call it on the loop's thread."
  (when (and handle (not (request-handle-cancelled handle)))
    (setf (request-handle-cancelled handle) t)
    (let ((abort (balkort.http1::request-handle-abort handle)))
      (setf (balkort.http1::request-handle-abort handle) nil)
      (when abort (ignore-errors (funcall abort)))))
  nil)

(defun http-request (method url &key headers body on-response on-error
                                   timeout cookie-jar (verify t) on-data proxy
                                   (keep-alive t) (follow-redirects t)
                                   (max-redirects 5) (retries 0)
                                   (version :auto) ca-certificates server-name resolver
                                   raw-response-body)
  "Unified async HTTP request. Returns a REQUEST-HANDLE for CANCEL-REQUEST.

VERSION is :AUTO (default), :1.1, :2 or :3. :AUTO offers \"h2\" and
\"http/1.1\" through TLS ALPN over HTTPS, speaks the result, and follows an
Alt-Svc HTTP/3 advertisement on later requests; over HTTP it uses HTTP/1.1.
:1.1, :2 and :3 pin the protocol.

HTTP/3 does not take a cookie jar, proxy, redirect or keep-alive policy in
this client; only the connection-level keywords (:TIMEOUT, :VERIFY) apply.

:VERIFY (default T) checks the server's certificate against the system CA
bundle, or :CA-CERTIFICATES, and its name; :VERIFY NIL accepts any
certificate and is for tests and known self-signed peers only.

:RAW-RESPONSE-BODY (default NIL) delivers the response body to ON-RESPONSE
as an octet vector instead of a latin-1 string, so a proxy can forward the
upstream bytes without decoding and re-encoding them."
  (let* ((handle (balkort.http1::make-request-handle))
         (*request-handle* handle)
         (on-response (and on-response
                           (lambda (&rest args)
                             (unless (request-handle-cancelled handle)
                               (apply on-response args)))))
         (on-error (and on-error
                        (lambda (&rest args)
                          (unless (request-handle-cancelled handle)
                            (apply on-error args)))))
         (on-data (and on-data
                       (lambda (&rest args)
                         (unless (request-handle-cancelled handle)
                           (apply on-data args))))))
   (%http-request-start method url version
                        :headers headers :body body
                        :on-response on-response :on-error on-error
                        :timeout timeout :cookie-jar cookie-jar :verify verify
                        :on-data on-data :proxy proxy :keep-alive keep-alive
                        :follow-redirects follow-redirects
                        :max-redirects max-redirects :retries retries
                        :ca-certificates ca-certificates
                        :server-name server-name :resolver resolver
                        :raw-response-body raw-response-body)
   handle))

(defun %http-request-start (method url version &key headers body on-response on-error
                                                 timeout cookie-jar verify on-data proxy
                                                 keep-alive follow-redirects
                                                 max-redirects retries
                                                 ca-certificates server-name resolver
                                                 raw-response-body)
  "Start the exchange for HTTP-REQUEST, which made the handle."
  (if (eq version :auto)
      (multiple-value-bind (scheme host port path) (%url-parts url)
        (declare (ignore host port path))
        (if (string= scheme "https")
            (%auto-https method url
                         :headers headers :body body
                         :on-response on-response :on-error on-error
                         :timeout timeout :cookie-jar cookie-jar :verify verify
                         :on-data on-data :proxy proxy :keep-alive keep-alive
                         :follow-redirects follow-redirects
                         :max-redirects max-redirects :retries retries
                         :ca-certificates ca-certificates
                         :server-name server-name
                         :resolver resolver
                         :raw-response-body raw-response-body)
            (%dispatch :1.1 method url
                       :headers headers :body body
                       :on-response on-response :on-error on-error
                       :timeout timeout :cookie-jar cookie-jar :verify verify
                       :on-data on-data :proxy proxy :keep-alive keep-alive
                       :follow-redirects follow-redirects
                       :max-redirects max-redirects :retries retries
                       :ca-certificates ca-certificates
                       :server-name server-name
                       :resolver resolver
                       :raw-response-body raw-response-body)))
      (%dispatch version method url
                 :headers headers :body body
                 :on-response on-response :on-error on-error
                 :timeout timeout :cookie-jar cookie-jar :verify verify
                 :on-data on-data :proxy proxy :keep-alive keep-alive
                 :follow-redirects follow-redirects
                 :max-redirects max-redirects :retries retries
                 :ca-certificates ca-certificates
                 :server-name server-name
                 :resolver resolver
                 :raw-response-body raw-response-body)))

(defun http-request-async (method url &rest args)
  "Alias for HTTP-REQUEST. Every balkort request is asynchronous: the call
starts the exchange and returns; the callback delivers the response."
  (apply #'http-request method url args))

(defun http-get (url &key headers on-response on-error timeout cookie-jar (verify t)
                         on-data proxy (keep-alive t) (follow-redirects t)
                         (max-redirects 5) (version :auto) ca-certificates server-name resolver)
  (http-request "GET" url :headers headers :on-response on-response
                :on-error on-error :timeout timeout :cookie-jar cookie-jar
                :verify verify :on-data on-data :proxy proxy
                :keep-alive keep-alive :follow-redirects follow-redirects
                :max-redirects max-redirects :version version :ca-certificates ca-certificates :server-name server-name :resolver resolver))

(defun http-post (url &key headers body on-response on-error timeout cookie-jar
                          (verify t) on-data proxy (keep-alive t) (follow-redirects t)
                          (max-redirects 5) (version :auto) ca-certificates server-name resolver)
  (http-request "POST" url :headers headers :body body
                :on-response on-response :on-error on-error
                :timeout timeout :cookie-jar cookie-jar :verify verify
                :on-data on-data :proxy proxy :keep-alive keep-alive
                :follow-redirects follow-redirects
                :max-redirects max-redirects :version version :ca-certificates ca-certificates :server-name server-name :resolver resolver))

(defun http-head (url &key headers on-response on-error timeout cookie-jar (verify t)
                          on-data proxy (keep-alive t) (follow-redirects t)
                          (max-redirects 5) (version :auto) ca-certificates server-name resolver)
  (http-request "HEAD" url :headers headers :on-response on-response
                :on-error on-error :timeout timeout :cookie-jar cookie-jar
                :verify verify :on-data on-data :proxy proxy
                :keep-alive keep-alive :follow-redirects follow-redirects
                :max-redirects max-redirects :version version :ca-certificates ca-certificates :server-name server-name :resolver resolver))

(defun http-put (url &key headers body on-response on-error timeout cookie-jar
                         (verify t) on-data proxy (keep-alive t) (follow-redirects t)
                         (max-redirects 5) (version :auto) ca-certificates server-name resolver)
  (http-request "PUT" url :headers headers :body body
                :on-response on-response :on-error on-error
                :timeout timeout :cookie-jar cookie-jar :verify verify
                :on-data on-data :proxy proxy :keep-alive keep-alive
                :follow-redirects follow-redirects
                :max-redirects max-redirects :version version :ca-certificates ca-certificates :server-name server-name :resolver resolver))

(defun http-delete (url &key headers body on-response on-error timeout cookie-jar
                            (verify t) on-data proxy (keep-alive t) (follow-redirects t)
                            (max-redirects 5) (version :auto) ca-certificates server-name resolver)
  (http-request "DELETE" url :headers headers :body body
                :on-response on-response :on-error on-error
                :timeout timeout :cookie-jar cookie-jar :verify verify
                :on-data on-data :proxy proxy :keep-alive keep-alive
                :follow-redirects follow-redirects
                :max-redirects max-redirects :version version :ca-certificates ca-certificates :server-name server-name :resolver resolver))

