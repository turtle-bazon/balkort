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

(defparameter *alt-svc-suppressed*
  (cl-cht:make-cht :test 'equal :size 64 :mode :auto)
  "Origin -> universal time until which Alt-Svc advertisements are ignored.")

(defparameter +alt-svc-suppress-seconds+ 300
  "How long a failed or too-slow HTTP/3 advertisement is forgotten, in seconds.")

(defun %alt-svc-suppressed-p (origin)
  (let ((until (cl-cht:cht-gethash origin *alt-svc-suppressed*)))
    (cond
      ((null until) nil)
      ((> until (get-universal-time)) t)
      (t
       (cl-cht:cht-remhash origin *alt-svc-suppressed*)
       nil))))

(defun %suppress-alt-svc (origin)
  "Forget ORIGIN's Alt-Svc entry and ignore new advertisements for a while."
  (cl-cht:cht-remhash origin *alt-svc*)
  (setf (cl-cht:cht-gethash origin *alt-svc-suppressed*)
        (+ (get-universal-time) +alt-svc-suppress-seconds+))
  nil)

(defun %origin-key (host port)
  (format nil "~A:~A" host port))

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
  "Remember (or forget) the HTTP/3 alternative HEADERS advertise for ORIGIN.
While ORIGIN is suppressed after a failed or slow QUIC handshake, an
advertisement is ignored until the suppression expires."
  (when (%alt-svc-suppressed-p origin)
    (cl-cht:cht-remhash origin *alt-svc*)
    (return-from %note-alt-svc nil))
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
  (unless (%alt-svc-suppressed-p origin)
    (let ((entry (cl-cht:cht-gethash origin *alt-svc*)))
      (when (and entry (> (third entry) (get-universal-time)))
        entry))))

(defun %alt-url (path alt)
  (format nil "https://~A:~A~A"
          (balkort.url:format-host (first alt))
          (second alt)
          path))

(defun %default-ca-certificates (ca-certificates)
  (or ca-certificates
      (probe-file "/etc/ssl/certs/ca-certificates.crt")
      (probe-file "/etc/pki/tls/certs/ca-bundle.crt")))

(defun %dispatch (version method url &key headers body on-response on-error
                                   on-headers on-upload-progress
                                   (collect-body t)
                                   (body-limit cl-http1-codec:+default-body-limit+)
                                   timeout cookie-jar verify on-data proxy
                                   keep-alive follow-redirects max-redirects
                                   retries ca-certificates server-name resolver
                                   raw-response-body)
  (ecase version
    (:1.1
     (balkort.http1:http1-request method url
                                  :headers headers :body body
                                  :on-response on-response :on-error on-error
                                  :on-headers on-headers
                                  :on-upload-progress on-upload-progress
                                  :collect-body collect-body
                                  :body-limit body-limit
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
                                  :on-headers on-headers
                                  :on-upload-progress on-upload-progress
                                  :collect-body collect-body
                                  :body-limit body-limit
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
                                  :on-headers on-headers
                                  :on-upload-progress on-upload-progress
                                  :on-data on-data
                                  :collect-body collect-body
                                  :body-limit body-limit
                                  :timeout timeout :verify verify
                                  :follow-redirects follow-redirects
                                  :max-redirects max-redirects
                                  :ca-certificates ca-certificates
                                  :server-name server-name
                                  :resolver resolver
                                  :raw-response-body raw-response-body))))

;;; ---- shared auto request state ----

(defstruct %auto-state
  timer
  (settled nil)
  owner
  handle
  timeout
  on-response
  on-error
  on-headers
  on-data
  on-upload-progress
  (collect-body t)
  body-limit
  cookie-jar
  verify
  proxy
  keep-alive
  follow-redirects
  retries
  ca-certificates
  server-name
  resolver
  raw-response-body)

(defun %auto-stopped-p (state)
  (or (%auto-state-settled state)
      (and (%auto-state-handle state)
           (balkort.http1:request-handle-cancelled
            (%auto-state-handle state)))))

(defun %auto-stop-timer (state)
  (let ((timer (%auto-state-timer state)))
    (when timer
      (setf (%auto-state-timer state) nil)
      (ignore-errors (cl-pnet:timer-stop timer)))))

(defun %auto-clear-abort (state)
  (let ((handle (%auto-state-handle state)))
    (when handle
      (setf (balkort.http1::request-handle-abort handle) nil))))

(defun %auto-finish-response (state status headers body)
  (unless (%auto-stopped-p state)
    (setf (%auto-state-settled state) t)
    (%auto-stop-timer state)
    (%auto-clear-abort state)
    (let ((on-response (%auto-state-on-response state)))
      (when on-response
        (funcall on-response status headers body)))))

(defun %auto-fail (state reason)
  (unless (%auto-stopped-p state)
    (setf (%auto-state-settled state) t)
    (%auto-stop-timer state)
    (%auto-clear-abort state)
    (let ((on-error (%auto-state-on-error state)))
      (when on-error
        (funcall on-error reason)))))

(defun %auto-timeout (state)
  (unless (%auto-stopped-p state)
    (setf (%auto-state-settled state) t)
    (%auto-stop-timer state)
    (let ((handle (%auto-state-handle state)))
      (when handle
        (let ((abort (balkort.http1::request-handle-abort handle)))
          (setf (balkort.http1::request-handle-abort handle) nil)
          (when abort (ignore-errors (funcall abort)))))
      (let ((on-error (%auto-state-on-error state)))
        (when on-error
          (funcall on-error
                   (make-condition 'simple-error
                                   :format-control "request timeout"))))
      (when handle
        (setf (balkort.http1:request-handle-cancelled handle) t)))))

(defun %auto-redirect-p (state max-redirects status headers)
  "True when STATUS and HEADERS are a redirect that AUTO will follow."
  (and (%auto-state-follow-redirects state)
       (plusp max-redirects)
       (member status '(301 302 303 307 308))
       (cdr (assoc "location" headers :test #'string-equal))))

(defun %auto-on-response (state method url headers body max-redirects
                          origin host status resp-headers resp-body)
  (unless (%auto-stopped-p state)
    (%note-alt-svc origin host resp-headers)
    (let ((location (%auto-redirect-p state max-redirects status resp-headers)))
      (if location
          (handler-case
              (multiple-value-bind (next-method next-url next-headers next-body)
                  (balkort.url:next-redirect-request
                   status method url headers body location)
                ;; The redirected exchange is the same request and handle.
                (%auto-clear-abort state)
                (%auto-request state next-method next-url
                               :headers next-headers :body next-body
                               :max-redirects (1- max-redirects)))
            (error (e) (%auto-fail state e)))
          (%auto-finish-response state status resp-headers resp-body)))))

(defun %auto-response-callback (state method url headers body max-redirects
                                origin host)
  (lambda (status resp-headers resp-body &optional trailers)
    (declare (ignore trailers))
    (%auto-on-response state method url headers body max-redirects
                       origin host status resp-headers resp-body)))

(defun %auto-error-callback (state)
  (lambda (reason)
    (%auto-fail state reason)))

(defun %auto-exchange-callbacks (state max-redirects)
  "Return (values ON-HEADERS ON-DATA) for one AUTO exchange. Both callbacks
are held back for a redirect AUTO will follow, so the caller sees only the
final response's head and body."
  (let ((redirect-p nil)
        (on-headers (%auto-state-on-headers state))
        (on-data (%auto-state-on-data state)))
    (values
     (lambda (status headers)
       (unless (%auto-stopped-p state)
         (setf redirect-p
               (%auto-redirect-p state max-redirects status headers))
         (unless redirect-p
           (when on-headers
             (funcall on-headers status headers)))))
     (when on-data
       (lambda (data)
         (unless (or redirect-p (%auto-stopped-p state))
           (funcall on-data data)))))))

;;; ---- ALT-SVC HTTP/3 attempt ----

(defun %auto-try-alt (state method url scheme host port path alt
                      headers body max-redirects proxy-url
                      proxy-host proxy-port)
  (let ((done nil)
        (delivered nil)
        (origin (%origin-key host port)))
    (labels ((fallback ()
               (unless (%auto-stopped-p state)
                 (%auto-clear-abort state)
                 (%auto-alpn-path state method url scheme host port path
                                  headers body max-redirects proxy-url
                                  proxy-host proxy-port))))
      (multiple-value-bind (on-headers on-data)
          (%auto-exchange-callbacks state max-redirects)
        (balkort.http3:http3-request
         method (%alt-url path alt)
         :handle (%auto-state-handle state)
         :headers headers :body body :timeout nil
         :handshake-timeout 1
         :verify (%auto-state-verify state)
         :ca-certificates (%auto-state-ca-certificates state)
         :server-name (or (%auto-state-server-name state) host)
         :resolver (%auto-state-resolver state)
         :follow-redirects nil :max-redirects 0
         :on-headers on-headers
         :on-upload-progress (%auto-state-on-upload-progress state)
         :on-data on-data
         :collect-body (%auto-state-collect-body state)
         :body-limit (%auto-state-body-limit state)
         :raw-response-body (%auto-state-raw-response-body state)
         :on-request-sent (lambda (sid)
                            (declare (ignore sid))
                            (setf delivered t))
         :on-response
         (lambda (status resp-headers resp-body &optional trailers)
           (declare (ignore trailers))
           (unless (or done (%auto-stopped-p state))
             (setf done t)
             (%auto-on-response state method url headers body max-redirects
                                origin host status resp-headers resp-body)))
         :on-error
         (lambda (reason)
           (unless (or done (%auto-stopped-p state))
             (setf done t)
             ;; A failure before the request was handed to QUIC reached no
             ;; server: forget the advertisement and retry over ALPN. Once the
             ;; request was delivered a retry could duplicate it, so the error
             ;; is the answer and the advertisement is left in place. A QUIC
             ;; handshake that is still incomplete after about a second (UDP
             ;; loss on the way) is forgotten for a few minutes so later
             ;; requests do not keep waiting on it.
             (cond
               (delivered
                (%auto-fail state reason))
               ((eq reason :handshake-timeout)
                (%suppress-alt-svc origin)
                (fallback))
               (t
                (cl-cht:cht-remhash origin *alt-svc*)
                (fallback))))))))) )

;;; ---- fresh ALPN connection ----

(defstruct %auto-connect
  key
  first-state
  (waiters nil))

(defparameter *auto-connecting*
  (cl-cht:make-cht :test 'equal :size 16 :mode :auto)
  "Key -> in-progress :AUTO fresh connection, so concurrent cold requests to
one origin share a single TLS/ALPN connection instead of racing to open one
each. Keyed by pool owner and TLS target/policy.")

(defun %auto-release-connect (entry)
  "Forget ENTRY and resume its queued requests; each re-enters the cached
ALPN path, which shares the freshly pooled connection when it negotiated h2."
  (when entry
    (let ((key (%auto-connect-key entry)))
      (when (eq (cl-cht:cht-gethash key *auto-connecting*) entry)
        (cl-cht:cht-remhash key *auto-connecting*)))
    (let ((waiters (%auto-connect-waiters entry)))
      (setf (%auto-connect-waiters entry) nil)
      (dolist (waiter (nreverse waiters))
        (ignore-errors (funcall waiter))))))

(defun %auto-fresh-attempt (state method url scheme host port path
                            headers body max-redirects
                            proxy-url proxy-host proxy-port
                            connect-address connect-addresses)
  "Open one fresh connection to CONNECT-ADDRESS (the proxy when PROXY-URL is
given), offer h2 and http/1.1 through ALPN and start the request."
  (let* ((owner (%auto-state-owner state))
         (handle (%auto-state-handle state))
         (pool-conn-host (if proxy-url proxy-host host))
         (pool-conn-port (if proxy-url proxy-port port))
         (connect-key
           (cons owner
                 (balkort.http1::%https-pool-key
                  (%auto-state-server-name state) host port
                  (%auto-state-verify state)
                  (%auto-state-ca-certificates state) proxy-url)))
         (existing (cl-cht:cht-gethash connect-key *auto-connecting*)))
    (when (and existing
               (not (eq (%auto-connect-first-state existing) state)))
      ;; Another request is already opening this exact connection. Wait for
      ;; its ALPN result rather than opening a second connection.
      (let ((waiter
              (lambda ()
                (unless (%auto-stopped-p state)
                  (handler-case
                      (let ((balkort.http1:*request-handle* handle)
                            (balkort.http1::*pool-owner* owner))
                        (%auto-alpn-path state method url scheme host port path
                                         headers body max-redirects
                                         proxy-url proxy-host proxy-port))
                    (error (e) (%auto-fail state e)))))))
        (push waiter (%auto-connect-waiters existing))
        (when handle
          (let ((balkort.http1:*request-handle* handle))
            (balkort.http1:note-request-abort
             (lambda ()
               (setf (%auto-connect-waiters existing)
                     (delete waiter (%auto-connect-waiters existing)
                             :test #'eq)))))))
      (return-from %auto-fresh-attempt nil))
    (let ((connect-entry
            (or existing
                (let ((new (make-%auto-connect
                            :key connect-key :first-state state)))
                  (setf (cl-cht:cht-gethash connect-key *auto-connecting*) new)
                  new)))
          (opened nil)
          (failed nil)
          (tls-client nil)
          (raw-conn nil)
          (entry nil)
          (handler nil))
      (labels ((close-attempt-transport ()
               (cond
                 (entry
                  (ignore-errors (balkort.http1::%h1-tls-retire entry :close t)))
                 (tls-client
                  (ignore-errors
                    (cl-pnet-tls-client:tls-client-close tls-client)))
                 (raw-conn
                  (ignore-errors (cl-pnet:close-connection raw-conn)))))
             (attempt-fail (e)
               (unless (or failed opened)
                 (setf failed t)
                 (close-attempt-transport)
                 (cond
                   ((%auto-stopped-p state)
                    (%auto-release-connect connect-entry))
                   ((and connect-addresses
                         (not (%auto-stopped-p state)))
                    (%auto-fresh-attempt
                     state method url scheme host port path headers body
                     max-redirects proxy-url proxy-host proxy-port
                     (first connect-addresses) (rest connect-addresses)))
                   (t
                    (%auto-release-connect connect-entry)
                    (%auto-fail state e)))))
             (abort-attempt ()
               (close-attempt-transport)
               (%auto-release-connect connect-entry))
             (dispatch-data (data)
               (cond
                 (entry
                  (balkort.http1::%h1-tls-on-data entry data))
                 (handler
                  (funcall handler :data data))))
             (dispatch-error (e)
               (cond
                 (entry
                  (balkort.http1::%h1-tls-on-error entry e))
                 (handler
                  (funcall handler :error e))
                 (t (attempt-fail e))))
             (dispatch-close (reason)
               (cond
                 (entry
                  (balkort.http1::%h1-tls-on-close entry reason))
                 (handler
                  (funcall handler :close reason))
                 (t
                  (unless (or failed opened)
                    (attempt-fail
                     (make-condition
                      'simple-error :format-control "connection closed"))))))
             (on-open (client alpn)
               (setf opened t
                     tls-client client)
               (cond
                 ((or (%auto-stopped-p state) failed)
                  (ignore-errors
                    (cl-pnet-tls-client:tls-client-close client)))
                 (t
                  (handler-case
                      (let* ((version (if (string-equal alpn "h2") :2 :1.1))
                             (origin (%origin-key host port)))
                        (setf (cl-cht:cht-gethash origin *negotiated-version*)
                              version)
                        (multiple-value-bind (on-headers on-data)
                            (%auto-exchange-callbacks state max-redirects)
                          (let ((response-cb
                                  (%auto-response-callback
                                   state method url headers body max-redirects
                                   origin host))
                                (error-cb (%auto-error-callback state)))
                            (if (eq version :2)
                                (let ((balkort.http1:*request-handle* handle)
                                      (balkort.http1::*pool-owner* owner))
                                  (setf handler
                                        (balkort.http2:http2-request-on-client
                                         client method host port path
                                         :headers headers :body body
                                         :on-response response-cb
                                         :on-error error-cb
                                         :on-headers on-headers
                                         :on-upload-progress
                                         (%auto-state-on-upload-progress state)
                                         :collect-body (%auto-state-collect-body state)
                                         :body-limit (%auto-state-body-limit state)
                                         :on-data on-data
                                         :timeout nil
                                         :cookie-jar (%auto-state-cookie-jar state)
                                         :verify (%auto-state-verify state)
                                         :ca-certificates
                                         (%auto-state-ca-certificates state)
                                         :server-name (%auto-state-server-name state)
                                         :follow-redirects nil :max-redirects 0
                                         :retries 0
                                         :handle handle
                                         :close-on-sole-cancel t
                                         :raw-response-body
                                         (%auto-state-raw-response-body state)
                                         :proxy-url proxy-url
                                         :conn-host pool-conn-host
                                         :conn-port pool-conn-port)))
                                (let* ((pool-key
                                         (balkort.http1::%https-pool-key
                                          (%auto-state-server-name state) host port
                                          (%auto-state-verify state)
                                          (%auto-state-ca-certificates state)
                                          proxy-url))
                                       (new-entry
                                         (balkort.http1::%make-h1-tls-entry
                                          :key pool-key :owner owner))
                                       (settled-early nil)
                                       (h1-handler nil))
                                  (setf entry new-entry
                                        (balkort.http1::h1-tls-entry-client entry)
                                        client)
                                  (let ((balkort.http1::*pool-owner* owner))
                                    (setf h1-handler
                                          (balkort.http1:http1-request-on-client
                                           client method host port path
                                           :headers headers :body body
                                           :on-response response-cb
                                           :on-error error-cb
                                           :on-headers on-headers
                                           :on-upload-progress
                                           (%auto-state-on-upload-progress state)
                                           :collect-body (%auto-state-collect-body state)
                                           :body-limit (%auto-state-body-limit state)
                                           :on-data on-data
                                           :timeout nil
                                           :cookie-jar (%auto-state-cookie-jar state)
                                           :verify (%auto-state-verify state)
                                           :keep-alive (%auto-state-keep-alive state)
                                           :handle handle
                                           :raw-response-body
                                           (%auto-state-raw-response-body state)
                                           :on-settled
                                           (lambda (reusable)
                                             (setf settled-early t
                                                   (balkort.http1::h1-tls-entry-handler
                                                    entry)
                                                   nil)
                                             (if (and reusable
                                                      (%auto-state-keep-alive state)
                                                      (not (balkort.http1::h1-tls-entry-closed
                                                            entry))
                                                      (not (%auto-stopped-p state)))
                                                 (balkort.http1::%tls-pool-put entry)
                                                 (balkort.http1::%h1-tls-retire
                                                  entry :close t))))))
                                  (unless settled-early
                                    (setf (balkort.http1::h1-tls-entry-handler entry)
                                          h1-handler)))))))
                    (error (e)
                      (setf failed t)
                      (close-attempt-transport)
                      (unless (%auto-stopped-p state)
                        (%auto-fail state e))))
                  (%auto-release-connect connect-entry))))
             (tls-callbacks ()
               (list
                :verify-mode (if (%auto-state-verify state) :peer :none)
                :ca-certificates
                (when (%auto-state-verify state)
                  (%default-ca-certificates
                   (%auto-state-ca-certificates state)))
                :hostname (or (%auto-state-server-name state) host)
                :alpn '("h2" "http/1.1")
                :timeout nil
                :on-open #'on-open
                :on-data (lambda (c data)
                           (declare (ignore c))
                           (dispatch-data data))
                :on-error (lambda (c e)
                            (declare (ignore c))
                            (dispatch-error e))
                :on-close (lambda (c r)
                            (declare (ignore c))
                            (dispatch-close r)))))
      ;; Install cancellation/abort for this attempt before any I/O starts.
      (let ((balkort.http1:*request-handle* handle))
        (when handle
          (balkort.http1:note-request-abort #'abort-attempt)))
      (cond
        ((or (%auto-stopped-p state) failed)
         (%auto-release-connect connect-entry)
         nil)
        (proxy-url
         (setf raw-conn
               (cl-pnet:tcp-connect
                (or connect-address proxy-host) proxy-port
                :on-connect
                (lambda (conn)
                  (setf raw-conn conn)
                  (cond
                    ((or (%auto-stopped-p state) failed)
                     (ignore-errors (cl-pnet:close-connection conn)))
                    (t
                     (balkort.http1:proxy-connect-on-connection
                      conn proxy-url host port
                      (lambda (connection)
                        (declare (ignore connection))
                        (unless (or (%auto-stopped-p state) failed)
                          (handler-case
                              (let ((client
                                      (apply
                                       #'cl-pnet-tls-client:make-tls-client-on-connection
                                       conn (tls-callbacks))))
                                (setf tls-client client)
                                (when (%auto-stopped-p state)
                                  (close-attempt-transport)))
                            (error (e) (attempt-fail e)))))
                      (lambda (reason)
                        (setf raw-conn nil)
                        (attempt-fail reason))))))
                :on-error #'attempt-fail))
         (when (%auto-stopped-p state)
           (close-attempt-transport)
           (%auto-release-connect connect-entry)))
        (t
         (handler-case
             (setf tls-client
                   (apply #'cl-pnet-tls-client:make-tls-client
                          connect-address port (tls-callbacks)))
           (error (e) (attempt-fail e)))
         (when (%auto-stopped-p state)
           (close-attempt-transport)
           (%auto-release-connect connect-entry))))
      nil))))

(defun %auto-http1-dispatch (state method url headers body max-redirects
                              host port)
  "Dispatch one plain-HTTP exchange for the shared AUTO request STATE."
  (let ((balkort.http1:*request-handle* (%auto-state-handle state))
        (balkort.http1::*pool-owner* (%auto-state-owner state))
        (origin (%origin-key host port)))
    (multiple-value-bind (on-headers on-data)
        (%auto-exchange-callbacks state max-redirects)
      (%dispatch :1.1 method url
                 :headers headers :body body
                 :on-response
                 (%auto-response-callback
                  state method url headers body max-redirects
                  origin host)
                 :on-error (%auto-error-callback state)
                 :on-headers on-headers
                 :on-upload-progress (%auto-state-on-upload-progress state)
                 :collect-body (%auto-state-collect-body state)
                 :body-limit (%auto-state-body-limit state)
                 :timeout nil
                 :cookie-jar (%auto-state-cookie-jar state)
                 :verify (%auto-state-verify state)
                 :on-data on-data
                 :proxy (%auto-state-proxy state)
                 :keep-alive (%auto-state-keep-alive state)
                 :follow-redirects nil
                 :max-redirects 0
                 :retries (%auto-state-retries state)
                 :ca-certificates (%auto-state-ca-certificates state)
                 :server-name (%auto-state-server-name state)
                 :resolver (%auto-state-resolver state)
                 :raw-response-body (%auto-state-raw-response-body state)))))

(defun %auto-alpn-path (state method url scheme host port path headers body
                        max-redirects proxy-url proxy-host proxy-port)
  (unless (%auto-stopped-p state)
    (let* ((origin (%origin-key host port))
           (cached (cl-cht:cht-gethash origin *negotiated-version*))
           (conn-host (if proxy-url proxy-host host)))
      (cond
        ((%auto-stopped-p state) nil)
        ((eql cached :1.1)
         (%auto-http1-dispatch state method url headers body max-redirects
                               host port))
        (cached
         (let ((balkort.http1:*request-handle* (%auto-state-handle state))
               (balkort.http1::*pool-owner* (%auto-state-owner state)))
           (multiple-value-bind (on-headers on-data)
               (%auto-exchange-callbacks state max-redirects)
             (%dispatch :2 method url
                        :headers headers :body body
                        :on-response
                        (%auto-response-callback
                         state method url headers body max-redirects
                         origin host)
                        :on-error (%auto-error-callback state)
                        :on-headers on-headers
                        :on-upload-progress (%auto-state-on-upload-progress state)
                        :collect-body (%auto-state-collect-body state)
                        :body-limit (%auto-state-body-limit state)
                        :timeout nil
                        :cookie-jar (%auto-state-cookie-jar state)
                        :verify (%auto-state-verify state)
                        :on-data on-data
                        :proxy (%auto-state-proxy state)
                        :keep-alive (%auto-state-keep-alive state)
                        :follow-redirects nil
                        :max-redirects 0
                        :retries (%auto-state-retries state)
                        :ca-certificates (%auto-state-ca-certificates state)
                        :server-name (%auto-state-server-name state)
                        :resolver (%auto-state-resolver state)
                        :raw-response-body
                        (%auto-state-raw-response-body state)))))
        ((not (burzay:numeric-address-p conn-host))
         (burzay:resolve-host-addresses
          conn-host
          (lambda (addresses)
            (unless (%auto-stopped-p state)
              (%auto-fresh-attempt
               state method url scheme host port path headers body
               max-redirects proxy-url proxy-host proxy-port
               (first addresses) (rest addresses))))
          (lambda (e) (%auto-fail state e))
          :resolver (%auto-state-resolver state)))
        (t
         (%auto-fresh-attempt
          state method url scheme host port path headers body
          max-redirects proxy-url proxy-host proxy-port
          conn-host nil))))))

(defun %auto-request (state method url &key headers body max-redirects)
  (unless (%auto-stopped-p state)
    (handler-case
        (multiple-value-bind (scheme host port path)
            (balkort.url:parse-url url)
          (cond
            ((%auto-stopped-p state) nil)
            ((not (string-equal scheme "https"))
             ;; A redirect may leave HTTPS for plain HTTP: the AUTO state
             ;; still owns the timeout and redirect policy, but the exchange
             ;; itself is HTTP/1.1 over TCP.
             (%auto-clear-abort state)
             (%auto-http1-dispatch state method url headers body max-redirects
                                   host port))
            (t
             (let* ((proxy-url (balkort.url:proxy-for-url
                                url (%auto-state-proxy state)))
                    (proxy-parts
                      (when proxy-url
                        (multiple-value-list
                         (balkort.url:parse-url proxy-url))))
                    (proxy-host (nth 1 proxy-parts))
                    (proxy-port (nth 2 proxy-parts))
                    (origin (%origin-key host port))
                    (alt (%alt-svc-fresh origin)))
               (cond
                 ((%auto-stopped-p state) nil)
                 ;; HTTP/3 does not go through the HTTP CONNECT proxy path;
                 ;; never bypass a configured proxy for an Alt-Svc origin.
                 ((and alt (null proxy-url))
                  (%auto-try-alt state method url scheme host port path alt
                                 headers body max-redirects proxy-url
                                 proxy-host proxy-port))
                 (t
                  (%auto-alpn-path state method url scheme host port path
                                   headers body max-redirects proxy-url
                                   proxy-host proxy-port)))))))
      (error (e) (%auto-fail state e)))))

(defun loop-of (&optional (loop (cl-pnet:current-loop)))
  "The cl-pnet event loop this thread belongs to, for callee-loop binding."
  loop)

(defun %auto-start (method url &key headers body on-response on-error
                                 on-headers on-upload-progress (collect-body t)
                                 (body-limit cl-http1-codec:+default-body-limit+)
                                 timeout
                                 cookie-jar verify on-data proxy keep-alive
                                 follow-redirects max-redirects retries
                                 ca-certificates server-name resolver
                                 raw-response-body)
  (let* ((handle (or *request-handle* (balkort.http1::make-request-handle)))
         (state (make-%auto-state
                 :owner (or balkort.http1::*pool-owner* (loop-of))
                 :handle handle
                 :timeout timeout
                 :on-response on-response
                 :on-error on-error
                 :on-headers on-headers
                 :on-data on-data
                 :on-upload-progress on-upload-progress
                 :collect-body collect-body
                 :body-limit body-limit
                 :cookie-jar cookie-jar
                 :verify verify
                 :proxy proxy
                 :keep-alive keep-alive
                 :follow-redirects follow-redirects
                 :retries retries
                 :ca-certificates ca-certificates
                 :server-name server-name
                 :resolver resolver
                 :raw-response-body raw-response-body)))
    (when (and timeout (plusp timeout))
      (setf (%auto-state-timer state)
            (cl-pnet:timer-start
             timeout 0
             (lambda () (%auto-timeout state)))))
    (let ((balkort.http1:*request-handle* handle)
          (balkort.http1::*pool-owner* (%auto-state-owner state)))
      (%auto-request state method url
                     :headers headers :body body
                     :max-redirects max-redirects))))

(defun cancel-request (handle)
  "Cancel the request HANDLE (what HTTP-REQUEST returned): none of its
callbacks runs after this. Over HTTP/1.1 its connection is closed; over
HTTP/2 its stream is reset with RST_STREAM (the connection stays for other
streams); over HTTP/3 the request is cancelled and its connection closed.
Idempotent; call it on the loop's thread."
  (when (and handle (not (request-handle-cancelled handle)))
    (setf (request-handle-cancelled handle) t)
    (let ((abort (balkort.http1::request-handle-abort handle)))
      (setf (balkort.http1::request-handle-abort handle) nil)
      (when abort (ignore-errors (funcall abort)))))
  nil)

(defun http-request (method url &key headers body on-response on-error
                                   on-headers on-upload-progress on-data
                                   (collect-body t)
                                   (body-limit cl-http1-codec:+default-body-limit+)
                                   timeout cookie-jar (verify t) proxy
                                   (keep-alive t) (follow-redirects t)
                                   (max-redirects 5) (retries 0)
                                   (version :auto) ca-certificates server-name resolver
                                   raw-response-body)
  "Unified async HTTP request. Returns a REQUEST-HANDLE for CANCEL-REQUEST.

VERSION is :AUTO (default), :1.1, :2 or :3. :AUTO offers \"h2\" and
\"http/1.1\" through TLS ALPN over HTTPS, speaks the result, and follows an
Alt-Svc HTTP/3 advertisement on later requests; over HTTP it uses HTTP/1.1.
:1.1, :2 and :3 pin the protocol.

HTTP/3 follows redirects when :FOLLOW-REDIRECTS is true, within
:MAX-REDIRECTS and the same one-timeout/one-handle policy; it does not take a
cookie jar, proxy or keep-alive policy in this client, so only the
connection-level keywords (:TIMEOUT, :VERIFY) apply to it besides redirects.

:VERIFY (default T) checks the server's certificate against the system CA
bundle, or :CA-CERTIFICATES, and its name; :VERIFY NIL accepts any
certificate and is for tests and known self-signed peers only.

:ON-HEADERS, when given, is called once with (STATUS HEADERS) when the final
response status and headers are known, before any ON-DATA. Interim 1xx
responses and redirects that are followed do not call it; bodyless responses
do. Cancelling from inside it stops every later callback, and no retry
happens once it was called.

:ON-UPLOAD-PROGRESS, when given, is called with (SENT TOTAL) as the
request body is handed to the connection; TOTAL is the body's octet count
and the last call has SENT equal to TOTAL. It is not called without a body.

:COLLECT-BODY (default T) may be NIL when the caller consumes the body through
:ON-DATA; then the body is not accumulated, ON-RESPONSE receives NIL, and
:BODY-LIMIT does not apply.

:BODY-LIMIT caps the collected response body (default 256 MiB); a larger body
fails the request with an error whose message says \"body exceeds\".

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
         (on-headers (and on-headers
                          (lambda (&rest args)
                            (unless (request-handle-cancelled handle)
                              (apply on-headers args)))))
         (on-upload-progress
          (and on-upload-progress
               (lambda (&rest args)
                 (unless (request-handle-cancelled handle)
                   (apply on-upload-progress args)))))
         (on-data (and on-data
                       (lambda (&rest args)
                         (unless (request-handle-cancelled handle)
                           (apply on-data args))))))
    (handler-case
        (%http-request-start method url version
                             :headers headers :body body
                             :on-response on-response :on-error on-error
                             :on-headers on-headers
                             :on-upload-progress on-upload-progress
                             :collect-body collect-body
                             :body-limit body-limit
                             :timeout timeout :cookie-jar cookie-jar :verify verify
                             :on-data on-data :proxy proxy :keep-alive keep-alive
                             :follow-redirects follow-redirects
                             :max-redirects max-redirects :retries retries
                             :ca-certificates ca-certificates
                             :server-name server-name :resolver resolver
                             :raw-response-body raw-response-body)
      (error (e)
        (unless (request-handle-cancelled handle)
          (when on-error (funcall on-error e)))))
    handle))

(defun %http-request-start (method url version &key headers body on-response on-error
                                                  on-headers on-upload-progress
                                                  (collect-body t)
                                                  (body-limit cl-http1-codec:+default-body-limit+)
                                                  timeout cookie-jar verify on-data proxy
                                                  keep-alive follow-redirects
                                                  max-redirects retries
                                                  ca-certificates server-name resolver
                                                  raw-response-body)
  "Start the exchange for HTTP-REQUEST, which made the handle."
  (if (eq version :auto)
      (%auto-start method url
                   :headers headers :body body
                   :on-response on-response :on-error on-error
                   :on-headers on-headers
                   :on-upload-progress on-upload-progress
                   :collect-body collect-body
                   :body-limit body-limit
                   :timeout timeout :cookie-jar cookie-jar :verify verify
                   :on-data on-data :proxy proxy :keep-alive keep-alive
                   :follow-redirects follow-redirects
                   :max-redirects max-redirects :retries retries
                   :ca-certificates ca-certificates
                   :server-name server-name
                   :resolver resolver
                   :raw-response-body raw-response-body)
      (%dispatch version method url
                 :headers headers :body body
                 :on-response on-response :on-error on-error
                 :on-headers on-headers
                 :on-upload-progress on-upload-progress
                 :collect-body collect-body
                 :body-limit body-limit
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

(defun http-get (url &key headers on-response on-error on-headers on-upload-progress
                         (collect-body t)
                         (body-limit cl-http1-codec:+default-body-limit+)
                         timeout cookie-jar (verify t)
                         on-data proxy (keep-alive t) (follow-redirects t)
                         (max-redirects 5) (version :auto) ca-certificates server-name resolver)
  (http-request "GET" url :headers headers :on-response on-response
                :on-error on-error :on-headers on-headers
                :on-upload-progress on-upload-progress
                :collect-body collect-body :body-limit body-limit
                :timeout timeout :cookie-jar cookie-jar
                :verify verify :on-data on-data :proxy proxy
                :keep-alive keep-alive :follow-redirects follow-redirects
                :max-redirects max-redirects :version version :ca-certificates ca-certificates :server-name server-name :resolver resolver))

(defun http-post (url &key headers body on-response on-error on-headers on-upload-progress
                          (collect-body t)
                          (body-limit cl-http1-codec:+default-body-limit+)
                          timeout cookie-jar
                          (verify t) on-data proxy (keep-alive t) (follow-redirects t)
                          (max-redirects 5) (version :auto) ca-certificates server-name resolver)
  (http-request "POST" url :headers headers :body body
                :on-response on-response :on-error on-error
                :on-headers on-headers
                :on-upload-progress on-upload-progress
                :collect-body collect-body
                :body-limit body-limit
                :timeout timeout :cookie-jar cookie-jar :verify verify
                :on-data on-data :proxy proxy :keep-alive keep-alive
                :follow-redirects follow-redirects
                :max-redirects max-redirects :version version :ca-certificates ca-certificates :server-name server-name :resolver resolver))

(defun http-head (url &key headers on-response on-error on-headers on-upload-progress
                          (collect-body t)
                          (body-limit cl-http1-codec:+default-body-limit+)
                          timeout cookie-jar (verify t)
                          on-data proxy (keep-alive t) (follow-redirects t)
                          (max-redirects 5) (version :auto) ca-certificates server-name resolver)
  (http-request "HEAD" url :headers headers :on-response on-response
                :on-error on-error :on-headers on-headers
                :on-upload-progress on-upload-progress
                :collect-body collect-body :body-limit body-limit
                :timeout timeout :cookie-jar cookie-jar
                :verify verify :on-data on-data :proxy proxy
                :keep-alive keep-alive :follow-redirects follow-redirects
                :max-redirects max-redirects :version version :ca-certificates ca-certificates :server-name server-name :resolver resolver))

(defun http-put (url &key headers body on-response on-error on-headers on-upload-progress
                         (collect-body t)
                         (body-limit cl-http1-codec:+default-body-limit+)
                         timeout cookie-jar
                         (verify t) on-data proxy (keep-alive t) (follow-redirects t)
                         (max-redirects 5) (version :auto) ca-certificates server-name resolver)
  (http-request "PUT" url :headers headers :body body
                :on-response on-response :on-error on-error
                :on-headers on-headers
                :on-upload-progress on-upload-progress
                :collect-body collect-body
                :body-limit body-limit
                :timeout timeout :cookie-jar cookie-jar :verify verify
                :on-data on-data :proxy proxy :keep-alive keep-alive
                :follow-redirects follow-redirects
                :max-redirects max-redirects :version version :ca-certificates ca-certificates :server-name server-name :resolver resolver))

(defun http-delete (url &key headers body on-response on-error on-headers on-upload-progress
                            (collect-body t)
                            (body-limit cl-http1-codec:+default-body-limit+)
                            timeout cookie-jar
                            (verify t) on-data proxy (keep-alive t) (follow-redirects t)
                            (max-redirects 5) (version :auto) ca-certificates server-name resolver)
  (http-request "DELETE" url :headers headers :body body
                :on-response on-response :on-error on-error
                :on-headers on-headers
                :on-upload-progress on-upload-progress
                :collect-body collect-body
                :body-limit body-limit
                :timeout timeout :cookie-jar cookie-jar :verify verify
                :on-data on-data :proxy proxy :keep-alive keep-alive
                :follow-redirects follow-redirects
                :max-redirects max-redirects :version version :ca-certificates ca-certificates :server-name server-name :resolver resolver))
