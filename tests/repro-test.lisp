(in-package #:balkort/tests)
(in-suite balkort-suite)

;;; Reproduction tests for the defects found in the client audit. Each test
;;; fails on the code before the corresponding fix and passes after it.

;;; ---- helpers ----

(defvar *raw-teardown* nil)

(defun teardown-after (thunk)
  (push thunk *raw-teardown*))

(defmacro with-raw-loop (&body body)
  "Run BODY with a fresh event loop; tear down the raw servers created in it."
  `(let ((*raw-teardown* nil))
     (let ((loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                        :name "balkort-repro-loop")))
       (sleep 0.3)
       (unwind-protect
            (progn
              (clrhash balkort::*negotiated-version*)
              (clrhash balkort::*alt-svc*)
              ,@body)
         (dolist (thunk (reverse *raw-teardown*))
           (ignore-errors (funcall thunk)))
         (ignore-errors (cl-pnet:event-loop-stop))
         (ignore-errors (bt:join-thread loop-thread))))))

(defun bytes (string)
  (map '(vector (unsigned-byte 8)) #'char-code string))

(defparameter +crlf+ (format nil "~C~C" #\Return #\Linefeed))

(defun http1-response (status headers body)
  "A raw HTTP/1.1 response. HEADERS is a list of (name . value)."
  (with-output-to-string (s)
    (format s "HTTP/1.1 ~A~A" status +crlf+)
    (dolist (h headers)
      (format s "~A: ~A~A" (car h) (cdr h) +crlf+))
    (format s "~A~A" +crlf+ body)))

(defun raw-h1-responder (response &key (close t))
  (lambda (conn buf)
    (declare (ignore buf))
    (cl-pnet:send-data conn response)
    (when close (cl-pnet:close-connection conn))
    nil))

(defun raw-h1-server (answer)
  "ANSWER is called with (CONN REQUEST-BYTES) once per connection, after the
request head arrives. Returns the port."
  (let* ((listener
           (cl-pnet:make-tcp-listener
            "127.0.0.1" 0
            :on-accept
            (lambda (conn)
              (let ((buf (make-array 0 :element-type '(unsigned-byte 8)
                                       :adjustable t :fill-pointer 0))
                    (answered nil))
                (cl-pnet:on-data
                 conn
                 (lambda (octets)
                   (when octets
                     (loop for b across octets do (vector-push-extend b buf))
                     (when (and (not answered)
                                (search #(13 10 13 10) buf))
                       (setf answered t)
                       (funcall answer conn buf)))))))))
         (port (cl-pnet:listener-bound-port listener)))
    (teardown-after (lambda () (ignore-errors (cl-pnet:tcp-listen-close listener))))
    port))

(defun request-path (buf)
  (let* ((text (map 'string #'code-char buf))
         (first-space (position #\Space text))
         (second-space (and first-space (position #\Space text :start (1+ first-space)))))
    (if (and first-space second-space)
        (subseq text (1+ first-space) second-space)
        "/")))

(defun request-header (buf name)
  "Value of header NAME in the raw request BUF, or NIL."
  (let* ((text (map 'string #'code-char buf))
         (needle (concatenate 'string +crlf+ name ":"))
         (pos (search needle text :test #'char-equal)))
    (when pos
      (let* ((start (+ pos (length needle)))
             (end (or (search +crlf+ text :start start) (length text))))
        (string-trim '(#\Space #\Tab) (subseq text start end))))))

(defun start-app-server (app &key (alpn '("http/1.1")))
  (pesekey.server:start-tls-server
   :address "127.0.0.1" :port 0
   :cert-path (cert "server-cert.pem")
   :key-path (cert "server-key.pem")
   :alpn alpn
   :app app))

(defmacro with-app-loop ((server app &key alpn) &body body)
  `(let ((,server (start-app-server ,app ,@(when alpn `(:alpn ,alpn)))))
     (let ((loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                        :name "balkort-repro-loop")))
       (sleep 0.3)
       (unwind-protect
            (let ((port (cl-pnet-tls-server:tls-server-port ,server)))
              (declare (ignorable port))
              (clrhash balkort::*negotiated-version*)
              (clrhash balkort::*alt-svc*)
              ,@body)
         (ignore-errors (pesekey.server:stop-tls-server ,server))
         (ignore-errors (cl-pnet:event-loop-stop))
         (ignore-errors (bt:join-thread loop-thread))))))

;;; ---- HTTP/1.1 ----

(test h1-head-keep-alive
  "A HEAD response carries Content-Length but no body. Waiting for that body
on a kept-alive connection hangs until the timeout."
  (with-raw-loop
    (let* ((response (bytes (http1-response
                             "200 OK"
                             (list (cons "Content-Length" "5")
                                   (cons "Connection" "keep-alive"))
                             "")))
           (port (raw-h1-server (raw-h1-responder response :close nil)))
           (status nil) (body nil) (error nil))
      (balkort:http-head (format nil "http://127.0.0.1:~A/" port)
                         :version :1.1 :keep-alive t :timeout 2
                         :follow-redirects nil
                         :on-response (lambda (s h b &optional tr)
                                        (declare (ignore h tr))
                                        (setf status s body b))
                         :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error)) 3))
      (is (null error))
      (is (eql 200 status))
      (is (equal "" (or body ""))))))

(test h1-chunked
  "Transfer-Encoding: chunked is decoded into the entity body."
  (with-raw-loop
    (let* ((response (bytes (http1-response
                             "200 OK"
                             (list (cons "Transfer-Encoding" "chunked")
                                   (cons "Connection" "close"))
                             (format nil "5~C~Chello~C~C6~C~C world~C~C0~C~C~C~C"
                                     #\Return #\Linefeed #\Return #\Linefeed
                                     #\Return #\Linefeed #\Return #\Linefeed
                                     #\Return #\Linefeed #\Return #\Linefeed))))
           (port (raw-h1-server (raw-h1-responder response)))
           (status nil) (body nil) (error nil))
      (balkort:http-get (format nil "http://127.0.0.1:~A/" port)
                        :version :1.1 :keep-alive nil :timeout 2
                        :follow-redirects nil
                        :on-response (lambda (s h b &optional tr)
                                       (declare (ignore h tr))
                                       (setf status s body b))
                        :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error)) 3))
      (is (null error))
      (is (eql 200 status))
      (is (equal "hello world" body)))))

(test h1-no-content-keep-alive
  "204 has no body even with keep-alive, so it must complete without waiting
for a close."
  (with-raw-loop
    (let* ((response (bytes (http1-response
                             "204 No Content"
                             (list (cons "Connection" "keep-alive"))
                             "")))
           (port (raw-h1-server (raw-h1-responder response :close nil)))
           (status nil) (body nil) (error nil))
      (balkort:http-get (format nil "http://127.0.0.1:~A/" port)
                        :version :1.1 :keep-alive t :timeout 2
                        :follow-redirects nil
                        :on-response (lambda (s h b &optional tr)
                                       (declare (ignore h tr))
                                       (setf status s body b))
                        :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error)) 3))
      (is (null error))
      (is (eql 204 status))
      (is (equal "" (or body ""))))))

(test h1-relative-redirect
  "Location without a leading slash is relative to the current path, not a
host name."
  (with-raw-loop
    (let* ((ok (bytes (http1-response
                       "200 OK"
                       (list (cons "Content-Length" "2")
                             (cons "Connection" "close"))
                       "ok")))
           (redirect (bytes (http1-response
                             "302 Found"
                             (list (cons "Location" "next")
                                   (cons "Content-Length" "0")
                                   (cons "Connection" "close"))
                             "")))
           (port (raw-h1-server
                  (lambda (conn buf)
                    (if (string= (request-path buf) "/next")
                        (cl-pnet:send-data conn ok)
                        (cl-pnet:send-data conn redirect))
                    (cl-pnet:close-connection conn)
                    nil)))
           (status nil) (body nil) (error nil))
      (balkort:http-get (format nil "http://127.0.0.1:~A/start" port)
                        :version :1.1 :keep-alive nil :timeout 3
                        :on-response (lambda (s h b &optional tr)
                                       (declare (ignore h tr))
                                       (setf status s body b))
                        :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error)) 5))
      (is (null error))
      (is (eql 200 status))
      (is (equal "ok" body)))))

(test h1-https-redirect-keeps-scheme
  "A path-relative redirect on an HTTPS URL stays HTTPS."
  (let ((app (lambda (env)
               (if (string= (getf env :path-info) "/next")
                   '(200 (:content-type "text/plain") ("ok"))
                   '(302 (:location "/next") ())))))
    (with-app-loop (server app)
      (let ((status nil) (body nil) (error nil)
            (url (format nil "https://127.0.0.1:~A/start" port)))
        (balkort:http-get url
                          :version :1.1 :verify nil :timeout 3
                          :on-response (lambda (s h b &optional tr)
                                         (declare (ignore h tr))
                                         (setf status s body b))
                          :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or status error)) 5))
        (is (null error))
        (is (eql 200 status))
        (is (equal "ok" body))))))

(test h1-https-on-data
  "The direct HTTPS/1.1 entry point delivers response chunks through ON-DATA."
  (with-server-and-loop (server :alpn '("http/1.1"))
    (let ((chunks nil) (status nil) (error nil)
          (url (format nil "https://127.0.0.1:~A/" port)))
      (balkort.http1:http1-request
       "GET" url
       :verify nil :timeout 3 :follow-redirects nil
       :on-data (lambda (chunk) (push (map 'string #'code-char chunk) chunks))
       :on-response (lambda (s h b &optional tr)
                      (declare (ignore h tr))
                      (setf status s))
       :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error)) 4))
      (is (null error))
      (is (eql 200 status))
      (is (some (lambda (s) (search "ok" s)) chunks)))))

;;; ---- custom CA and SNI ----

(test h1-custom-ca-and-server-name
  "HTTPS/1.1 verifies against a caller-supplied CA and a server name that
differs from the connect address."
  (with-server-and-loop (server :alpn '("http/1.1"))
    (let ((status nil) (error nil)
          (url (format nil "https://127.0.0.1:~A/" port)))
      (balkort.http1:http1-request
       "GET" url
       :verify t :ca-certificates (cert "server-cert.pem")
       :server-name "localhost" :timeout 3 :follow-redirects nil
       :on-response (lambda (s h b &optional tr)
                      (declare (ignore h b tr))
                      (setf status s))
       :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error)) 4))
      (is (null error))
      (is (eql 200 status)))))

(test h2-custom-ca-and-server-name
  "HTTP/2 verifies against a caller-supplied CA and a server name that
differs from the connect address."
  (with-server-and-loop (server :alpn '("h2"))
    (let ((status nil) (error nil)
          (url (format nil "https://127.0.0.1:~A/" port)))
      (balkort.http2:http2-request
       "GET" url
       :verify t :ca-certificates (cert "server-cert.pem")
       :server-name "localhost" :timeout 3 :follow-redirects nil
       :on-response (lambda (s h b &optional tr)
                      (declare (ignore h b tr))
                      (setf status s))
       :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error)) 4))
      (is (null error))
      (is (eql 200 status)))))
