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
  `(let ((,server (start-app-server ,app ,@(when alpn `(:alpn ',alpn)))))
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

;;; ---- HTTP/2 raw-server helpers ----

(defparameter +h2-preface+
  (bytes (format nil "PRI * HTTP/2.0~C~C~C~CSM~C~C~C~C"
                 #\Return #\Newline #\Return #\Newline
                 #\Return #\Newline #\Return #\Newline)))

(defun parse-h2-frames (buf)
  (let ((pos 0) (frames nil))
    (loop
      (multiple-value-bind (frame consumed)
          (handler-case (balkort.h2:try-decode-frame buf pos)
            (error () (values nil 0)))
        (unless (and frame (plusp consumed)) (return))
        (push (list :type (balkort.h2:http2-frame-type frame)
                    :flags (balkort.h2:http2-frame-flags frame)
                    :stream-id (balkort.h2:http2-frame-stream-id frame)
                    :length (balkort.h2:http2-frame-length frame)
                    :payload (balkort.h2:http2-frame-payload frame))
              frames)
        (incf pos consumed)))
    (values (nreverse frames) (subseq buf pos))))

(defun make-h2-accumulator (on-frames)
  (let ((buf (make-array 0 :element-type '(unsigned-byte 8)
                           :adjustable t :fill-pointer 0)))
    (lambda (srv conn plain)
      (loop for b across plain do (vector-push-extend b buf))
      (let ((plen (length +h2-preface+)))
        (when (and (>= (length buf) plen)
                   (equalp (subseq buf 0 plen) +h2-preface+))
          (let ((n (length buf)))
            (loop for i from 0 below (- n plen)
                  do (setf (aref buf i) (aref buf (+ i plen))))
            (setf (fill-pointer buf) (- n plen)))))
      (multiple-value-bind (frames rest) (parse-h2-frames buf)
        ;; Keep BUF adjustable: a SUBSEQ here would turn it into a simple
        ;; vector and the next callback's vector-push-extend would fail.
        (setf (fill-pointer buf) 0)
        (loop for b across rest do (vector-push-extend b buf))
        (funcall on-frames srv conn frames)))))

(defun raw-h2-server (scenario)
  (let* ((server (cl-pnet-tls-server:make-tls-server
                  :address "127.0.0.1" :port 0
                  :cert-path (cert "server-cert.pem")
                  :key-path (cert "server-key.pem")
                  :alpn '("h2")
                  :on-data (lambda (srv conn alpn plain)
                             (declare (ignore alpn))
                             (funcall scenario srv conn plain))))
         (port (cl-pnet-tls-server:tls-server-port server)))
    (teardown-after (lambda () (ignore-errors (cl-pnet-tls-server:close-tls-server server))))
    port))

(defun send-h2-frame (srv conn frame)
  (cl-pnet-tls-server:tls-server-send srv conn (balkort.h2:encode-frame frame)))

(defun send-h2-response (srv conn stream-id body &key split)
  (let* ((hpack (balkort.hpack:make-hpack-context))
         (block (balkort.hpack:encode-headers
                 hpack (list (list ":status" "200")
                             (list "content-type" "text/plain"))))
         (body-bytes (bytes body)))
    (cond
      (split
       (let ((mid (max 1 (floor (length block) 2))))
         (send-h2-frame srv conn
                        (balkort.h2:make-frame balkort.h2:+frame-headers+ stream-id
                                               (subseq block 0 mid) 0))
         (send-h2-frame srv conn
                        (balkort.h2:make-frame balkort.h2:+frame-continuation+ stream-id
                                               (subseq block mid)
                                               balkort.h2:+flag-end-headers+))
         (send-h2-frame srv conn
                        (balkort.h2:make-frame balkort.h2:+frame-data+ stream-id
                                               body-bytes balkort.h2:+flag-end-stream+))))
      (t
       (send-h2-frame srv conn
                      (balkort.h2:make-frame balkort.h2:+frame-headers+ stream-id
                                             block balkort.h2:+flag-end-headers+))
       (send-h2-frame srv conn
                      (balkort.h2:make-frame balkort.h2:+frame-data+ stream-id
                                             body-bytes balkort.h2:+flag-end-stream+))))))

;;; ---- HTTP/2 ----

(test h2-large-body
  "A response larger than the initial flow-control window arrives, and
ON-DATA sees it in increments."
  (let* ((big (make-string 100000 :initial-element #\x))
         (app (lambda (env)
                (declare (ignore env))
                (list 200 (list :content-type "text/plain") big))))
    (with-app-loop (server app :alpn ("h2"))
      (let ((status nil) (body nil) (error nil) (chunks nil)
            (url (format nil "https://127.0.0.1:~A/" port)))
        (balkort.http2:http2-request
         "GET" url
         :verify nil :timeout 5 :follow-redirects nil
         :on-data (lambda (chunk) (push (length chunk) chunks))
         :on-response (lambda (s h b &optional tr)
                        (declare (ignore h tr))
                        (setf status s body b))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or status error)) 7))
        (is (null error))
        (is (eql 200 status))
        (is (eql (length big) (length body)))
        (is (> (length chunks) 1))))))

(test h2-acknowledges-settings-and-ping
  "The client ACKs the server's SETTINGS and answers PING."
  (with-raw-loop
    (let ((settings-acked nil) (ping-acked nil) (responded nil) (started nil)
          (status nil) (body nil) (error nil))
      (let ((port
              (raw-h2-server
               (make-h2-accumulator
                (lambda (srv conn frames)
                  (unless started
                    (setf started t)
                    (send-h2-frame srv conn
                                   (balkort.h2:make-frame balkort.h2:+frame-settings+ 0 #()))
                    (send-h2-frame srv conn
                                   (balkort.h2:make-frame balkort.h2:+frame-ping+ 0
                                                          (vector 1 2 3 4 5 6 7 8))))
                  (dolist (f frames)
                    (let ((type (getf f :type))
                          (flags (getf f :flags)))
                      (when (and (= type balkort.h2:+frame-settings+)
                                 (logtest flags 1))
                        (setf settings-acked t))
                      (when (and (= type balkort.h2:+frame-ping+)
                                 (logtest flags 1))
                        (setf ping-acked t))))
                  (when (and settings-acked ping-acked (not responded))
                    (setf responded t)
                    (send-h2-response srv conn 1 "ok")))))))
        (balkort.http2:http2-request
         "GET" (format nil "https://127.0.0.1:~A/" port)
         :verify nil :timeout 3 :follow-redirects nil
         :on-response (lambda (s h b &optional tr)
                        (declare (ignore h tr))
                        (setf status s body b))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or status error)) 5))
        (is (null error))
        (is (eql 200 status))
        (is (string= "ok" body))
        (is (not (null settings-acked)))
        (is (not (null ping-acked)))))))

(test h2-continuation
  "A header block split across HEADERS and CONTINUATION is reassembled."
  (with-raw-loop
    (let ((responded nil) (status nil) (body nil) (error nil))
      (let ((port (raw-h2-server
                   (make-h2-accumulator
                    (lambda (srv conn frames)
                      (declare (ignore frames))
                      (unless responded
                        (setf responded t)
                        (send-h2-response srv conn 1 "ok" :split t)))))))
        (balkort.http2:http2-request
         "GET" (format nil "https://127.0.0.1:~A/" port)
         :verify nil :timeout 3 :follow-redirects nil
         :on-response (lambda (s h b &optional tr)
                        (declare (ignore h tr))
                        (setf status s body b))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or status error)) 5))
        (is (null error))
        (is (eql 200 status))
        (is (string= "ok" body))))))

(test h2-goaway-fails-request
  "GOAWAY fails the in-flight stream instead of leaving it to time out."
  (with-raw-loop
    (let ((sender nil) (sent nil) (status nil) (error nil)
          (start (get-internal-real-time)))
      (setf sender
            (make-h2-accumulator
             (lambda (srv conn frames)
               (declare (ignore frames))
               (unless sent
                 (setf sent t)
                 (send-h2-frame srv conn
                                (balkort.h2:make-frame
                                 balkort.h2:+frame-goaway+ 0
                                 (balkort.h2:encode-goaway 0 0)))))))
      (let ((port (raw-h2-server sender)))
        (balkort.http2:http2-request
         "GET" (format nil "https://127.0.0.1:~A/" port)
         :verify nil :timeout 5 :follow-redirects nil
         :on-response (lambda (s h b &optional tr)
                        (declare (ignore h b tr))
                        (setf status s))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or error status)) 3))
        (is (null status))
        (is (not (null error)))
        (is (< (- (get-internal-real-time) start)
               (* 3 internal-time-units-per-second)))))))

(test h2-redirect-scheme-and-single-callback
  "An HTTPS/2 redirect stays HTTPS, and ON-RESPONSE fires once, for the
final response."
  (let ((app (lambda (env)
               (if (string= (getf env :path-info) "/next")
                   '(200 (:content-type "text/plain") ("ok"))
                   '(302 (:location "/next") ())))))
    (with-app-loop (server app :alpn ("h2"))
      (let ((calls nil) (body nil) (error nil)
            (url (format nil "https://127.0.0.1:~A/start" port)))
        (balkort.http2:http2-request
         "GET" url :verify nil :timeout 5
         :on-response (lambda (s h b &optional tr)
                        (declare (ignore h tr))
                        (push (list s b) calls)
                        (setf body b))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or error (and calls (equal "ok" body)))) 7))
        (is (null error))
        (is (= 1 (length calls)))
        (is (equal "ok" body))
        (is (eql 200 (first (first calls))))))))

(test h2-cookie-jar
  "Set-Cookie from an HTTP/2 response is stored and sent on the next request."
  (let ((app (lambda (env)
               (let ((path (getf env :path-info))
                     (headers (getf env :headers)))
                 (cond
                   ((string= path "/set")
                    (list 200 (list :content-type "text/plain"
                                    :set-cookie "a=b; Path=/")
                          (list "set")))
                   ((string= path "/get")
                    (let ((cookie (and headers (gethash "cookie" headers))))
                      (list 200 (list :content-type "text/plain")
                            (list (if (and cookie (search "a=b" cookie))
                                      "cookie" "no-cookie")))))
                   (t (list 404 (list :content-type "text/plain") (list "no"))))))))
    (with-app-loop (server app :alpn ("h2"))
      (let ((jar (make-hash-table :test 'equal))
            (first-body nil) (second-body nil) (error nil)
            (base (format nil "https://127.0.0.1:~A" port)))
        (balkort.http2:http2-request
         "GET" (concatenate 'string base "/set")
         :verify nil :timeout 3 :cookie-jar jar :follow-redirects nil
         :on-response (lambda (s h b &optional tr)
                        (declare (ignore s h tr))
                        (setf first-body b))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or first-body error)) 4))
        (is (null error))
        (is (equal "set" first-body))
        (setf error nil)
        (balkort.http2:http2-request
         "GET" (concatenate 'string base "/get")
         :verify nil :timeout 3 :cookie-jar jar :follow-redirects nil
         :on-response (lambda (s h b &optional tr)
                        (declare (ignore s h tr))
                        (setf second-body b))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or second-body error)) 4))
        (is (null error))
        (is (equal "cookie" second-body))))))

(test retry-policy-skips-non-idempotent
  "Only methods with no side effects are retried."
  (is (balkort.http1::%retryable-method-p "GET"))
  (is (balkort.http1::%retryable-method-p "HEAD"))
  (is (not (balkort.http1::%retryable-method-p "POST")))
  (is (not (balkort.http1::%retryable-method-p "PUT")))
  (is (not (balkort.http1::%retryable-method-p "DELETE"))))

;;; ---- resolution and QUIC trust ----

(test resolves-hostnames
  "A hostname is resolved off the loop and the request reaches the server."
  (with-raw-loop
    (let* ((response (bytes (http1-response
                             "200 OK"
                             (list (cons "Content-Length" "2")
                                   (cons "Connection" "close"))
                             "ok")))
           (port (raw-h1-server (raw-h1-responder response)))
           (status nil) (body nil) (error nil))
      (balkort:http-get (format nil "http://localhost:~A/" port)
                        :version :1.1 :keep-alive nil :timeout 5
                        :on-response (lambda (s h b &optional tr)
                                       (declare (ignore h tr))
                                       (setf status s body b))
                        :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error)) 6))
      (is (null error))
      (is (eql 200 status))
      (is (equal "ok" body)))))

(test quic-trust-is-per-connection
  "A :VERIFY NIL QUIC connection must not disable verification for a later
one; trust is a property of the connection."
  (with-raw-loop
    (let ((a nil) (b nil))
      (unwind-protect
           (progn
             (setf a (balkort.quic:connect "127.0.0.1" 1 :verify nil))
             (is (eq t (cl-quic:quic-connection-allow-untrusted a)))
             (is (null cl-quic:*quic-client-allow-untrusted*))
             (setf b (balkort.quic:connect
                      "127.0.0.1" 1 :verify t
                      :ca-certificates (cert "server-cert.pem")))
             (is (eq nil (cl-quic:quic-connection-allow-untrusted b)))
             (is (not (eq :inherit
                          (cl-quic:quic-connection-trust-store b)))))
        (ignore-errors (balkort.quic:close-connection a))
        (ignore-errors (balkort.quic:close-connection b))))))

(test h2-retry-policy
  "HTTP/2 uses the same idempotence rule as HTTP/1.1."
  (is (balkort.http2::%retryable-method-p "GET"))
  (is (not (balkort.http2::%retryable-method-p "POST"))))

(test auto-relative-redirect
  "The :AUTO path resolves a relative Location against the request URL."
  (let ((app (lambda (env)
               (if (string= (getf env :path-info) "/next")
                   '(200 (:content-type "text/plain") ("ok"))
                   '(302 (:location "next") ())))))
    (with-app-loop (server app :alpn ("http/1.1"))
      (let ((status nil) (body nil) (error nil)
            (url (format nil "https://127.0.0.1:~A/start" port)))
        (balkort:http-get url
                          :verify nil :timeout 3
                          :on-response (lambda (s h b &optional tr)
                                         (declare (ignore h tr))
                                         (setf status s body b))
                          :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or status error)) 5))
        (is (null error))
        (is (eql 200 status))
        (is (equal "ok" body))))))
