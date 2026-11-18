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
              (cl-cht:cht-clrhash balkort::*negotiated-version*)
              (cl-cht:cht-clrhash balkort::*alt-svc*)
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
              (cl-cht:cht-clrhash balkort::*negotiated-version*)
              (cl-cht:cht-clrhash balkort::*alt-svc*)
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

;;; ---- certificates are verified unless the caller says not to ----
;;; :VERIFY defaulted to NIL: a request that did not ask accepted any
;;; certificate, so a man in the middle went unnoticed. The test server's
;;; certificate is self-signed - a request without :VERIFY must refuse it.

(defun default-verify-outcome (send)
  "Run SEND (lambda (url on-response on-error)) against a TLS test server
and return :OK or :ERROR."
  (let ((outcome nil))
    (with-server-and-loop (server :alpn '("h2" "http/1.1"))
      (funcall send (format nil "https://127.0.0.1:~A/" port)
               (lambda (&rest args) (declare (ignore args)) (setf outcome :ok))
               (lambda (e) (declare (ignore e)) (setf outcome :error)))
      (wait-until (lambda () outcome) 4))
    outcome))

(test default-request-verifies-the-certificate
  (is (eq :error
          (default-verify-outcome
           (lambda (url ok err)
             (balkort:http-request "GET" url :timeout 3 :follow-redirects nil
                                             :on-response ok :on-error err))))))

(test default-h1-request-verifies-the-certificate
  (is (eq :error
          (default-verify-outcome
           (lambda (url ok err)
             (balkort.http1:http1-request "GET" url :timeout 3 :follow-redirects nil
                                                    :on-response ok :on-error err))))))

(test default-h2-request-verifies-the-certificate
  (is (eq :error
          (default-verify-outcome
           (lambda (url ok err)
             (balkort.http2:http2-request "GET" url :timeout 3 :follow-redirects nil
                                                    :on-response ok :on-error err))))))

(test verify-nil-still-accepts-the-certificate
  (is (eq :ok
          (default-verify-outcome
           (lambda (url ok err)
             (balkort:http-request "GET" url :timeout 3 :follow-redirects nil :verify nil
                                             :on-response ok :on-error err))))))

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

(defun raw-h2-server (scenario &key on-close (alpn '("h2")))
  "A TLS server answering with SCENARIO (server connection plaintext);
ON-CLOSE, when given, is called with no arguments when a connection drops."
  (let* ((server (cl-pnet-tls-server:make-tls-server
                  :address "127.0.0.1" :port 0
                  :cert-path (cert "server-cert.pem")
                  :key-path (cert "server-key.pem")
                  :alpn alpn
                  :on-data (lambda (srv conn alpn plain)
                             (declare (ignore alpn))
                             (funcall scenario srv conn plain))
                  :on-close (lambda (srv conn reason)
                              (declare (ignore srv conn reason))
                              (when on-close (funcall on-close)))))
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

(test h2-frames-in-one-read
  "Every frame of a read is handled. The buffer used to be compacted after
the FIRST frame, inside the frame loop: the rest of a read waited for the
next one, and the last frame of a response - END_STREAM - for a read that
never came. example.com's empty closing DATA frame hung every request."
  (with-raw-loop
    (let ((responded nil) (status nil) (body nil) (error nil))
      (let ((port (raw-h2-server
                   (make-h2-accumulator
                    (lambda (srv conn frames)
                      (declare (ignore frames))
                      (unless responded
                        (setf responded t)
                        (let* ((hpack (balkort.hpack:make-hpack-context))
                               (block (balkort.hpack:encode-headers
                                       hpack (list (list ":status" "200"))))
                               (frames
                                 (list (balkort.h2:make-frame balkort.h2:+frame-settings+ 0 #() 0)
                                       (balkort.h2:make-frame balkort.h2:+frame-headers+ 1
                                                              block balkort.h2:+flag-end-headers+)
                                       (balkort.h2:make-frame balkort.h2:+frame-data+ 1
                                                              (bytes "hello") 0)
                                       (balkort.h2:make-frame balkort.h2:+frame-data+ 1
                                                              (bytes "") balkort.h2:+flag-end-stream+))))
                          ;; one write: the client reads them all at once
                          (cl-pnet-tls-server:tls-server-send
                           srv conn
                           (apply #'concatenate '(vector (unsigned-byte 8))
                                  (mapcar #'balkort.h2:encode-frame frames))))))))))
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
        (is (string= "hello" body))))))

(test h2-not-negotiated-fails-clearly
  "A server that does not pick h2 in ALPN fails a pinned HTTP/2 request at
once, saying so - the preface used to go out anyway and the server's
HTTP/1.1 400 was read as frames."
  (let ((outcome nil))
    (with-server-and-loop (server :alpn '("http/1.1"))
      (balkort.http2:http2-request
       "GET" (format nil "https://127.0.0.1:~A/" port)
       :verify nil :timeout 3 :follow-redirects nil
       :on-response (lambda (&rest args) (declare (ignore args)) (setf outcome :ok))
       :on-error (lambda (e) (setf outcome (princ-to-string e))))
      (wait-until (lambda () outcome) 4))
    (is (stringp outcome))
    (is (search "did not negotiate HTTP/2" outcome))))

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
             (setf a (cl-pnet-quic:quic-client-connect "127.0.0.1" 1 :alpn '("h3")))
             (setf (cl-pnet-quic:quic-connection-allow-untrusted a) t)
             (is (eq t (cl-pnet-quic:quic-connection-allow-untrusted a)))
             (is (null cl-pnet-quic:*quic-client-allow-untrusted*))
             (setf b (cl-pnet-quic:quic-client-connect "127.0.0.1" 1 :alpn '("h3")))
             (setf (cl-pnet-quic:quic-connection-allow-untrusted b) nil)
             (setf (cl-pnet-quic:quic-connection-trust-store b)
                   (list (cert "server-cert.pem")))
             (is (eq nil (cl-pnet-quic:quic-connection-allow-untrusted b)))
             (is (not (eq :inherit
                          (cl-pnet-quic:quic-connection-trust-store b)))))
        (ignore-errors (cl-pnet-quic:quic-client-close a))
        (ignore-errors (cl-pnet-quic:quic-client-close b))))))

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

;;; ---- interim responses, padding, flow control, authority ----

(defun send-h2-headers (srv conn hpack stream-id headers &key end-stream)
  (let ((block (balkort.hpack:encode-headers hpack headers)))
    (send-h2-frame srv conn
                   (balkort.h2:make-frame
                    balkort.h2:+frame-headers+ stream-id block
                    (logior balkort.h2:+flag-end-headers+
                            (if end-stream balkort.h2:+flag-end-stream+ 0))))))

(defun send-h2-window-update (srv conn stream-id increment)
  (send-h2-frame srv conn
                 (balkort.h2:make-frame
                  balkort.h2:+frame-window-update+ stream-id
                  (balkort.h2:encode-window-update increment))))

(test h1-interim-response
  "A 100/103 interim response is skipped and the final response delivered."
  (with-raw-loop
    (let* ((response (bytes (concatenate
                             'string
                             (http1-response "100 Continue" nil "")
                             (http1-response
                              "200 OK"
                              (list (cons "Content-Length" "2")
                                    (cons "Connection" "close"))
                              "ok"))))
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
      (is (equal "ok" body)))))

(test h2-interim-response
  "A 103 interim response is skipped; the final 200 is the response."
  (with-raw-loop
    (let ((responded nil) (status nil) (body nil) (error nil))
      (let ((port
              (raw-h2-server
               (make-h2-accumulator
                (lambda (srv conn frames)
                  (declare (ignore frames))
                  (unless responded
                    (setf responded t)
                    (let ((hpack (balkort.hpack:make-hpack-context)))
                      (send-h2-headers
                       srv conn hpack 1
                       (list (list ":status" "103")
                             (list "link" "</style.css>; rel=preload")))
                      (send-h2-headers
                       srv conn hpack 1
                       (list (list ":status" "200")
                             (list "content-type" "text/plain")))
                      (send-h2-frame
                       srv conn
                       (balkort.h2:make-frame
                        balkort.h2:+frame-data+ 1 (bytes "ok")
                        balkort.h2:+flag-end-stream+)))))))))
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

(test h2-padded-response
  "PADDED HEADERS and DATA are decoded without the padding."
  (with-raw-loop
    (let ((responded nil) (status nil) (body nil) (error nil))
      (let ((port
              (raw-h2-server
               (make-h2-accumulator
                (lambda (srv conn frames)
                  (declare (ignore frames))
                  (unless responded
                    (setf responded t)
                    (let* ((hpack (balkort.hpack:make-hpack-context))
                           (block (balkort.hpack:encode-headers
                                   hpack (list (list ":status" "200")
                                               (list "content-type" "text/plain"))))
                           (pad 4)
                           (hpayload
                             (concatenate
                              '(vector (unsigned-byte 8))
                              (vector pad) block
                              (make-array pad :element-type '(unsigned-byte 8)
                                              :initial-element 0)))
                           (dpayload
                             (concatenate
                              '(vector (unsigned-byte 8))
                              (vector pad) (bytes "ok")
                              (make-array pad :element-type '(unsigned-byte 8)
                                              :initial-element 0))))
                      (send-h2-frame
                       srv conn
                       (balkort.h2:make-frame
                        balkort.h2:+frame-headers+ 1 hpayload
                        (logior balkort.h2:+flag-end-headers+
                                balkort.h2:+flag-padded+)))
                      (send-h2-frame
                       srv conn
                       (balkort.h2:make-frame
                        balkort.h2:+frame-data+ 1 dpayload
                        (logior balkort.h2:+flag-end-stream+
                                balkort.h2:+flag-padded+))))))))))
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

(test h2-large-request-body
  "A request body larger than the peer's max frame and initial window is
split into legal DATA frames and resumed by WINDOW_UPDATE."
  (with-raw-loop
    (let ((sent-settings nil) (frames 0) (max-frame 0) (responded nil)
          (status nil) (body nil) (error nil))
      (let ((port
              (raw-h2-server
               (make-h2-accumulator
                (lambda (srv conn received)
                  (unless sent-settings
                    (setf sent-settings t)
                    (send-h2-frame
                     srv conn
                     (balkort.h2:make-frame balkort.h2:+frame-settings+ 0 #())))
                  (dolist (f received)
                    (when (= (getf f :type) balkort.h2:+frame-data+)
                      (incf frames)
                      (setf max-frame (max max-frame (getf f :length)))
                      ;; Keep both windows open so the body can finish.
                      (send-h2-window-update srv conn 0 (getf f :length))
                      (send-h2-window-update srv conn 1 (getf f :length))
                      (when (logtest (getf f :flags) 1)
                        (unless responded
                          (setf responded t)
                          (send-h2-response srv conn 1 "ok"))))))))))
        (balkort.http2:http2-request
         "POST" (format nil "https://127.0.0.1:~A/" port)
         :body (make-string 100000 :initial-element #\x)
         :verify nil :timeout 5 :follow-redirects nil
         :on-response (lambda (s h b &optional tr)
                        (declare (ignore h tr))
                        (setf status s body b))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or status error)) 7))
        (is (null error))
        (is (eql 200 status))
        (is (string= "ok" body))
        (is (> frames 1))
        (is (<= max-frame 16384))))))

(test h2-authority-with-port
  "A non-default port is part of :authority."
  (with-raw-loop
    (let ((authority nil) (responded nil) (status nil) (error nil))
      (let ((port
              (raw-h2-server
               (let ((hpack (balkort.hpack:make-hpack-context)))
                 (make-h2-accumulator
                  (lambda (srv conn frames)
                    (dolist (f frames)
                      (when (and (= (getf f :type) balkort.h2:+frame-headers+)
                                 (null authority))
                        (let ((decoded (balkort.hpack:decode-headers
                                        hpack (getf f :payload))))
                          (setf authority
                                (second (find ":authority" decoded
                                              :key #'first
                                              :test #'string=))))))
                    (unless responded
                      (setf responded t)
                      (send-h2-response srv conn 1 "ok"))))))))
        (balkort.http2:http2-request
         "GET" (format nil "https://127.0.0.1:~A/" port)
         :verify nil :timeout 3 :follow-redirects nil
         :on-response (lambda (s h b &optional tr)
                        (declare (ignore h tr))
                        (setf status s))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or status error)) 5))
        (is (null error))
        (is (eql 200 status))
        (is (equal (format nil "127.0.0.1:~A" port) authority))))))

(test concurrent-h1-pools
  "Several caller threads each use their own keep-alive pool."
  (with-raw-loop
    (let ((listener (pesekey.server:start-server
                     :address "127.0.0.1" :port 0
                     :app (lambda (env)
                            (declare (ignore env))
                            (list 200 (list :content-type "text/plain")
                                  (list "ok"))))))
      (unwind-protect
           (let* ((port (cl-pnet:listener-bound-port listener))
                  (results (make-array 8 :initial-element nil))
                  (threads
                    (loop for i from 0 below 8
                          collect (let ((i i))
                                    (bt:make-thread
                                     (lambda ()
                                       (let ((ok t))
                                         (dotimes (n 2)
                                           (let ((done nil) (status nil) (error nil))
                                             (balkort:http-get
                                              (format nil "http://127.0.0.1:~A/" port)
                                              :version :1.1 :keep-alive t
                                              :timeout 3 :follow-redirects nil
                                              :on-response
                                              (lambda (s h b &optional tr)
                                                (declare (ignore h b tr))
                                                (setf status s done t))
                                              :on-error
                                              (lambda (e)
                                                (setf error e done t)))
                                             (loop repeat 500 until done
                                                   do (sleep 0.01))
                                             (unless (and (eql 200 status) (null error))
                                               (setf ok nil))))
                                         (setf (aref results i) ok))))))))
             (dolist (thread threads) (bt:join-thread thread))
             (is (every #'identity results)))
        (ignore-errors (pesekey.server:stop-server listener))))))

(test h1-keep-alive-reuse
  "A pooled keep-alive connection is reused for the next request."
  (with-raw-loop
    (let ((listener (pesekey.server:start-server
                     :address "127.0.0.1" :port 0
                     :app (lambda (env)
                            (declare (ignore env))
                            (list 200 (list :content-type "text/plain")
                                  (list "ok"))))))
      (unwind-protect
           (let ((port (cl-pnet:listener-bound-port listener)))
             (flet ((fetch ()
                      (let ((done nil) (status nil) (error nil))
                        (balkort:http-get
                         (format nil "http://127.0.0.1:~A/" port)
                         :version :1.1 :keep-alive t :timeout 3
                         :follow-redirects nil
                         :on-response (lambda (s h b &optional tr)
                                        (declare (ignore h b tr))
                                        (setf status s done t))
                         :on-error (lambda (e) (setf error e done t)))
                        (loop repeat 500 until done do (sleep 0.01))
                        (values status error))))
               (multiple-value-bind (s1 e1) (fetch)
                 (is (null e1))
                 (is (eql 200 s1)))
               (multiple-value-bind (s2 e2) (fetch)
                 (is (null e2))
                 (is (eql 200 s2)))))
        (ignore-errors (pesekey.server:stop-server listener))))))

(test h1-chunked-trailers
  "Trailers after the final chunk are consumed, not folded into the body."
  (with-raw-loop
    (let* ((response (bytes (http1-response
                             "200 OK"
                             (list (cons "Transfer-Encoding" "chunked")
                                   (cons "Connection" "close"))
                             (format nil "5~C~Chello~C~C6~C~C world~C~C0~C~Cx-trailer: yes~C~C~C~C"
                                     #\Return #\Linefeed #\Return #\Linefeed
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

(test h2-trailers
  "A trailing HEADERS section reaches ON-RESPONSE as trailers."
  (with-raw-loop
    (let ((responded nil) (status nil) (body nil) (trailers nil) (error nil))
      (let ((port
              (raw-h2-server
               (make-h2-accumulator
                (lambda (srv conn frames)
                  (declare (ignore frames))
                  (unless responded
                    (setf responded t)
                    (let ((hpack (balkort.hpack:make-hpack-context)))
                      (send-h2-headers srv conn hpack 1
                                       (list (list ":status" "200")
                                             (list "content-type" "text/plain")))
                      (send-h2-frame
                       srv conn
                       (balkort.h2:make-frame
                        balkort.h2:+frame-data+ 1 (bytes "ok")))
                      (send-h2-headers srv conn hpack 1
                                       (list (list "x-trailer" "yes"))
                                       :end-stream t))))))))
        (balkort.http2:http2-request
         "GET" (format nil "https://127.0.0.1:~A/" port)
         :verify nil :timeout 3 :follow-redirects nil
         :on-response (lambda (s h b &optional tr)
                        (declare (ignore h))
                        (setf status s body b trailers tr))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or status error)) 5))
        (is (null error))
        (is (eql 200 status))
        (is (string= "ok" body))
        (is (equal '(("x-trailer" . "yes")) trailers))))))

(test h2-rst-stream
  "RST_STREAM fails the stream at once instead of leaving it to time out."
  (with-raw-loop
    (let ((sent nil) (status nil) (error nil)
          (start (get-internal-real-time)))
      (let ((port
              (raw-h2-server
               (make-h2-accumulator
                (lambda (srv conn frames)
                  (declare (ignore frames))
                  (unless sent
                    (setf sent t)
                    (send-h2-frame
                     srv conn
                     (balkort.h2:make-frame
                      balkort.h2:+frame-rst-stream+ 1
                      (vector 0 0 0 0)))))))))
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

(test https-hostname-h1
  "HTTPS by hostname: resolve the name, connect to the address, verify SNI."
  (with-server-and-loop (server :alpn '("http/1.1"))
    (let ((status nil) (body nil) (error nil)
          (url (format nil "https://localhost:~A/" port)))
      (balkort:http-get url
                        :version :1.1 :verify t
                        :ca-certificates (cert "server-cert.pem")
                        :timeout 3 :follow-redirects nil
                        :on-response (lambda (s h b &optional tr)
                                       (declare (ignore h tr))
                                       (setf status s body b))
                        :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error)) 4))
      (is (null error))
      (is (eql 200 status))
      (is (equal "ok" body)))))

(test https-hostname-h2
  "HTTPS by hostname with :AUTO: resolve, negotiate h2, verify the name."
  (with-server-and-loop (server :alpn '("h2"))
    (let ((status nil) (body nil) (error nil)
          (url (format nil "https://localhost:~A/" port)))
      (balkort:http-get url
                        :verify t
                        :ca-certificates (cert "server-cert.pem")
                        :timeout 3 :follow-redirects nil
                        :on-response (lambda (s h b &optional tr)
                                       (declare (ignore h tr))
                                       (setf status s body b))
                        :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error)) 4))
      (is (null error))
      (is (eql 200 status))
      (is (equal "ok" body)))))

(test https-hostname-h2-direct
  "HTTPS by hostname with :VERSION :2 directly."
  (with-server-and-loop (server :alpn '("h2"))
    (let ((status nil) (body nil) (error nil)
          (url (format nil "https://localhost:~A/" port)))
      (balkort:http-get url
                        :version :2 :verify t
                        :ca-certificates (cert "server-cert.pem")
                        :timeout 3 :follow-redirects nil
                        :on-response (lambda (s h b &optional tr)
                                       (declare (ignore h tr))
                                       (setf status s body b))
                        :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error)) 4))
      (is (null error))
      (is (eql 200 status))
      (is (equal "ok" body)))))


;;; ---- cancelling over HTTP/2 and :AUTO ----

(defun h2-frames-of (frames type &optional stream-id)
  (remove-if-not (lambda (f) (and (= (getf f :type) type)
                                  (or (null stream-id) (= (getf f :stream-id) stream-id))))
                 frames))

(defun frame-u32 (payload)
  (logior (ash (aref payload 0) 24) (ash (aref payload 1) 16)
          (ash (aref payload 2) 8) (aref payload 3)))

(defun streaming-h2-scenario (state &key (redirect-first nil))
  "A server for the cancel tests. Each request stream gets a 200 and one DATA
\"hello\", and stays open - unless REDIRECT-FIRST, when stream 1 gets a 302 to
/next. A RST_STREAM from the client is recorded in STATE (:resets) and
answered the way a server already sending answers: late DATA, then trailers
whose header goes into the shared HPACK table. Every frame seen is kept in
STATE (:frames)."
  (let ((hpack (balkort.hpack:make-hpack-context))
        (greeted nil))
    (make-h2-accumulator
     (lambda (srv conn frames)
       (unless greeted
         (setf greeted t)
         (send-h2-frame srv conn (balkort.h2:make-frame balkort.h2:+frame-settings+ 0 #() 0)))
       (dolist (f frames)
         (push f (getf (car state) :frames))
         (let ((sid (getf f :stream-id)))
           (cond
             ((= (getf f :type) balkort.h2:+frame-headers+)
              (cond
                ((and redirect-first (= sid 1))
                 (send-h2-headers srv conn hpack sid
                                  (list (list ":status" "302") (list "location" "/next"))
                                  :end-stream t))
                ((getf (car state) :resets)
                 ;; a request after a cancelled one: its headers repeat
                 ;; the trailer field, now an index into the HPACK table
                 (send-h2-headers srv conn hpack sid
                                  (list (list ":status" "200") (list "x-late" "after-reset")))
                 (send-h2-frame srv conn (balkort.h2:make-frame balkort.h2:+frame-data+ sid
                                                                (bytes "second")
                                                                balkort.h2:+flag-end-stream+)))
                (t
                 (send-h2-headers srv conn hpack sid (list (list ":status" "200")))
                 (send-h2-frame srv conn (balkort.h2:make-frame balkort.h2:+frame-data+ sid
                                                                (bytes "hello") 0)))))
             ((= (getf f :type) balkort.h2:+frame-rst-stream+)
              (push (list sid (frame-u32 (getf f :payload))) (getf (car state) :resets))
              (send-h2-frame srv conn (balkort.h2:make-frame balkort.h2:+frame-data+ sid
                                                             (bytes "late data") 0))
              (send-h2-headers srv conn hpack sid (list (list "x-late" "after-reset"))
                               :end-stream t)))))))))

(defun start-streaming-request (url calls &key (version :2))
  "Start a streamed GET of URL on the loop; CALLS (a list in a cons) gets
every callback. Returns a cons whose car becomes the handle."
  (let ((box (list nil)))
    (cl-pnet:call-on-loop
     (lambda ()
       (setf (car box)
             (balkort:http-request
              "GET" url :version version :verify nil
              :on-data (lambda (d) (push (list :data (map 'string #'code-char d)) (car calls)))
              :on-response (lambda (&rest a) (declare (ignore a)) (push :response (car calls)))
              :on-error (lambda (e) (push (list :error e) (car calls)))))))
    box))

(defun saw-data-p (calls)
  (find :data (car calls) :key (lambda (c) (and (consp c) (car c)))))

(test h2-cancel-resets-the-stream
  "Cancelling an HTTP/2 request resets its stream with CANCEL, so the server
stops - before, only the callbacks stopped and the answer ran on to its end.
What the server had already sent stays harmless: late DATA still opens the
connection's window, late trailers are still decoded (HPACK's table is the
connection's), and the next request on the pooled connection works."
  (with-raw-loop
    (let* ((state (list nil))
           (port (raw-h2-server (streaming-h2-scenario state)))
           (url (format nil "https://127.0.0.1:~A/" port))
           (calls (list nil))
           (box (start-streaming-request url calls)))
      (is (wait-until (lambda () (saw-data-p calls)) 5) "no data: ~S" (car calls))
      (let ((before (length (car calls))))
        (cl-pnet:call-on-loop (lambda () (balkort:cancel-request (car box))))
        (is (wait-until (lambda () (getf (car state) :resets)) 3) "no RST_STREAM was sent")
        (is (equal '((1 8)) (getf (car state) :resets)) "reset: ~S" (getf (car state) :resets))
        (is (wait-until (lambda () (h2-frames-of (getf (car state) :frames)
                                                 balkort.h2:+frame-window-update+ 0))
                        3)
            "the late DATA did not give the connection its window back")
        (sleep 0.3)
        (is (= before (length (car calls))) "callbacks after the cancel: ~S" (car calls)))
      ;; the same connection, from the pool
      (let ((status nil) (headers nil) (body nil) (error nil))
        (cl-pnet:call-on-loop
         (lambda ()
           (balkort:http-request "GET" url :version :2 :verify nil
                                 :on-response (lambda (s h b &rest more)
                                                (declare (ignore more))
                                                (setf status s headers h body b))
                                 :on-error (lambda (e) (setf error e)))))
        (is (wait-until (lambda () (or status error)) 5))
        (is (null error) "~A" error)
        (is (eql 200 status))
        (is (equal "second" body))
        (is (equal "after-reset" (cdr (assoc "x-late" headers :test #'string-equal)))
            "headers after the reset decoded wrong: ~S" headers)
        (is (= 1 (length (h2-frames-of (getf (car state) :frames) balkort.h2:+frame-headers+ 3)))
            "the second request did not reuse the connection")))))

(test h2-cancel-while-connecting-sends-nothing
  "A request cancelled before its connection opened sends no request: the
connection is closed once it opens."
  (with-raw-loop
    (let* ((state (list nil))
           (closed nil)
           (port (raw-h2-server (streaming-h2-scenario state)
                                :on-close (lambda () (setf closed t))))
           (calls (list nil))
           (done nil))
      (cl-pnet:call-on-loop
       (lambda ()
         (balkort:cancel-request
          (balkort:http-request "GET" (format nil "https://127.0.0.1:~A/" port)
                                :version :2 :verify nil
                                :on-response (lambda (&rest a) (declare (ignore a))
                                               (push :response (car calls)))
                                :on-error (lambda (e) (push (list :error e) (car calls)))))
         (setf done t)))
      (is (wait-until (lambda () done)))
      (is (wait-until (lambda () closed) 5) "the connection was left open")
      (is (null (h2-frames-of (getf (car state) :frames) balkort.h2:+frame-headers+))
          "a request went out after the cancel")
      (is (null (car calls)) "callbacks after the cancel: ~S" (car calls)))))

(test auto-cancel-closes-the-connection
  "Over :AUTO the request has a connection of its own: a cancel closes it.
Cancelling used to stop only the callbacks on this path."
  (with-raw-loop
    (let* ((state (list nil))
           (closed nil)
           (port (raw-h2-server (streaming-h2-scenario state)
                                :on-close (lambda () (setf closed t))))
           (calls (list nil))
           (box (start-streaming-request (format nil "https://127.0.0.1:~A/" port) calls
                                         :version :auto)))
      (is (wait-until (lambda () (saw-data-p calls)) 5) "no data: ~S" (car calls))
      (let ((before (length (car calls))))
        (cl-pnet:call-on-loop (lambda () (balkort:cancel-request (car box))))
        (is (wait-until (lambda () closed) 3) "the server never saw the close")
        (sleep 0.3)
        (is (= before (length (car calls))) "callbacks after the cancel: ~S" (car calls))))))

(test auto-cancel-follows-a-redirect
  "A redirect is the same request: cancelling it resets the redirected
exchange. The redirect used to start a request with a handle of its own,
which nothing could cancel."
  (with-raw-loop
    (let* ((state (list nil))
           (port (raw-h2-server (streaming-h2-scenario state :redirect-first t)))
           (calls (list nil))
           (box (start-streaming-request (format nil "https://127.0.0.1:~A/" port) calls
                                         :version :auto)))
      (is (wait-until (lambda () (saw-data-p calls)) 5) "no data: ~S" (car calls))
      (cl-pnet:call-on-loop (lambda () (balkort:cancel-request (car box))))
      (is (wait-until (lambda () (getf (car state) :resets)) 3) "the redirected stream was not reset")
      (is (equal '((3 8)) (getf (car state) :resets)) "reset: ~S" (getf (car state) :resets)))))

(test auto-streaming-stays-off-http3
  "A request with ON-DATA does not follow an Alt-Svc h3 advertisement: the
HTTP/3 client hands over a body only once complete. It goes over ALPN."
  (with-raw-loop
    (let* ((state (list nil))
           (port (raw-h2-server (streaming-h2-scenario state)))
           (calls (list nil)))
      ;; an advertisement for a port nothing listens on
      (setf (cl-cht:cht-gethash (balkort::%origin-key "127.0.0.1" port) balkort::*alt-svc*)
            (list "127.0.0.1" 1 (+ (get-universal-time) 600)))
      (let ((box (start-streaming-request (format nil "https://127.0.0.1:~A/" port) calls
                                          :version :auto)))
        (is (wait-until (lambda () (saw-data-p calls)) 5) "no data: ~S" (car calls))
        (is (equal "hello" (second (saw-data-p calls))))
        (cl-pnet:call-on-loop (lambda () (balkort:cancel-request (car box))))))))

;;; ---- request fields over HTTP/2 ----

(test h2-request-fields-are-lowercase-and-hop-free
  "An HTTP/2 request carries its field names in lowercase and no
connection-specific fields (RFC 9113 8.2). Names were sent as given: a
strict server (Cloudflare, for ai-gateway.kilo.ai) reset every request
that had \"Content-Type\" with PROTOCOL_ERROR. The server here is as
strict: an uppercase name or a connection field gets the same reset."
  (with-raw-loop
    (let ((names nil) (status nil) (error nil))
      (let ((port
              (raw-h2-server
               (let ((hpack (balkort.hpack:make-hpack-context)) (greeted nil))
                 (make-h2-accumulator
                  (lambda (srv conn frames)
                    (unless greeted
                      (setf greeted t)
                      (send-h2-frame srv conn (balkort.h2:make-frame balkort.h2:+frame-settings+ 0 #() 0)))
                    (dolist (f frames)
                      (when (= (getf f :type) balkort.h2:+frame-headers+)
                        (let* ((decoded (balkort.hpack:decode-headers hpack (getf f :payload)))
                               (sid (getf f :stream-id)))
                          (setf names (mapcar #'first decoded))
                          (if (some (lambda (n)
                                      (or (some #'upper-case-p n)
                                          (member n '("connection" "keep-alive" "transfer-encoding"
                                                      "upgrade" "host" "te")
                                                  :test #'string=)))
                                    names)
                              (send-h2-frame srv conn
                                             (balkort.h2:make-frame
                                              balkort.h2:+frame-rst-stream+ sid
                                              (make-array 4 :element-type '(unsigned-byte 8)
                                                            :initial-contents '(0 0 0 1))))
                              (send-h2-response srv conn sid "ok")))))))))))
        (cl-pnet:call-on-loop
         (lambda ()
           (balkort:http-request
            "POST" (format nil "https://127.0.0.1:~A/v1/chat" port)
            :version :auto :verify nil :timeout 3
            :headers '(("Content-Type" . "application/json")
                       ("Authorization" . "Bearer k")
                       ("Connection" . "keep-alive")
                       ("Transfer-Encoding" . "chunked")
                       ("Host" . "elsewhere")
                       ("TE" . "gzip")
                       ("X-Custom" "two-element form"))
            :body (map '(vector (unsigned-byte 8)) #'char-code "{}")
            :on-response (lambda (s &rest more) (declare (ignore more)) (setf status s))
            :on-error (lambda (e) (setf error e)))))
        (is (wait-until (lambda () (or status error)) 5))
        (is (null error) "~A" error)
        (is (eql 200 status))
        (is (member "content-type" names :test #'string=) "~S" names)
        (is (member "authorization" names :test #'string=) "~S" names)
        (is (member "x-custom" names :test #'string=) "~S" names)
        (is (notany (lambda (n) (member n '("connection" "transfer-encoding" "host" "te")
                                        :test #'string-equal))
                    names)
            "~S" names)))))

(test request-fields-keep-te-trailers
  (is (equal '(("te" "trailers") ("accept" "*/*"))
             (balkort.http2::request-fields '(("TE" . "trailers") ("Accept" . "*/*"))))))

(test auto-second-request-uses-the-next-stream
  "The first :AUTO request opens the connection and the next one reuses it
from the pool - on stream 3. The first request's stream id was written as 1
without advancing the connection's counter, so the second went out on
stream 1 again, and a server answered with GOAWAY (PROTOCOL_ERROR)."
  (with-raw-loop
    (let* ((streams nil)
           (port (raw-h2-server
                  (let ((greeted nil))
                    (make-h2-accumulator
                     (lambda (srv conn frames)
                       (unless greeted
                         (setf greeted t)
                         (send-h2-frame srv conn (balkort.h2:make-frame balkort.h2:+frame-settings+ 0 #() 0)))
                       (dolist (f frames)
                         (when (= (getf f :type) balkort.h2:+frame-headers+)
                           (let ((sid (getf f :stream-id)))
                             (if (member sid streams)
                                 ;; a reused stream id ends the connection
                                 (send-h2-frame srv conn
                                                (balkort.h2:make-frame
                                                 balkort.h2:+frame-goaway+ 0
                                                 (make-array 8 :element-type '(unsigned-byte 8)
                                                               :initial-contents '(0 0 0 1 0 0 0 1))))
                                 (progn (push sid streams)
                                        (send-h2-response srv conn sid "ok")))))))))))
           (url (format nil "https://127.0.0.1:~A/" port)))
      (flet ((get-once ()
               (let ((result nil))
                 (cl-pnet:call-on-loop
                  (lambda ()
                    (balkort:http-request "GET" url :version :auto :verify nil :timeout 3
                                          :on-response (lambda (s &rest more) (declare (ignore more))
                                                         (setf result s))
                                          :on-error (lambda (e) (setf result (list :error e))))))
                 (wait-until (lambda () result) 5)
                 result)))
        (is (eql 200 (get-once)))
        (let ((second (get-once)))
          (is (eql 200 second) "~A" second))
        (is (equal '(3 1) streams) "streams: ~S" streams)))))
