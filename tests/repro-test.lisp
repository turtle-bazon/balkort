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
              (cl-cht:cht-clrhash balkort::*alt-svc-suppressed*)
              (cl-cht:cht-clrhash balkort::*auto-connecting*)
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
    (if close
        ;; CLOSE-CONNECTION cancels bytes still queued in the transport, so
        ;; wait until the response has reached the kernel before closing.
        (let ((done nil))
          (flet ((finish ()
                   (unless done
                     (setf done t)
                     (cl-pnet:close-connection conn))))
            (cl-pnet:send-data conn response
                               :on-write (lambda (&rest args)
                                           (declare (ignore args))
                                           (finish))
                               :on-error (lambda (&rest args)
                                           (declare (ignore args))
                                           (finish)))))
        (cl-pnet:send-data conn response))
    nil))

(defun raw-h1-server (answer &key (address "127.0.0.1"))
  "ANSWER is called with (CONN REQUEST-BYTES) once per connection, after the
request head arrives. Returns the port."
  (let* ((listener
           (cl-pnet:make-tcp-listener
            address 0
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
             (end (or (search +crlf+ text :start2 start) (length text))))
        (string-trim '(#\Space #\Tab) (subseq text start end))))))

(defun start-app-server (app &key (alpn '("http/1.1")))
  (start-tls-server
   :address "127.0.0.1" :port 0
   :cert-path (cert "server-cert.pem")
   :key-path (cert "server-key.pem")
   :alpn alpn
   :app app))

(defun start-tls-app (app &key (alpn '("h2" "http/1.1")))
  (let ((server (start-app-server app :alpn alpn)))
    (teardown-after
     (lambda () (ignore-errors (stop-tls-server server))))
    server))

(defun tls-app-port (server)
  (cl-pnet-tls-server:tls-server-port server))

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
              (cl-cht:cht-clrhash balkort::*alt-svc-suppressed*)
              (cl-cht:cht-clrhash balkort::*auto-connecting*)
              ,@body)
         (ignore-errors (stop-tls-server ,server))
         (ignore-errors (cl-pnet:event-loop-stop))
         (ignore-errors (bt:join-thread loop-thread))))))

(defmacro with-env-vars ((&rest bindings) &body body)
  "Run BODY with environment variables BINDINGS set. A NIL value means the
variable should look unset (we set it to the empty string, which the proxy
helpers treat as unset); previous values are restored afterwards. Bind NIL
values before real ones: Windows environment names are case-insensitive, so
setting http_proxy=NIL after HTTP_PROXY=value would erase the value."
  (let ((ordered (append (remove-if-not (lambda (b) (null (second b))) bindings)
                         (remove-if (lambda (b) (null (second b))) bindings))))
    `(let ((saved (list ,@(mapcar (lambda (b)
                                   `(cons ,(car b) (uiop:getenv ,(car b))))
                                 ordered))))
       (unwind-protect
            (progn
              ,@(mapcar (lambda (b)
                          `(setf (uiop:getenv ,(car b)) (or ,(second b) "")))
                        ordered)
              ,@body)
         (dolist (entry saved)
           (setf (uiop:getenv (car entry)) (or (cdr entry) "")))))))

(defun start-plain-server (app)
  (let ((listener (start-server
                   :address "127.0.0.1" :port 0 :app app)))
    (teardown-after (lambda () (ignore-errors (stop-server listener))))
    (cl-pnet:listener-bound-port listener)))

(defun raw-tls-h1-server (answer &key (address "127.0.0.1") (alpn '("http/1.1")))
  "A TLS HTTP/1.1 server that feeds ANSWER (CONN HEAD-BYTES) for each request
head on a connection. ANSWER may return :CLOSE to drop the connection after
the turn. HEAD-BYTES is a fresh vector ending at the blank line."
  (let* ((buffers (make-hash-table :test 'eq))
         (server
           (cl-pnet-tls-server:make-tls-server
            :address address :port 0
            :cert-path (cert "server-cert.pem")
            :key-path (cert "server-key.pem")
            :alpn alpn
            :on-data
            (lambda (srv conn alpn plain)
              (declare (ignore alpn))
              (let ((buf (or (gethash conn buffers)
                             (setf (gethash conn buffers)
                                   (make-array 0 :element-type '(unsigned-byte 8)
                                                 :adjustable t :fill-pointer 0)))))
                (loop for b across plain do (vector-push-extend b buf))
                (let ((close nil))
                  (loop
                    (let ((pos (search #(13 10 13 10) buf)))
                      (unless pos (return))
                      (let ((head (subseq buf 0 (+ pos 4)))
                            (rest (subseq buf (+ pos 4))))
                        (setf (fill-pointer buf) 0)
                        (loop for b across rest do (vector-push-extend b buf))
                        (when (eq :close (funcall answer conn head srv))
                          (setf close t)
                          (return)))))
                  (when close :close))))
            :on-close
            (lambda (srv conn reason)
              (declare (ignore srv reason))
              (remhash conn buffers)))))
    (teardown-after
     (lambda () (ignore-errors (cl-pnet-tls-server:close-tls-server server))))
    server))

(defun tls-h1-server-port (server)
  (cl-pnet-tls-server:tls-server-port server))

(defun raw-connect-proxy (target-port &key refuse)
  "A raw HTTP CONNECT proxy forwarding to TARGET-PORT. Returns (values port
requests-box). REQUESTS-BOX's car is a list of CONNECT request heads seen.
With REFUSE, answer 407 and close instead of tunnelling."
  (let* ((requests nil)
        (conns nil)
        (listener
          (cl-pnet:make-tcp-listener
           "127.0.0.1" 0
           :on-accept
           (lambda (client)
             (push client conns)
             (let ((buf (make-array 0 :element-type '(unsigned-byte 8)
                                      :adjustable t :fill-pointer 0))
                   (upstream nil)
                   (responded nil))
               (cl-pnet:on-data
                client
                (lambda (data)
                  (cond
                    ((null data)
                     (when upstream
                       (ignore-errors (cl-pnet:close-connection upstream))))
                    (responded
                     (when upstream (cl-pnet:send-data upstream data)))
                    (t
                     (loop for b across data do (vector-push-extend b buf))
                     (let ((pos (search #(13 10 13 10) buf)))
                       (when pos
                         (let* ((head (subseq buf 0 (+ pos 4)))
                                (rest (subseq buf (+ pos 4))))
                           (push (map 'string #'code-char head) requests)
                           (if refuse
                               (progn
                                 (cl-pnet:send-data
                                  client
                                  (bytes (http1-response
                                          "407 Proxy Authentication Required"
                                          (list (cons "Content-Length" "0")
                                                (cons "Connection" "close"))
                                          "")))
                                 (cl-pnet:close-connection client))
                               (ignore-errors
                                (cl-pnet:make-tcp-connection
                                 "127.0.0.1" target-port
                                 :on-connect
                                 (lambda (uc)
                                   (setf upstream uc responded t)
                                   (cl-pnet:send-data
                                    client
                                    (bytes (format nil "HTTP/1.1 200 Connection Established~C~C~C~C"
                                                   #\Return #\Linefeed #\Return #\Linefeed)))
                                   (when (plusp (length rest))
                                     (cl-pnet:send-data uc rest))
                                   (cl-pnet:on-data
                                    uc
                                    (lambda (udata)
                                      (if (null udata)
                                          (ignore-errors
                                            (cl-pnet:close-connection client))
                                          (cl-pnet:send-data client udata)))))
                                 :on-error
                                 (lambda (e)
                                   (declare (ignore e))
                                   (ignore-errors
                                     (cl-pnet:close-connection client))))))))))))))))))
    (teardown-after
     (lambda ()
       (ignore-errors (cl-pnet:close-listener listener))
       (dolist (c conns) (ignore-errors (cl-pnet:close-connection c)))))
    (values (cl-pnet:listener-bound-port listener) (lambda () requests))))

(defun stalling-tcp-listener ()
  "Accepts TCP connections and never answers. Returns (values port accepted-fn
closed-fn)."
  (let ((accepted 0) (closed 0))
    (let ((listener
            (cl-pnet:make-tcp-listener
             "127.0.0.1" 0
             :on-accept
             (lambda (conn)
               (incf accepted)
               (cl-pnet:on-data conn
                                (lambda (data)
                                  (when (null data) (incf closed))))))))
      (teardown-after
       (lambda () (ignore-errors (cl-pnet:close-listener listener))))
      (values (cl-pnet:listener-bound-port listener)
              (lambda () accepted)
              (lambda () closed)))))

(defun blackhole-udp-port ()
  "A bound UDP port that receives but never replies (for QUIC handshakes)."
  (loop repeat 100
        for port = (+ 30000 (random 30000))
        for sock = (cl-pnet:make-udp-socket "127.0.0.1" port)
        when sock
          do (progn
               (cl-pnet:recv-data sock (lambda (data address)
                                         (declare (ignore data address))))
               (teardown-after
                (lambda () (ignore-errors (cl-pnet:close-udp-socket sock))))
               (return port))
        finally (error "could not bind a blackhole UDP port")))

(defun bytes-vector (string)
  (map '(vector (unsigned-byte 8)) #'char-code string))

(defun request-lines (buf)
  "The raw request head as a string."
  (map 'string #'code-char buf))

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

(test h2-goaway-retries-unprocessed-stream
  "GOAWAY(last=0, NO_ERROR) leaves the stream unprocessed and it is retried
on a fresh connection, where it completes normally."
  (with-raw-loop
    (let* ((conns nil)
           (accs (make-hash-table :test 'eq))
           (status nil) (body nil) (error nil)
           (start (get-internal-real-time)))
      (let ((port
              (raw-h2-server
               (lambda (srv conn plain)
                 (let ((acc (gethash conn accs)))
                   (unless acc
                     (setf acc (make-h2-accumulator
                                (lambda (srv conn frames)
                                  (dolist (f frames)
                                    (when (= (getf f :type) balkort.h2:+frame-headers+)
                                      (let ((sid (getf f :stream-id)))
                                        (if (= 1 (length conns))
                                            ;; First connection: refused without
                                            ;; processing; stream 1 is retryable.
                                            (send-h2-frame
                                             srv conn
                                             (balkort.h2:make-frame
                                              balkort.h2:+frame-goaway+ 0
                                              (balkort.h2:encode-goaway 0 0)))
                                            (send-h2-response srv conn sid "ok")))))))
                           (gethash conn accs) acc)
                     (push conn conns)
                     (send-h2-frame srv conn
                                    (balkort.h2:make-frame
                                     balkort.h2:+frame-settings+ 0 #() 0)))
                   (funcall acc srv conn plain))))))
        (balkort.http2:http2-request
         "GET" (format nil "https://127.0.0.1:~A/" port)
         :verify nil :timeout 5 :follow-redirects nil
         :on-response (lambda (s h b &optional tr)
                        (declare (ignore h tr))
                        (setf status s body b))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or error status)) 4))
        (is (null error))
        (is (eql 200 status))
        (is (equal "ok" body))
        (is (= 2 (length conns)))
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
    (let ((listener (start-server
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
        (ignore-errors (stop-server listener))))))

(test h1-keep-alive-reuse
  "A pooled keep-alive connection is reused for the next request."
  (with-raw-loop
    (let ((listener (start-server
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
        (ignore-errors (stop-server listener))))))

(test balkort-uses-callee-event-loop
  "Balkort automatically binds to the calling thread's cl-pnet event loop."
  (let* ((loop-symbol (find-symbol "CURRENT-LOOP" "CL-PNET"))
         (loop-of (find-symbol "LOOP-OF" "BALKORT")))
    (is (and loop-symbol (fboundp loop-symbol))
        "CL-PNET:CURRENT-LOOP is available")
    (is (and loop-of (fboundp loop-of))
        "BALKORT:LOOP-OF is available")
    (when (and loop-symbol loop-of (fboundp loop-symbol) (fboundp loop-of))
      (let ((pairs (observed-loop-bindings loop-symbol loop-of 2)))
        (is (= 2 (length pairs)))
        (is (every (lambda (pair) (equal (first pair) (second pair))) pairs)
            "LOOP-OF matches CL-PNET:CURRENT-LOOP: ~S" pairs)
        (is (not (equal (first (first pairs)) (first (second pairs))))
            "distinct callee loops: ~S" pairs)))))

(test h1-pool-first-use-is-atomic
  "Concurrent first-time callers on one owner share one idle-connection table."
  (let* ((owner (list :pool-owner))
         (tables nil)
         (lock (bt:make-lock))
         (threads nil))
    (setf threads
          (loop repeat 8
                collect (bt:make-thread
                         (lambda ()
                           (let ((table (balkort.http1::%pool-for owner)))
                             (bt:with-lock-held (lock) (push table tables)))))))
    (mapc #'bt:join-thread threads)
    (is (= 8 (length tables)))
    (is (every (lambda (table) (eq table (first tables))) tables))))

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
                                     #\Return #\Linefeed))))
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
  "A request cancelled before its connection opened sends no request.
Whether the pending TCP connect is closed before the server accepts it is
kernel timing; the server may never see a connection at all."
  (with-raw-loop
    (let* ((state (list nil))
           (port (raw-h2-server (streaming-h2-scenario state)))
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
      (sleep 0.2)
      (is (null (h2-frames-of (getf (car state) :frames) balkort.h2:+frame-headers+))
          "a request went out after the cancel")
      (is (null (car calls)) "callbacks after the cancel: ~S" (car calls)))))

(test h2-cancel-during-tls-handshake-closes-connection
  "A request cancelled while its TLS handshake is stalled sends nothing and
closes the connection it opened."
  (with-raw-loop
    (multiple-value-bind (port accepted closed) (stalling-tcp-listener)
      (let ((calls (list nil)) (handle nil) (started nil))
        (cl-pnet:call-on-loop
         (lambda ()
           (setf handle
                 (balkort:http-request
                  "GET" (format nil "https://127.0.0.1:~A/" port)
                  :version :2 :verify nil
                  :on-response (lambda (&rest a) (declare (ignore a))
                                 (push :response (car calls)))
                  :on-error (lambda (e) (push (list :error e) (car calls)))))
           (setf started t)))
        (is (wait-until (lambda () started) 2))
        (is (wait-until (lambda () (>= (funcall accepted) 1)) 5)
            "the connection never reached the server")
        (cl-pnet:call-on-loop (lambda () (balkort:cancel-request handle)))
        (is (wait-until (lambda () (= (funcall accepted) (funcall closed))) 5)
            "the connection was left open")
        (sleep 0.2)
        (is (null (car calls)) "callbacks after the cancel: ~S" (car calls))))))

(test h2-tunnel-abort-during-tls-handshake-closes-connection
  "Aborting a WebSocket tunnel before its TLS transport opens closes that
transport instead of trying to send a frame through a nil connection."
  (with-raw-loop
    (multiple-value-bind (port accepted closed) (stalling-tcp-listener)
      (let ((tunnel nil) (tunnel-error nil))
        (cl-pnet:call-on-loop
         (lambda ()
           (setf tunnel
                 (balkort.http2:h2-websocket-tunnel
                  "127.0.0.1" port "/ws"
                  :use-tls t :verify nil
                  :headers '((":protocol" . "websocket"))
                  :on-headers (lambda (&rest a) (declare (ignore a)))
                  :on-error (lambda (e) (setf tunnel-error e))))))
        (is (wait-until (lambda () (not (null tunnel))) 5)
            "the tunnel was never created")
        (is (wait-until (lambda () (>= (funcall accepted) 1)) 5)
            "the connection never reached the server")
        (let ((abort-error nil))
          (cl-pnet:call-on-loop
           (lambda ()
             (handler-case
                 (balkort.http2:h2-tunnel-abort tunnel :cancelled)
               (error (e) (setf abort-error e)))))
          (is (null abort-error) "abort signalled: ~A" abort-error))
        (is (wait-until (lambda () (= (funcall accepted) (funcall closed))) 5)
            "the pending TLS transport was left open")
        (is (eq :cancelled tunnel-error)
            "tunnel abort did not report once: ~S" tunnel-error)))))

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

(test auto-streaming-uses-http3-via-alt-svc
  "A request with ON-DATA follows an Alt-Svc h3 advertisement and streams the
HTTP/3 response in DATA-frame chunks. A second :AUTO request to the same
origin uses HTTP/3 again."
  (with-raw-loop
    (let* ((h3-hits 0)
           (body (make-string 140000 :initial-element #\h))
           (sock nil) (h3-port nil))
      (multiple-value-setq (sock h3-port)
        (start-quic-server
         :address "127.0.0.1" :port 0
         :cert-path (cert "server-cert.pem")
         :key-path (cert "server-key.pem")
         :app (lambda (env)
                (declare (ignore env))
                (incf h3-hits)
                (list 200 (list :content-type "text/plain") (list body)))))
      (teardown-after (lambda () (ignore-errors (stop-quic-server sock))))
      (let* ((tcp (start-tls-app
                   (lambda (env)
                     (declare (ignore env))
                     (list 200
                           (list :content-type "text/plain"
                                 :alt-svc (format nil "h3=\":~A\"" h3-port))
                           (list "tcp")))
                   :alpn '("http/1.1")))
             (url (format nil "https://127.0.0.1:~A/" (tls-app-port tcp))))
        ;; The first response advertises HTTP/3 and is served over TCP.
        (let ((first-body nil) (error nil))
          (balkort:http-request
           "GET" url :version :auto :verify nil :timeout 5
           :follow-redirects nil
           :on-response (lambda (s h b &optional tr)
                          (declare (ignore s h tr))
                          (setf first-body b))
           :on-error (lambda (e) (setf error e)))
          (is (wait-until (lambda () (or first-body error)) 6))
          (is (null error) "advertise error ~A" error)
          (is (equal "tcp" first-body)))
        ;; Two streaming requests use the advertisement.
        (dotimes (n 2)
          (let ((events nil) (chunks nil) (error nil) (total 0)
                (seen-body nil))
            (balkort:http-request
             "GET" url :version :auto :verify nil :timeout 8
             :follow-redirects nil
             :on-headers (lambda (status headers)
                           (declare (ignore headers))
                           (push (list :headers status) events))
             :on-data (lambda (chunk)
                        (push (length chunk) chunks)
                        (incf total (length chunk)))
             :on-response (lambda (s h b &optional tr)
                            (declare (ignore s h tr))
                            (setf seen-body b)
                            (push :response events))
             :on-error (lambda (e)
                         (setf error e)
                         (push :error events)))
            (is (wait-until (lambda () (or seen-body error)) 10)
                "streaming request ~D timed out" n)
            (is (null error) "streaming request ~D error ~A" n error)
            (is (equal events '(:response (:headers 200)))
                "streaming request ~D events ~S" n events)
            (is (= (length body) total)
                "streaming request ~D on-data total ~D" n total)
            (is (= (length body) (length seen-body)))
            (is (plusp (length chunks))
                "streaming request ~D got no on-data" n)
            (is (every (lambda (len) (<= len 65536)) chunks)
                "streaming request ~D chunks ~S" n chunks)
            (is (> (length chunks) 1)
                "streaming request ~D was not chunked: ~S" n chunks)))
        (is (= 2 h3-hits) "HTTP/3 server saw ~D requests" h3-hits)))))

(test auto-alt-svc-pre-delivery-failure-falls-back-and-clears
  "A failed QUIC handshake before the request is sent forgets the Alt-Svc
advertisement, retries the request over ALPN, and the next request stays on
the origin because the advertisement is gone."
  (with-raw-loop
    (let* ((tcp-hits 0)
           (tcp (start-tls-app
                 (lambda (env)
                   (declare (ignore env))
                   (incf tcp-hits)
                   (list 200 (list :content-type "text/plain")
                         (list (format nil "tcp-~D" tcp-hits))))
                 :alpn '("http/1.1")))
           (tcp-port (tls-app-port tcp))
           (sock nil) (quic-port nil))
      (multiple-value-setq (sock quic-port)
        (cl-pnet-quic:quic-server-start
         :address "127.0.0.1" :port 0
         :cert-path (cert "server-cert.pem")
         :key-path (cert "server-key.pem")
         :protocols '("not-h3")))
      (teardown-after (lambda () (ignore-errors (cl-pnet-quic:quic-server-stop sock))))
      (let* ((url (format nil "https://127.0.0.1:~A/" tcp-port))
             (origin (balkort::%origin-key "127.0.0.1" tcp-port)))
        (setf (cl-cht:cht-gethash origin balkort::*alt-svc*)
              (list "127.0.0.1" quic-port (+ (get-universal-time) 600)))
        (let ((chunks nil) (body nil) (error nil))
          (balkort:http-request
           "GET" url :version :auto :verify nil :timeout 6
           :follow-redirects nil
           :on-data (lambda (chunk)
                      (push (map 'string #'code-char chunk) chunks))
           :on-response (lambda (s h b &optional tr)
                          (declare (ignore s h tr))
                          (setf body b))
           :on-error (lambda (e) (setf error e)))
          (is (wait-until (lambda () (or body error)) 8))
          (is (null error) "fallback error ~A" error)
          (is (equal "tcp-1" body) "fallback body ~S" body)
          (is (equal (list "tcp-1") (reverse chunks))
              "fallback on-data ~S" chunks)
          (is (= 1 tcp-hits))
          (is (null (cl-cht:cht-gethash origin balkort::*alt-svc*))
              "failed pre-delivery advertisement was not cleared"))
        (let ((body nil) (error nil))
          (balkort:http-request
           "GET" url :version :auto :verify nil :timeout 4
           :follow-redirects nil
           :on-response (lambda (s h b &optional tr)
                          (declare (ignore s h tr))
                          (setf body b))
           :on-error (lambda (e) (setf error e)))
          (is (wait-until (lambda () (or body error)) 6))
          (is (null error) "second request error ~A" error)
          (is (equal "tcp-2" body) "second request body ~S" body)
          (is (= 2 tcp-hits))
          (is (null (cl-cht:cht-gethash origin balkort::*alt-svc*))))))))

(test auto-alt-svc-post-delivery-failure-does-not-retry
  "Once the request is handed to HTTP/3, a connection failure fails the
request instead of retrying over ALPN (which could duplicate it), and the
advertisement is kept."
  (with-raw-loop
    (let* ((tcp-hits 0)
           (tcp (start-tls-app
                 (lambda (env)
                   (declare (ignore env))
                   (incf tcp-hits)
                   (list 200 (list :content-type "text/plain") (list "tcp")))
                 :alpn '("http/1.1")))
           (tcp-port (tls-app-port tcp))
           (sock nil) (quic-port nil))
      (multiple-value-setq (sock quic-port)
        (start-quic-server
         :address "127.0.0.1" :port 0
         :cert-path (cert "server-cert.pem")
         :key-path (cert "server-key.pem")
         :app (lambda (env)
                (let ((h3 (getf env :h3-conn)))
                  (when h3
                    (cl-pnet-quic:quic-close-connection
                     (cl-pnet-http3:h3-connection-quic-conn h3) 42)))
                :async)))
      (teardown-after (lambda () (ignore-errors (stop-quic-server sock))))
      (let* ((url (format nil "https://127.0.0.1:~A/" tcp-port))
             (origin (balkort::%origin-key "127.0.0.1" tcp-port)))
        (setf (cl-cht:cht-gethash origin balkort::*alt-svc*)
              (list "127.0.0.1" quic-port (+ (get-universal-time) 600)))
        (let ((body nil) (error nil))
          (balkort:http-request
           "GET" url :version :auto :verify nil :timeout 5
           :follow-redirects nil
           :on-response (lambda (s h b &optional tr)
                          (declare (ignore s h tr))
                          (setf body b))
           :on-error (lambda (e) (setf error e)))
          (is (wait-until (lambda () (or body error)) 8))
          (is (null body) "post-delivery failure delivered a response")
          (is (not (null error)) "post-delivery failure did not report an error")
          (is (search "42" (princ-to-string error))
              "post-delivery error ~S" error)
          (is (zerop tcp-hits)
              "the failed HTTP/3 request was retried over TCP")
          (is (not (null (cl-cht:cht-gethash origin balkort::*alt-svc*)))
              "a delivered request's advertisement was cleared"))))))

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

;;; ---- audit findings 0-13: unit and integration regressions ----

(test parse-url-shared-variants-and-validity
  "The shared URL parser handles query-only URLs, userinfo, IPv6 literals,
fragments and Host formatting, and rejects malformed URLs."
  (multiple-value-bind (scheme host port path userinfo)
      (balkort.url:parse-url "http://127.0.0.1:8991?q=1")
    (is (string= scheme "http"))
    (is (string= host "127.0.0.1"))
    (is (= port 8991))
    (is (string= path "/?q=1"))
    (is (null userinfo)))
  (multiple-value-bind (scheme host port path userinfo)
      (balkort.url:parse-url "http://u:p@127.0.0.1:8991/u")
    (declare (ignore scheme host port))
    (is (string= path "/u"))
    (is (string= userinfo "u:p")))
  (multiple-value-bind (scheme host port path userinfo)
      (balkort.url:parse-url "http://[::1]:8993/six")
    (declare (ignore scheme userinfo))
    (is (string= host "::1"))
    (is (= port 8993))
    (is (string= path "/six"))
    (is (string= "[::1]:8993"
                 (balkort.url:host-header-value host port "http"))))
  (multiple-value-bind (scheme host port path)
      (balkort.url:parse-url "http://example.com/p?q=1#frag")
    (declare (ignore scheme host port))
    (is (string= path "/p?q=1")))
  (multiple-value-bind (scheme host port path)
      (balkort.url:parse-url "http://example.com#frag")
    (declare (ignore scheme host port))
    (is (string= path "/")))
  (is (string= "example.com"
               (balkort.url:host-header-value "example.com" 80 "http")))
  (is (string= "example.com:8080"
               (balkort.url:host-header-value "example.com" 8080 "http")))
  (is (string= "example.com"
               (balkort.url:host-header-value "example.com" 443 "https")))
  (is (string= "example.com:8443"
               (balkort.url:host-header-value "example.com" 8443 "https")))
  (signals error (balkort.url:parse-url "http:///"))
  (signals error (balkort.url:parse-url "http://example.com:99999/"))
  (signals error (balkort.url:parse-url "http://example.com:/"))
  (signals error (balkort.url:parse-url
                  (format nil "http://example.com/~C" #\Return)))
  (signals error (balkort.url:parse-url
                  (format nil "http://exam~Cple.com/" #\Linefeed)))
  (signals error (balkort.url:parse-url
                  (format nil "http://example.com/~C" (code-char 0)))))

(test next-redirect-request-policy-and-origin
  "Redirects rewrite only the method/body browsers rewrite, keep harmless
headers, strip Host, strip origin credentials on a cross-origin hop and
always strip fragments."
  (flet ((headers (&rest names)
           (mapcar (lambda (n) (cons n "v")) names)))
    (multiple-value-bind (method url headers body)
        (balkort.url:next-redirect-request
         302 "POST" "http://a.test/start"
         (headers "Authorization" "Cookie" "Content-Type" "Content-Length"
                  "X-Keep" "Host")
         "payload" "/next#frag")
      (is (string= method "GET"))
      (is (string= url "http://a.test/next"))
      (is (null body))
      (is (assoc "x-keep" headers :test #'string-equal))
      (is (assoc "authorization" headers :test #'string-equal))
      (is (not (assoc "host" headers :test #'string-equal)))
      (is (not (assoc "content-type" headers :test #'string-equal)))
      (is (not (assoc "content-length" headers :test #'string-equal))))
    (multiple-value-bind (method url)
        (balkort.url:next-redirect-request
         301 "POST" "http://a.test/start" '() "x" "/next")
      (declare (ignore url))
      (is (string= method "GET")))
    (multiple-value-bind (method)
        (balkort.url:next-redirect-request
         303 "PUT" "http://a.test/start" '() "x" "/next")
      (is (string= method "GET")))
    (multiple-value-bind (method)
        (balkort.url:next-redirect-request
         303 "HEAD" "http://a.test/start" '() nil "/next")
      (is (string= method "HEAD")))
    (multiple-value-bind (method url headers body)
        (balkort.url:next-redirect-request
         307 "POST" "http://a.test/start"
         (headers "Content-Type" "Host" "X-Keep") "payload" "/next")
      (is (string= method "POST"))
      (is (string= url "http://a.test/next"))
      (is (equal body "payload"))
      (is (assoc "content-type" headers :test #'string-equal))
      (is (not (assoc "host" headers :test #'string-equal))))
    (multiple-value-bind (method url headers body)
        (balkort.url:next-redirect-request
         308 "PUT" "http://a.test/start" '() "payload" "/next")
      (declare (ignore url headers))
      (is (string= method "PUT"))
      (is (equal body "payload")))
    (multiple-value-bind (method url headers body)
        (balkort.url:next-redirect-request
         302 "POST" "http://u:p@a.test:80/start"
         (headers "Authorization" "Cookie" "Proxy-Authorization" "X-Keep")
         "payload" "http://b.test:81/next")
      (is (string= method "GET"))
      (is (string= url "http://b.test:81/next"))
      (is (null body))
      (is (not (assoc "authorization" headers :test #'string-equal)))
      (is (not (assoc "cookie" headers :test #'string-equal)))
      (is (not (assoc "proxy-authorization" headers :test #'string-equal)))
      (is (assoc "x-keep" headers :test #'string-equal)))
    (multiple-value-bind (method url headers body)
        (balkort.url:next-redirect-request
         302 "GET" "http://a.test/start"
         (headers "Authorization" "Cookie" "Proxy-Authorization" "X-Keep")
         nil "https://a.test/next")
      (declare (ignore body))
      (is (string= method "GET"))
      (is (string= url "https://a.test/next"))
      (is (not (assoc "authorization" headers :test #'string-equal)))
      (is (not (assoc "cookie" headers :test #'string-equal)))
      (is (not (assoc "proxy-authorization" headers :test #'string-equal)))
      (is (assoc "x-keep" headers :test #'string-equal)))))

(test no-proxy-patterns-and-proxy-selection
  "NO_PROXY matches exact hosts, domains, wildcards and ports; proxy-for-url
honours explicit proxies and the scheme-specific environment variables."
  (is (balkort.url:no-proxy-p "example.com" 80 "example.com"))
  (is (balkort.url:no-proxy-p "www.example.com" 80 ".example.com"))
  (is (balkort.url:no-proxy-p "a.b.example.com" 443 "*.example.com"))
  (is (balkort.url:no-proxy-p "example.com" 8080 "example.com:8080"))
  (is (not (balkort.url:no-proxy-p "example.com" 8081 "example.com:8080")))
  (is (balkort.url:no-proxy-p "example.com" 80 "other.test, example.com"))
  (is (balkort.url:no-proxy-p "::1" 8993 "[::1]:8993"))
  (is (balkort.url:no-proxy-p "anything.test" 80 "*"))
  (is (not (balkort.url:no-proxy-p "notexample.com" 80 "example.com")))
  (is (string= "http://explicit:3128"
               (balkort.url:proxy-for-url "http://example.com/"
                                          "http://explicit:3128")))
  (with-env-vars (("HTTP_PROXY" "http://http-proxy:8080")
                  ("http_proxy" nil)
                  ("HTTPS_PROXY" "http://https-proxy:8443")
                  ("https_proxy" nil)
                  ("ALL_PROXY" "http://all-proxy:1080")
                  ("all_proxy" nil)
                  ("NO_PROXY" nil)
                  ("no_proxy" nil))
    (is (string= "http://http-proxy:8080"
                 (balkort.url:proxy-for-url "http://example.com/")))
    (is (string= "http://https-proxy:8443"
                 (balkort.url:proxy-for-url "https://example.com/")))
    (with-env-vars (("HTTPS_PROXY" nil))
      (is (string= "http://all-proxy:1080"
                   (balkort.url:proxy-for-url "https://example.com/"))))
    (with-env-vars (("NO_PROXY" "example.com")
                    ("no_proxy" nil))
      (is (null (balkort.url:proxy-for-url "http://www.example.com/")))
      (is (string= "http://explicit:3128"
                   (balkort.url:proxy-for-url
                    "http://www.example.com/" "http://explicit:3128"))))
    (with-env-vars (("HTTP_PROXY" "")
                    ("NO_PROXY" nil)
                    ("no_proxy" nil))
      (is (string= "http://all-proxy:1080"
                   (balkort.url:proxy-for-url "http://example.com/"))))))

(test codec-serializer-rejects-controls
  "The HTTP/1 codec refuses CR, LF and NUL in method, target, header names,
header values and reason, and rejects malformed header pairs."
  (flet ((req (&key (method "GET") (uri "/") (headers nil) (body nil))
           (cl-http1-codec:%make-http-request
            :method method :uri uri :version-major 1 :version-minor 1
            :headers headers :body body))
         (resp (&key (reason "OK") (headers nil))
           (cl-http1-codec:%make-http-response
            :status 200 :reason reason :version-major 1 :version-minor 1
            :headers headers)))
    (dolist (bad (list (format nil "GE~CT" #\Return)
                       (format nil "GE~CT" #\Linefeed)
                       (format nil "GE~CT" (code-char 0))))
      (signals error (cl-http1-codec:serialize-http-request (req :method bad))))
    (dolist (bad (list (format nil "/a~Cb" #\Return)
                       (format nil "/a~Cb" #\Linefeed)
                       (format nil "/a~Cb" (code-char 0))))
      (signals error (cl-http1-codec:serialize-http-request (req :uri bad))))
    (dolist (bad (list (format nil "X-Bad~CName" #\Return)
                       (format nil "X-Bad~CName" #\Linefeed)
                       (format nil "X-Bad~CName" (code-char 0))))
      (signals error
        (cl-http1-codec:serialize-http-request
         (req :headers (list (cons bad "ok"))))))
    (dolist (bad (list (format nil "ok~CX: y" #\Return)
                       (format nil "ok~CX: y" #\Linefeed)
                       (format nil "ok~C" (code-char 0))))
      (signals error
        (cl-http1-codec:serialize-http-request
         (req :headers (list (cons "X-Test" bad))))))
    (dolist (bad (list (format nil "O~CK" #\Return)
                       (format nil "O~CK" #\Linefeed)
                       (format nil "O~CK" (code-char 0))))
      (signals error (cl-http1-codec:serialize-http-response (resp :reason bad))))
    (signals error (cl-http1-codec:serialize-http-request
                    (req :headers (list '("X-Test" "a" "b")))))
    (signals error (cl-http1-codec:serialize-http-request
                    (req :headers (list "X-Test"))))
    ;; A valid request still serializes.
    (is (typep (cl-http1-codec:serialize-http-request
                (req :method "POST" :uri "/ok"
                     :headers (list (cons "Host" "example.com"))))
               '(simple-array (unsigned-byte 8) (*))))))

(defun parser-outcome (text &rest keys)
  "Feed TEXT to a fresh streaming response parser. Returns (values status
body error done trailers)."
  (let ((body (make-array 0 :element-type '(unsigned-byte 8)
                            :adjustable t :fill-pointer 0))
        (status nil) (error nil) (done nil) (trailers nil))
    (let ((parser (apply #'cl-http1-codec:make-http1-parser
                         :kind :response
                         :on-status-line
                         (lambda (major minor code reason)
                           (declare (ignore major minor reason))
                           (setf status code))
                         :on-body
                         (lambda (buf start end)
                           (loop for i from start below end
                                 do (vector-push-extend (aref buf i) body)))
                         :on-message-end
                         (lambda (tr) (setf done t trailers tr))
                         :on-error (lambda (e) (setf error e))
                         keys)))
      (cl-http1-codec:http1-parser-feed parser (bytes text))
      (values status body error done trailers))))

(test streaming-parser-limits
  "The streaming HTTP/1 parser bounds lines, header bytes, header count,
chunk-size syntax, trailers and body size, and still decodes normal frames."
  (multiple-value-bind (status body error done)
      (parser-outcome
       (http1-response "200 OK"
                       (list (cons "Content-Length" "5"))
                       "hello"))
    (is (null error))
    (is (eql 200 status))
    (is (not (null done)))
    (is (string= "hello" (map 'string #'code-char body))))
  ;; A single long line exceeds the default 8192 byte line limit.
  (multiple-value-bind (status body error done)
      (parser-outcome
       (concatenate 'string "HTTP/1.1 200 "
                    (make-string 9000 :initial-element #\x)
                    +crlf+ +crlf+))
    (declare (ignore status body done))
    (is (not (null error)))
    (is (search "line exceeds" (princ-to-string error))))
  ;; Many legal-length headers exceed the default 65536 byte header budget.
  (multiple-value-bind (status body error done)
      (parser-outcome
       (with-output-to-string (s)
         (format s "HTTP/1.1 200 OK~AContent-Length: 0~A" +crlf+ +crlf+)
         (dotimes (i 10)
           (format s "X-Pad-~D: ~A~A" i
                   (make-string 7000 :initial-element #\y) +crlf+))
         (format s "~A" +crlf+)))
    (declare (ignore status body done))
    (is (not (null error)))
    (is (search "headers exceed" (princ-to-string error))))
  ;; Header count limit.
  (multiple-value-bind (status body error done)
      (parser-outcome
       (with-output-to-string (s)
         (format s "HTTP/1.1 200 OK~AContent-Length: 0~A" +crlf+ +crlf+)
         (dotimes (i 129)
           (format s "X-N: ~D~A" i +crlf+))
         (format s "~A" +crlf+)))
    (declare (ignore status body done))
    (is (not (null error)))
    (is (search "too many headers" (princ-to-string error))))
  ;; Chunk-size line with too many hex digits.
  (multiple-value-bind (status body error done)
      (parser-outcome
       (concatenate 'string "HTTP/1.1 200 OK" +crlf+
                    "Transfer-Encoding: chunked" +crlf+ +crlf+
                    (make-string 20 :initial-element #\f) +crlf+ "x"))
    (declare (ignore status body done))
    (is (not (null error)))
    (is (search "chunk size is too long" (princ-to-string error))))
  ;; Body limit for Content-Length and for chunked bodies.
  (multiple-value-bind (status body error done)
      (parser-outcome
       (http1-response "200 OK" (list (cons "Content-Length" "20"))
                       (make-string 20 :initial-element #\z))
       :body-limit 10)
    (declare (ignore status body done))
    (is (not (null error)))
    (is (search "body exceeds" (princ-to-string error))))
  (multiple-value-bind (status body error done)
      (parser-outcome
       (concatenate 'string "HTTP/1.1 200 OK" +crlf+
                    "Transfer-Encoding: chunked" +crlf+ +crlf+
                    "14" +crlf+ (make-string 20 :initial-element #\z) +crlf+
                    "0" +crlf+ +crlf+)
       :body-limit 10)
    (declare (ignore status body done))
    (is (not (null error)))
    (is (search "body exceeds" (princ-to-string error))))
  ;; Trailer bytes and count are bounded too.
  (multiple-value-bind (status body error done)
      (parser-outcome
       (concatenate 'string "HTTP/1.1 200 OK" +crlf+
                    "Transfer-Encoding: chunked" +crlf+ +crlf+
                    "0" +crlf+
                    "X-Trailer: " (make-string 500 :initial-element #\t) +crlf+
                    +crlf+)
       :header-limit 100)
    (declare (ignore status body done))
    (is (not (null error)))
    (is (search "trailers exceed" (princ-to-string error))))
  (multiple-value-bind (status body error done)
      (parser-outcome
       (with-output-to-string (s)
         (format s "HTTP/1.1 200 OK~ATransfer-Encoding: chunked~A~A0~A"
                 +crlf+ +crlf+ +crlf+ +crlf+)
         (dotimes (i 130)
           (format s "X-T~D: v~A" i +crlf+))
         (format s "~A" +crlf+)))
    (declare (ignore status body done))
    (is (not (null error)))
    (is (search "too many trailers" (princ-to-string error))))
  ;; Ambiguous framing is rejected.
  (multiple-value-bind (status body error done)
      (parser-outcome
       (concatenate 'string "HTTP/1.1 200 OK" +crlf+
                    "Content-Length: 1" +crlf+
                    "Content-Length: 2" +crlf+ +crlf+ "hi"))
    (declare (ignore status body done))
    (is (not (null error)))
    (is (search "conflicting Content-Length" (princ-to-string error))))
  (multiple-value-bind (status body error done)
      (parser-outcome
       (concatenate 'string "HTTP/1.1 200 OK" +crlf+
                    "Content-Length: 1" +crlf+
                    "Transfer-Encoding: chunked" +crlf+ +crlf+
                    "1" +crlf+ "a" +crlf+ "0" +crlf+ +crlf+))
    (declare (ignore status body done))
    (is (not (null error))))
  ;; Feeding a normal response in many small chunks works and stays linear
  ;; enough for a header sized near the default limit.
  (let ((parser (cl-http1-codec:make-http1-parser :kind :response))
        (body (make-array 0 :element-type '(unsigned-byte 8)
                            :adjustable t :fill-pointer 0))
        (done nil) (error nil)
        (wire (bytes (with-output-to-string (s)
                       (format s "HTTP/1.1 200 OK~A" +crlf+)
                       (dotimes (i 8)
                         (format s "X-Pad-~D: ~A~A" i
                                 (make-string 4000 :initial-element #\p) +crlf+))
                       (format s "Content-Length: 2~A~Aok" +crlf+ +crlf+)))))
    (setf (cl-http1-codec::http1-parser-callbacks parser)
          (list :on-body
                (lambda (buf start end)
                  (loop for i from start below end
                        do (vector-push-extend (aref buf i) body)))
                :on-message-end (lambda (tr)
                                  (declare (ignore tr))
                                  (setf done t))
                :on-error (lambda (e) (setf error e))))
    (let ((start (get-internal-real-time)))
      (loop for i from 0 below (length wire) by 64
            do (cl-http1-codec:http1-parser-feed
                parser wire :start i :end (min (length wire) (+ i 64))))
      ;; A 32 KB head fed in 64-byte pieces must not take anything like
      ;; quadratic time (the old per-piece rescan was millions of scans).
      (is (< (- (get-internal-real-time) start)
             (* 2 internal-time-units-per-second))))
    (is (null error))
    (is (not (null done)))
    (is (string= "ok" (map 'string #'code-char body))))
  ;; The client response-parser helper passes BODY-LIMIT through, and NIL
  ;; really disables it.
  (let ((errors nil))
    (let ((parse (balkort.http1::make-http1-response-parser
                  "GET" :body-limit 4
                  :on-error (lambda (e) (push e errors)))))
      (funcall parse
               (bytes (http1-response
                       "200 OK" (list (cons "Content-Length" "5")) "hello"))
               nil)
      (is (not (null errors)))
      (is (search "body exceeds" (princ-to-string (first errors))))))
  (let ((body nil) (errors nil))
    (let ((parse (balkort.http1::make-http1-response-parser
                  "GET" :body-limit nil
                  :on-body (lambda (octets) (setf body octets))
                  :on-error (lambda (e) (push e errors)))))
      (funcall parse
               (bytes (http1-response
                       "200 OK" (list (cons "Content-Length" "5")) "hello"))
               nil)
      (is (null errors))
      (is (string= "hello" (map 'string #'code-char body))))))

(test h1-host-port-and-url-variants-on-wire
  "Plain HTTP sends the non-default port in Host, accepts query-only URLs,
userinfo, and strips fragments before sending the request target."
  (with-raw-loop
    (let ((captured nil))
      (let ((port (raw-h1-server
                   (lambda (conn buf)
                     (push (list :head (request-lines buf)
                                 :path (request-path buf)
                                 :host (request-header buf "host")
                                 :auth (request-header buf "authorization"))
                           captured)
                     (cl-pnet:send-data
                      conn
                      (bytes (http1-response
                              "200 OK"
                              (list (cons "Content-Length" "2")
                                    (cons "Connection" "close"))
                              "ok")))
                     (cl-pnet:close-connection conn)
                     nil))))
        (flet ((fetch (url)
                 (let ((result nil))
                   (balkort:http-get url
                                     :version :1.1 :timeout 3
                                     :keep-alive nil :follow-redirects nil
                                     :on-response (lambda (s h b &optional tr)
                                                    (declare (ignore h tr))
                                                    (setf result (list s b)))
                                     :on-error (lambda (e) (setf result (list :error e))))
                   (is (wait-until (lambda () result) 4))
                   result)))
          (is (equal '(200 "ok")
                     (fetch (format nil "http://127.0.0.1:~A?q=1#frag" port))))
          (let ((last (first captured)))
            (is (string= (getf last :path) "/?q=1"))
            (is (string= (getf last :host) (format nil "127.0.0.1:~A" port)))
            (is (null (getf last :auth))))
          (is (equal '(200 "ok")
                     (fetch (format nil "http://u:p@127.0.0.1:~A/u" port))))
          (let ((last (first captured)))
            (is (string= (getf last :path) "/u"))
            (is (string= (getf last :host) (format nil "127.0.0.1:~A" port)))
            (is (null (getf last :auth))
                "userinfo must not become an Authorization header"))
          (is (equal '(200 "ok")
                     (fetch (format nil "http://127.0.0.1:~A/p?q=1#gone" port))))
          (let ((last (first captured)))
            (is (string= (getf last :path) "/p?q=1"))))))))

(test h1-ipv6-url
  "An IPv6 literal URL is connected to and sent with bracketed authority."
  (with-raw-loop
    (let* ((captured nil)
           (port (handler-case
                     (raw-h1-server
                      (lambda (conn buf)
                        (push (list :path (request-path buf)
                                    :host (request-header buf "host"))
                              captured)
                        (cl-pnet:send-data
                         conn
                         (bytes (http1-response
                                 "200 OK"
                                 (list (cons "Content-Length" "2")
                                       (cons "Connection" "close"))
                                 "ok")))
                        (cl-pnet:close-connection conn)
                        nil)
                      :address "::1")
                   (error () nil))))
      (if (null port)
          (is (null port))
          (let ((result nil))
            (balkort:http-get (format nil "http://[::1]:~A/six" port)
                              :version :1.1 :timeout 3 :keep-alive nil
                              :follow-redirects nil
                              :on-response (lambda (s h b &optional tr)
                                             (declare (ignore h tr))
                                             (setf result (list s b)))
                              :on-error (lambda (e) (setf result (list :error e))))
            (is (wait-until (lambda () result) 4))
            (is (equal '(200 "ok") result))
            (is (string= (getf (first captured) :path) "/six"))
            (is (string= (getf (first captured) :host)
                         (format nil "[::1]:~A" port))))))))

(test h2-query-url-without-slash
  "HTTP/2 sends :path with the leading slash and target :authority for a
query-only URL."
  (with-raw-loop
    (let ((path nil) (authority nil) (responded nil) (status nil) (error nil))
      (let ((port
              (raw-h2-server
               (make-h2-accumulator
                (lambda (srv conn frames)
                  (dolist (f frames)
                    (when (= (getf f :type) balkort.h2:+frame-headers+)
                      (let* ((hpack (balkort.hpack:make-hpack-context))
                             (decoded
                               (balkort.hpack:decode-headers
                                hpack (getf f :payload)))
                             (sid (getf f :stream-id)))
                        (setf path (second (find ":path" decoded
                                                 :key #'first
                                                 :test #'string=))
                              authority (second (find ":authority" decoded
                                                      :key #'first
                                                      :test #'string=)))
                        (unless responded
                          (setf responded t)
                          (send-h2-response srv conn sid "ok"))))))))))
        (balkort.http2:http2-request
         "GET" (format nil "https://127.0.0.1:~A?q=1" port)
         :verify nil :timeout 3 :follow-redirects nil
         :on-response (lambda (s h b &optional tr)
                        (declare (ignore h b tr))
                        (setf status s))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or status error)) 4))
        (is (null error))
        (is (eql 200 status))
        (is (string= path "/?q=1"))
        (is (string= authority (format nil "127.0.0.1:~A" port)))))))

(test h2-response-body-bytes-exact-across-frames
  "A >16 KB HTTP/2 response split into many DATA frames keeps every byte.
This is the byte-exact companion to H2-LARGE-BODY: the old append buffer
corrupted bytes when it grew while DATA frames were appended."
  (let* ((size 60000)
         (body (make-array size :element-type '(unsigned-byte 8))))
    (dotimes (i size)
      (setf (aref body i) (mod (+ (* i 37) 11) 256)))
    (let ((expected (map 'string #'code-char body))
          (status nil) (response-body nil) (error nil)
          (chunks (make-array 0 :element-type '(unsigned-byte 8)
                                :adjustable t :fill-pointer 0)))
      (with-raw-loop
        (let ((port
                (raw-h2-server
                 (let ((greeted nil))
                   (make-h2-accumulator
                    (lambda (srv conn frames)
                      (dolist (f frames)
                        (when (and (= (getf f :type) balkort.h2:+frame-headers+)
                                   (not greeted))
                          (setf greeted t)
                          (let* ((sid (getf f :stream-id))
                                 (hpack (balkort.hpack:make-hpack-context))
                                 (head-block
                                   (balkort.hpack:encode-headers
                                    hpack (list (list ":status" "200")
                                                (list "content-type" "text/plain"))))
                                 (frame-list
                                   (list (balkort.h2:make-frame
                                          balkort.h2:+frame-headers+ sid
                                          head-block
                                          balkort.h2:+flag-end-headers+))))
                            (loop for start from 0 below size by 1000
                                  for end = (min size (+ start 1000))
                                  for last = (= end size)
                                  do (push
                                      (balkort.h2:make-frame
                                       balkort.h2:+frame-data+ sid
                                       (subseq body start end)
                                       (if last balkort.h2:+flag-end-stream+ 0))
                                      frame-list))
                            ;; One write: every frame arrives in one read.
                            (cl-pnet-tls-server:tls-server-send
                             srv conn
                             (apply #'concatenate '(vector (unsigned-byte 8))
                                    (mapcar #'balkort.h2:encode-frame
                                            (nreverse frame-list)))))))))))))
          (balkort.http2:http2-request
           "GET" (format nil "https://127.0.0.1:~A/" port)
           :verify nil :timeout 4 :follow-redirects nil
           :on-data (lambda (chunk)
                      (loop for b across chunk
                            do (vector-push-extend b chunks)))
           :on-response (lambda (s h b &optional tr)
                          (declare (ignore h tr))
                          (setf status s response-body b))
           :on-error (lambda (e) (setf error e)))
          (is (wait-until (lambda () (or status error)) 5))
          (is (null error) "~A" error)
          (is (eql 200 status))
          (is (= size (length response-body)))
          (is (string= expected response-body))
          (is (= size (length chunks)))
          (is (equalp body chunks)))))))

(test h1-large-response-body-and-limits
  "A large HTTP/1 response is delivered exactly, and client-side response
header/body limits fail the request with an error rather than reading
unbounded input."
  (with-raw-loop
    ;; Large body split across many socket writes.
    (let* ((size 200000)
           (body (make-array size :element-type '(unsigned-byte 8))))
      (dotimes (i size)
        (setf (aref body i) (mod (* i 19) 256)))
      (let ((status nil) (body-str nil) (error nil)
            (on-data-bytes 0)
            (port
              (raw-h1-server
               (lambda (conn buf)
                 (declare (ignore buf))
                 (let* ((head (bytes (format nil "HTTP/1.1 200 OK~AContent-Length: ~D~A~A"
                                             +crlf+ size +crlf+ +crlf+)))
                        (all (concatenate '(vector (unsigned-byte 8)) head body))
                        (chunks (ceiling (length all) 4096))
                        (pending chunks)
                        (closed nil))
                   (flet ((ack ()
                            (when (and (not closed) (zerop (decf pending)))
                              (setf closed t)
                              (cl-pnet:close-connection conn))))
                     (loop for start from 0 below (length all) by 4096
                           do (cl-pnet:send-data
                               conn (subseq all start (min (length all) (+ start 4096)))
                               :on-write (lambda (&rest args)
                                           (declare (ignore args))
                                           (ack))
                               :on-error (lambda (&rest args)
                                           (declare (ignore args))
                                           (ack))))))
                 nil))))
        (balkort:http-get (format nil "http://127.0.0.1:~A/" port)
                          :version :1.1 :timeout 4 :keep-alive nil
                          :follow-redirects nil
                          :on-data (lambda (chunk) (incf on-data-bytes (length chunk)))
                          :on-response (lambda (s h b &optional tr)
                                         (declare (ignore h tr))
                                         (setf status s body-str b))
                          :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or status error)) 5))
        (is (null error) "~A" error)
        (is (eql 200 status))
        (is (= size (length body-str)))
        (is (equalp body (map '(vector (unsigned-byte 8)) #'char-code body-str)))
        (is (= size on-data-bytes))))
    ;; Over-limit response header block.
    (let* ((oversized
             (with-output-to-string (s)
               (format s "HTTP/1.1 200 OK~AContent-Length: 0~A" +crlf+ +crlf+)
               (dotimes (i 10)
                 (format s "X-Pad-~D: ~A~A" i
                         (make-string 7000 :initial-element #\q) +crlf+))
               (format s "~A" +crlf+)))
           (port (raw-h1-server (raw-h1-responder (bytes oversized))))
           (status nil) (error nil))
      (balkort:http-get (format nil "http://127.0.0.1:~A/" port)
                        :version :1.1 :timeout 3 :keep-alive nil
                        :follow-redirects nil
                        :on-response (lambda (s &rest args)
                                       (declare (ignore args))
                                       (setf status s))
                        :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error)) 4))
      (is (null status))
      (is (not (null error)))
      (is (search "headers exceed" (princ-to-string error))))
    ;; Over-limit response body when the caller sets :body-limit.
    (let* ((response (bytes (http1-response
                             "200 OK"
                             (list (cons "Content-Length" "20")
                                   (cons "Connection" "close"))
                             (make-string 20 :initial-element #\z))))
           (port (raw-h1-server (raw-h1-responder response)))
           (status nil) (error nil))
      (balkort.http1:http1-request
       "GET" (format nil "http://127.0.0.1:~A/" port)
       :timeout 3 :follow-redirects nil :body-limit 10
       :on-response (lambda (s &rest args)
                      (declare (ignore args))
                      (setf status s))
       :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error)) 4))
      (is (null status))
      (is (not (null error)))
      (is (search "body exceeds" (princ-to-string error))))))

(test h1-timeout-covers-dns-connect-and-response
  "One timeout bounds HTTP/1.1 name resolution, a stalled response and a
pending connection; the transport closes when it fires."
  (with-raw-loop
    ;; DNS stalls.
    (let ((error nil)
          (start (get-internal-real-time)))
      (balkort.http1:http1-request
       "GET" "http://slow.invalid/"
       :timeout 0.25 :follow-redirects nil
       :resolver (lambda (host ok err)
                   (declare (ignore host ok err))
                   nil)
       :on-response (lambda (&rest args) (declare (ignore args)))
       :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () error) 2))
      (is (not (null error)))
      (is (search "timeout" (string-downcase (princ-to-string error))))
      (is (< (- (get-internal-real-time) start)
             (* 2 internal-time-units-per-second))))
    ;; TCP connect hangs: use a blackhole address through the resolver. The
    ;; listener address is a bogus route (192.0.2.1, TEST-NET-1) and should
    ;; not connect; the timeout must fire regardless.
    (let ((error nil)
          (start (get-internal-real-time)))
      (balkort.http1:http1-request
       "GET" "http://blackhole.invalid/"
       :timeout 0.25 :follow-redirects nil
       :resolver (lambda (host ok err)
                   (declare (ignore host err))
                   (funcall ok "192.0.2.1"))
       :on-response (lambda (&rest args) (declare (ignore args)))
       :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () error) 2))
      (is (not (null error)))
      (is (search "timeout" (string-downcase (princ-to-string error))))
      (is (< (- (get-internal-real-time) start)
             (* 2 internal-time-units-per-second))))
    ;; TLS handshake stalls: listener accepts and never answers.
    (multiple-value-bind (port accepted closed) (stalling-tcp-listener)
      (declare (ignore accepted))
      (let ((error nil))
        (balkort.http1:http1-request
         "GET" (format nil "https://127.0.0.1:~A/" port)
         :verify nil :timeout 0.25 :follow-redirects nil
         :on-response (lambda (&rest args) (declare (ignore args)))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () error) 2))
        (is (not (null error)))
        (is (wait-until (lambda () (>= (funcall closed) 1)) 1))))
    ;; Plain response stalls.
    (multiple-value-bind (port accepted closed) (stalling-tcp-listener)
      (declare (ignore accepted))
      (let ((error nil))
        (balkort.http1:http1-request
         "GET" (format nil "http://127.0.0.1:~A/" port)
         :timeout 0.25 :follow-redirects nil
         :on-response (lambda (&rest args) (declare (ignore args)))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () error) 2))
        (is (not (null error)))
        (is (search "timeout" (string-downcase (princ-to-string error))))
        (is (wait-until (lambda () (>= (funcall closed) 1)) 1)))))
  ;; A stalled resolver for an HTTP/2 request too.
  (with-raw-loop
    (let ((error nil)
          (start (get-internal-real-time)))
      (balkort.http2:http2-request
       "GET" "https://slow.invalid/"
       :verify nil :timeout 0.25 :follow-redirects nil
       :resolver (lambda (host ok err) (declare (ignore host ok err)) nil)
       :on-response (lambda (&rest args) (declare (ignore args)))
       :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () error) 2))
      (is (not (null error)))
      (is (search "timeout" (string-downcase (princ-to-string error))))
      (is (< (- (get-internal-real-time) start)
             (* 2 internal-time-units-per-second))))
    ;; TLS handshake stalls for HTTP/2: timeout abandons and closes.
    (multiple-value-bind (port accepted closed) (stalling-tcp-listener)
      (declare (ignore accepted))
      (let ((error nil))
        (balkort.http2:http2-request
         "GET" (format nil "https://127.0.0.1:~A/" port)
         :verify nil :timeout 0.25 :follow-redirects nil
         :on-response (lambda (&rest args) (declare (ignore args)))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () error) 2))
        (is (not (null error)))
        (is (wait-until (lambda () (>= (funcall closed) 1)) 1))))))

(test h3-timeout-and-cancel-during-dns-and-handshake
  "HTTP/3 uses one timeout covering DNS, handshake and response, and a cancel
during DNS or a pending QUIC handshake stops without callbacks."
  (with-raw-loop
    ;; Blackhole UDP: handshake never completes.
    (let* ((port (blackhole-udp-port))
           (errors nil)
           (responses 0)
           (start (get-internal-real-time)))
      (balkort.http3:http3-request
       "GET" (format nil "https://127.0.0.1:~A/" port)
       :verify nil :timeout 0.25
       :on-response (lambda (&rest args)
                      (declare (ignore args))
                      (incf responses))
       :on-error (lambda (e) (push e errors)))
      (is (wait-until (lambda () errors) 2))
      (is (= 1 (length errors)))
      (is (eq :timeout (first errors)))
      (is (< (- (get-internal-real-time) start)
             (* 2 internal-time-units-per-second)))
      (sleep 0.2)
      (is (= 1 (length errors)))
      (is (zerop responses)))
    ;; DNS stalls.
    (let ((errors nil))
      (balkort.http3:http3-request
       "GET" "https://slow.invalid/"
       :timeout 0.2
       :resolver (lambda (host ok err)
                   (declare (ignore host ok err))
                   nil)
       :on-error (lambda (e) (push e errors)))
      (is (wait-until (lambda () errors) 2))
      (is (equal '(:timeout) errors)))
    ;; Cancel while DNS is pending: no callback, and a late resolver answer
    ;; must not start the connection either.
    (let ((errors nil) (responses 0) (resolver-called nil)
          (saved-ok nil))
      (let ((handle
              (balkort:http-request
               "GET" "https://cancel.invalid/"
               :version :3 :timeout 5
               :resolver (lambda (host ok err)
                           (declare (ignore host err))
                           (setf resolver-called t
                                 saved-ok ok))
               :on-response (lambda (&rest args)
                              (declare (ignore args))
                              (incf responses))
               :on-error (lambda (e) (push e errors)))))
        ;; The request starts on the loop's thread, so the resolver runs there.
        (is (wait-until (lambda () resolver-called) 2))
        (balkort:cancel-request handle)
        (sleep 0.2)
        (when saved-ok (ignore-errors (funcall saved-ok "127.0.0.1")))
        (sleep 0.2)
        (is (null errors))
        (is (zerop responses))))
    ;; Cancel while a QUIC handshake is pending against the blackhole.
    (let ((errors nil) (responses 0)
          (handle nil)
          (port (blackhole-udp-port)))
      (setf handle
            (balkort:http-request
             "GET" (format nil "https://127.0.0.1:~A/" port)
             :version :3 :verify nil :timeout 5
             :on-response (lambda (&rest args)
                            (declare (ignore args))
                            (incf responses))
             :on-error (lambda (e) (push e errors))))
      (sleep 0.1)
      (balkort:cancel-request handle)
      (sleep 0.4)
      (is (null errors))
      (is (zerop responses)))))

(defun make-delayed-h1-chain (delays)
  "Start a chain of DELAYS-count HTTP/1 redirectors ending in a 200 server.
Returns the first port."
  (labels ((build (remaining)
             (if (null remaining)
                 (raw-h1-server
                  (lambda (conn buf)
                    (declare (ignore buf))
                    (cl-pnet:send-data
                     conn
                     (bytes (http1-response
                             "200 OK"
                             (list (cons "Content-Length" "4")
                                   (cons "Connection" "close"))
                             "done")))
                    (cl-pnet:close-connection conn)
                    nil))
                 (let ((next (build (rest remaining)))
                       (delay (first remaining)))
                   (raw-h1-server
                    (lambda (conn buf)
                      (declare (ignore buf))
                      (let ((target-port next)
                            (d delay))
                        (cl-pnet:timer-start
                         d 0
                         (lambda ()
                           (cl-pnet:send-data
                            conn
                            (bytes (http1-response
                                    "302 Found"
                                    (list (cons "Location"
                                                (format nil "http://127.0.0.1:~A/next"
                                                        target-port))
                                          (cons "Content-Length" "0")
                                          (cons "Connection" "close"))
                                    "")))
                           (cl-pnet:close-connection conn))))
                      nil))))))
    (build delays)))

(defun send-h2-redirect-delayed (srv conn sid location delay)
  (let ((hpack (balkort.hpack:make-hpack-context)))
    (cl-pnet:timer-start
     delay 0
     (lambda ()
       ;; The client may already have timed out and closed CONN; a late
       ;; redirect then has no live TLS server connection to send on.
       (ignore-errors
         (cl-pnet-tls-server:tls-server-send
          srv conn
          (balkort.h2:encode-frame
           (balkort.h2:make-frame
            balkort.h2:+frame-headers+ sid
            (balkort.hpack:encode-headers
             hpack (list (list ":status" "302")
                         (list "location" location)))
            (logior balkort.h2:+flag-end-headers+
                    balkort.h2:+flag-end-stream+)))))))))

(defun make-delayed-h2-chain (delays)
  (labels ((build (remaining)
             (if (null remaining)
                 (raw-h2-server
                  (make-h2-accumulator
                   (lambda (srv conn frames)
                     (dolist (f frames)
                       (when (= (getf f :type) balkort.h2:+frame-headers+)
                         (send-h2-response srv conn (getf f :stream-id) "done"))))))
                 (let ((next (build (rest remaining)))
                       (delay (first remaining)))
                   (raw-h2-server
                    (make-h2-accumulator
                     (lambda (srv conn frames)
                       (dolist (f frames)
                         (when (= (getf f :type) balkort.h2:+frame-headers+)
                           (send-h2-redirect-delayed
                            srv conn (getf f :stream-id)
                            (format nil "https://127.0.0.1:~A/next" next)
                            delay))))))))))
    (build delays)))

(test redirect-chain-shares-one-timeout
  "A chain of redirects whose total time exceeds :TIMEOUT fails at the one
deadline instead of resetting the budget on each hop, for HTTP/1.1, HTTP/2
and the :AUTO facade."
  (with-raw-loop
    (let ((port (make-delayed-h1-chain '(0.15 0.15 0.15 0.15))))
      (dolist (version '(:1.1 :auto))
        (let ((result nil))
          (balkort:http-request
           "GET" (format nil "http://127.0.0.1:~A/start" port)
           :version version :timeout 0.4 :follow-redirects t
           :on-response (lambda (s &rest args)
                          (declare (ignore args))
                          (setf result (list :response s)))
           :on-error (lambda (e) (setf result (list :error e))))
          (is (wait-until (lambda () result) 3))
          (is (consp result))
          (is (eq :error (first result)))
          (is (search "timeout" (string-downcase (princ-to-string (second result)))))))))
  (with-raw-loop
    (let ((port (make-delayed-h2-chain '(0.15 0.15 0.15 0.15))))
      (let ((result nil))
        (balkort.http2:http2-request
         "GET" (format nil "https://127.0.0.1:~A/start" port)
         :verify nil :timeout 0.4 :follow-redirects t
         :on-response (lambda (s &rest args)
                        (declare (ignore args))
                        (setf result (list :response s)))
         :on-error (lambda (e) (setf result (list :error e))))
        (is (wait-until (lambda () result) 3))
        (is (eq :error (first result)))
        (is (search "timeout" (string-downcase (princ-to-string (second result)))))))))

;;; ---- audit integration helpers ----

(defun env-method-name (env)
  (string-upcase (string (getf env :request-method))))

(defun env-request-host (env)
  (or (env-header env "host")
      (getf env :server-name)))

(defun capture-request (env)
  (list :method (env-method-name env)
        :path (or (getf env :path-info) "")
        :host (env-request-host env)
        :authorization (env-header env "authorization")
        :cookie (env-header env "cookie")
        :proxy-auth (env-header env "proxy-authorization")
        :x-keep (env-header env "x-keep")
        :content-type (env-header env "content-type")
        :body (or (getf env :body) "")))

(defun request-outcome (method url &key (version :auto) (timeout 5)
                                     headers body cookie-jar
                                     (follow-redirects t) (max-redirects 5)
                                     (retries 0) proxy (keep-alive t) on-data
                                     (verify nil))
  "Run BALKORT:HTTP-REQUEST with test-friendly defaults and wait for one
callback. Returns (values RESULT CALLBACK-COUNT)."
  (let ((result nil) (calls 0))
    (balkort:http-request
     method url
     :version version :timeout timeout :headers headers :body body
     :cookie-jar cookie-jar :follow-redirects follow-redirects
     :max-redirects max-redirects :retries retries
     :proxy proxy :keep-alive keep-alive :on-data on-data
     :verify verify
     :on-response (lambda (status resp-headers resp-body &optional trailers)
                    (declare (ignore resp-headers trailers))
                    (incf calls)
                    (setf result (list :response status resp-body)))
     :on-error (lambda (e)
                 (incf calls)
                 (setf result (list :error e))))
    (wait-until (lambda () result) (+ timeout 2))
    (values result calls)))

(defun raw-keepalive-proxy-server (responder)
  "A raw HTTP/1.1 server on 127.0.0.1 that parses request heads on a
connection repeatedly, calling RESPONDER as (CONN HEAD-TEXT HEAD-OCTETS).
RESPONDER returns a response string, or NIL to close. Returns (values port
requests-fn accepted-fn)."
  (let ((requests nil) (accepted 0) (conns nil))
    (let ((listener
            (cl-pnet:make-tcp-listener
             "127.0.0.1" 0
             :on-accept
             (lambda (conn)
               (incf accepted)
               (push conn conns)
               (let ((buf (make-array 0 :element-type '(unsigned-byte 8)
                                      :adjustable t :fill-pointer 0)))
                 (cl-pnet:on-data
                  conn
                  (lambda (octets)
                    (when octets
                      (loop for b across octets do (vector-push-extend b buf))
                      (loop
                        (let ((pos (search #(13 10 13 10) buf)))
                          (unless pos (return))
                          (let* ((head (subseq buf 0 (+ pos 4)))
                                 (rest (subseq buf (+ pos 4)))
                                 (text (map 'string #'code-char head)))
                            (setf (fill-pointer buf) 0)
                            (loop for b across rest do (vector-push-extend b buf))
                            (push (list :text text :head head :conn conn) requests)
                            (let ((response (funcall responder conn text head)))
                              (if response
                                  (cl-pnet:send-data conn (bytes response))
                                  (progn
                                    (ignore-errors
                                      (cl-pnet:close-connection conn))
                                    (return)))))))))))))))
      (teardown-after
       (lambda ()
         (ignore-errors (cl-pnet:close-listener listener))
         (dolist (c conns) (ignore-errors (cl-pnet:close-connection c)))))
      (values (cl-pnet:listener-bound-port listener)
              (lambda () (reverse requests))
              (lambda () accepted)))))

(defun raw-h1-send-and-count-close (response)
  "Send RESPONSE (a string) after a request head arrives, leaving the
connection open so the client's close is observable. Returns (values port
closed-fn accepted-fn)."
  (let ((closed 0) (accepted 0) (conns nil))
    (let ((listener
            (cl-pnet:make-tcp-listener
             "127.0.0.1" 0
             :on-accept
             (lambda (conn)
               (incf accepted)
               (push conn conns)
               (let ((buf (make-array 0 :element-type '(unsigned-byte 8)
                                      :adjustable t :fill-pointer 0))
                     (sent nil))
                 (cl-pnet:on-data
                  conn
                  (lambda (octets)
                    (cond
                      ((null octets) (incf closed))
                      ((not sent)
                       (loop for b across octets do (vector-push-extend b buf))
                       (when (search #(13 10 13 10) buf)
                         (setf sent t)
                         (cl-pnet:send-data conn (bytes response))))
                      (t nil)))))))))
      (teardown-after
       (lambda ()
         (ignore-errors (cl-pnet:close-listener listener))
         (dolist (c conns) (ignore-errors (cl-pnet:close-connection c)))))
      (values (cl-pnet:listener-bound-port listener)
              (lambda () closed)
              (lambda () accepted)))))

(defun stale-h1-server (&key (fresh-responds t))
  "First connection answers one keep-alive request, then drops the
connection silently when a second request arrives on it. Later connections
either answer \"fresh\" and close (FRESH-RESPONDS true) or close before
answering. Returns (values port accepted-fn requests-fn)."
  (let ((accepted 0) (requests 0) (conns nil))
    (let ((listener
            (cl-pnet:make-tcp-listener
             "127.0.0.1" 0
             :on-accept
             (lambda (conn)
               (let ((n (incf accepted))
                     (seen nil))
                 (push conn conns)
                 (let ((buf (make-array 0 :element-type '(unsigned-byte 8)
                                        :adjustable t :fill-pointer 0)))
                   (cl-pnet:on-data
                    conn
                    (lambda (octets)
                      (when octets
                        (loop for b across octets do (vector-push-extend b buf))
                        (loop
                          (let ((pos (search #(13 10 13 10) buf)))
                            (unless pos (return))
                            (let ((rest (subseq buf (+ pos 4))))
                              (setf (fill-pointer buf) 0)
                              (loop for b across rest do (vector-push-extend b buf)))
                            (incf requests)
                            (cond
                              ((and (= n 1) (not seen))
                               (setf seen t)
                               (cl-pnet:send-data
                                conn
                                (bytes (http1-response
                                        "200 OK"
                                        (list (cons "Content-Length" "2")
                                              (cons "Connection" "keep-alive"))
                                        "ok"))))
                              ((= n 1)
                               (ignore-errors (cl-pnet:close-connection conn))
                               (return))
                              (fresh-responds
                               (cl-pnet:send-data
                                conn
                                (bytes (http1-response
                                        "200 OK"
                                        (list (cons "Content-Length" "5")
                                              (cons "Connection" "close"))
                                        "fresh")))
                               (ignore-errors (cl-pnet:close-connection conn))
                               (return))
                              (t
                               (ignore-errors (cl-pnet:close-connection conn))
                               (return))))))))))))))
      (teardown-after
       (lambda ()
         (ignore-errors (cl-pnet:close-listener listener))
         (dolist (c conns) (ignore-errors (cl-pnet:close-connection c)))))
      (values (cl-pnet:listener-bound-port listener)
              (lambda () accepted)
              (lambda () requests)))))

(defun flaky-h1-server ()
  "First accepted connection closes after the request head without answering;
later connections answer 200 \"ok\" and close. Returns (values port
accepted-fn)."
  (let ((accepted 0) (conns nil))
    (let ((listener
            (cl-pnet:make-tcp-listener
             "127.0.0.1" 0
             :on-accept
             (lambda (conn)
               (let ((n (incf accepted)))
                 (push conn conns)
                 (let ((buf (make-array 0 :element-type '(unsigned-byte 8)
                                        :adjustable t :fill-pointer 0)))
                   (cl-pnet:on-data
                    conn
                    (lambda (octets)
                      (when octets
                        (loop for b across octets do (vector-push-extend b buf))
                        (when (search #(13 10 13 10) buf)
                          (if (= n 1)
                              (ignore-errors (cl-pnet:close-connection conn))
                              (progn
                                (cl-pnet:send-data
                                 conn
                                 (bytes (http1-response
                                         "200 OK"
                                         (list (cons "Content-Length" "2")
                                               (cons "Connection" "close"))
                                         "ok")))
                                (ignore-errors
                                  (cl-pnet:close-connection conn))))))))))))))
      (teardown-after
       (lambda ()
         (ignore-errors (cl-pnet:close-listener listener))
         (dolist (c conns) (ignore-errors (cl-pnet:close-connection c)))))
      (values (cl-pnet:listener-bound-port listener)
              (lambda () accepted)))))

(defun closing-tcp-listener ()
  "Accept TCP connections and close them immediately. Returns (values port
accepted-fn)."
  (let ((accepted 0) (conns nil))
    (let ((listener
            (cl-pnet:make-tcp-listener
             "127.0.0.1" 0
             :on-accept
             (lambda (conn)
               (incf accepted)
               (push conn conns)
               (ignore-errors (cl-pnet:close-connection conn))))))
      (teardown-after
       (lambda ()
         (ignore-errors (cl-pnet:close-listener listener))
         (dolist (c conns) (ignore-errors (cl-pnet:close-connection c)))))
      (values (cl-pnet:listener-bound-port listener)
              (lambda () accepted)))))

;;; ---- host values and WebSocket HTTP/1 handshake ----

(test host-header-values-and-websocket-h1
  "Host values omit only the scheme's default port, bracket IPv6, and the
WebSocket HTTP/1 handshake uses the target authority with fragment stripped."
  (is (string= "example.com"
               (balkort.url:host-header-value "example.com" 80 "http")))
  (is (string= "example.com"
               (balkort.url:host-header-value "example.com" 443 "https")))
  (is (string= "example.com:8080"
               (balkort.url:host-header-value "example.com" 8080 "http")))
  (is (string= "example.com:8443"
               (balkort.url:host-header-value "example.com" 8443 "https")))
  (is (string= "[::1]"
               (balkort.url:host-header-value "::1" 80 "http")))
  (is (string= "[::1]:8983"
               (balkort.url:host-header-value "::1" 8983 "http")))
  (with-raw-loop
    (let ((captured nil) (opened nil) (error nil) (ws nil))
      (let ((port
              (raw-h1-server
               (lambda (conn buf)
                 (push (list :path (request-path buf)
                             :host (request-header buf "host"))
                       captured)
                 (let* ((key (request-header buf "sec-websocket-key"))
                        (accept (and key
                                     (cl-websocket-codec:accept-key key))))
                   (cl-pnet:send-data
                    conn
                    (bytes (concatenate
                            'string
                            "HTTP/1.1 101 Switching Protocols" +crlf+
                            "Upgrade: websocket" +crlf+
                            "Connection: Upgrade" +crlf+
                            "Sec-WebSocket-Accept: " (or accept "") +crlf+
                            +crlf+)))
                   (cl-pnet:timer-start
                    0.2 0
                    (lambda ()
                      (ignore-errors (cl-pnet:close-connection conn)))))
                 nil))))
        (setf ws
              (balkort.websocket:websocket-connect
               (format nil "ws://127.0.0.1:~A/ws?q=1#frag" port)
               :version :h1 :timeout 3
               :on-open (lambda (w) (declare (ignore w)) (setf opened t))
               :on-error (lambda (&rest args) (setf error args))))
        (is (wait-until (lambda () (or opened error)) 4))
        (is (null error) "~S" error)
        (is (not (null opened)))
        (let ((req (first captured)))
          (is (string= "/ws?q=1" (getf req :path)))
          (is (string= (format nil "127.0.0.1:~A" port) (getf req :host))))
        (when ws
          (ignore-errors (balkort.websocket:websocket-close ws)))))))

;;; ---- redirect policy across HTTP/1.1, HTTP/2 and AUTO ----

(test redirects-credentials-and-method-policy-all-versions
  "Cross-origin redirects replace Host and drop Authorization, Cookie and
Proxy-Authorization; same-origin redirects keep credentials; 302 POST and 303
PUT become bodyless GETs while 307 POST and 308 PUT keep method and body.
The same policy holds for :1.1, :2 and :auto."
  (with-raw-loop
    (dolist (version '(:1.1 :2 :auto))
      (cl-cht:cht-clrhash balkort::*negotiated-version*)
      (cl-cht:cht-clrhash balkort::*alt-svc*)
      (let ((a-reqs nil) (b-reqs nil) (b-port nil))
        (let* ((b (start-tls-app
                   (lambda (env)
                     (push (capture-request env) b-reqs)
                     (list 200 (list :content-type "text/plain")
                           (list "final")))))
               (b-port (tls-app-port b))
               (a (start-tls-app
                   (lambda (env)
                     (push (capture-request env) a-reqs)
                     (let ((path (getf env :path-info)))
                       (cond
                         ((string= path "/cross")
                          (list 302
                                (list :location
                                      (format nil "https://127.0.0.1:~A/land"
                                              b-port))
                                nil))
                         ((string= path "/same")
                          (list 302 (list :location "/same-ok") nil))
                         ((string= path "/same-ok")
                          (list 200 (list :content-type "text/plain")
                                (list "same-ok")))
                         ((string= path "/see-other")
                          (list 303 (list :location "/after-303") nil))
                         ((string= path "/after-303")
                          (list 200 (list :content-type "text/plain")
                                (list "after-303")))
                         ((string= path "/temp")
                          (list 307 (list :location "/after-307") nil))
                         ((string= path "/after-307")
                          (list 200 (list :content-type "text/plain")
                                (list "after-307")))
                         ((string= path "/perm")
                          (list 308 (list :location "/after-308") nil))
                         ((string= path "/after-308")
                          (list 200 (list :content-type "text/plain")
                                (list "after-308")))
                         (t (list 200 (list :content-type "text/plain")
                                  (list "ok"))))))))
               (a-port (tls-app-port a))
               (base (format nil "https://127.0.0.1:~A" a-port)))
          (declare (ignorable b-port))
          ;; Cross-origin POST -> 302 GET to another origin. ECL's
          ;; pure-Lisp TLS handshakes make two origins slow.
          (setf a-reqs nil b-reqs nil)
          (multiple-value-bind (outcome calls)
              (request-outcome
               "POST" (concatenate 'string base "/cross")
               :version version :follow-redirects t :timeout #+ecl 12 #-ecl 4
               :headers '(("Authorization" . "Bearer secret")
                          ("Cookie" . "session=1")
                          ("Proxy-Authorization" . "Basic x")
                          ("Content-Type" . "text/plain")
                          ("X-Keep" . "yes"))
               :body "payload")
            (is (equal '(:response 200 "final") outcome)
                "~A cross outcome ~S" version outcome)
            (is (= 1 calls))
            (let ((req (first b-reqs)))
              (is (string= "GET" (getf req :method)))
              (is (string= "/land" (getf req :path)))
              (is (string= (format nil "127.0.0.1:~A" b-port)
                           (getf req :host)))
              (is (null (getf req :authorization)))
              (is (null (getf req :cookie)))
              (is (null (getf req :proxy-auth)))
              (is (string= "yes" (getf req :x-keep)))
              (is (null (getf req :content-type)))
              (is (string= "" (getf req :body)))))
          ;; Same-origin POST -> 302 GET keeps origin credentials.
          (setf a-reqs nil b-reqs nil)
          (multiple-value-bind (outcome calls)
              (request-outcome
               "POST" (concatenate 'string base "/same")
               :version version :follow-redirects t :timeout #+ecl 12 #-ecl 4
               :headers '(("Authorization" . "Bearer same")
                          ("Cookie" . "session=same")
                          ("Proxy-Authorization" . "Basic same")
                          ("Content-Type" . "text/plain")
                          ("X-Keep" . "yes"))
               :body "payload")
            (is (equal '(:response 200 "same-ok") outcome)
                "~A same outcome ~S" version outcome)
            (is (= 1 calls))
            (let ((req (first a-reqs)))
              (is (string= "GET" (getf req :method)))
              (is (string= "/same-ok" (getf req :path)))
              (is (string= (format nil "127.0.0.1:~A" a-port)
                           (getf req :host)))
              (is (string= "Bearer same" (getf req :authorization)))
              (is (string= "session=same" (getf req :cookie)))
              (is (string= "Basic same" (getf req :proxy-auth)))
              (is (string= "yes" (getf req :x-keep)))
              (is (null (getf req :content-type)))
              (is (string= "" (getf req :body)))))
          ;; 303 PUT -> GET, harmless headers kept, entity headers dropped.
          (setf a-reqs nil b-reqs nil)
          (multiple-value-bind (outcome calls)
              (request-outcome
               "PUT" (concatenate 'string base "/see-other")
               :version version :follow-redirects t :timeout #+ecl 12 #-ecl 4
               :headers '(("Content-Type" . "application/octet-stream")
                          ("X-Keep" . "yes"))
               :body "put-body")
            (is (equal '(:response 200 "after-303") outcome)
                "~A 303 outcome ~S" version outcome)
            (is (= 1 calls))
            (let ((req (first a-reqs)))
              (is (string= "GET" (getf req :method)))
              (is (string= "/after-303" (getf req :path)))
              (is (string= "yes" (getf req :x-keep)))
              (is (null (getf req :content-type)))
              (is (string= "" (getf req :body)))))
          ;; 307 POST preserves method and body.
          (setf a-reqs nil b-reqs nil)
          (multiple-value-bind (outcome calls)
              (request-outcome
               "POST" (concatenate 'string base "/temp")
               :version version :follow-redirects t :timeout #+ecl 12 #-ecl 4
               :headers '(("Content-Type" . "text/plain"))
               :body "kept-body")
            (is (equal '(:response 200 "after-307") outcome)
                "~A 307 outcome ~S" version outcome)
            (is (= 1 calls))
            (let ((req (first a-reqs)))
              (is (string= "POST" (getf req :method)))
              (is (string= "/after-307" (getf req :path)))
              (is (string= "text/plain" (getf req :content-type)))
              (is (string= "kept-body" (getf req :body)))))
          ;; 308 PUT preserves method and body.
          (setf a-reqs nil b-reqs nil)
          (multiple-value-bind (outcome calls)
              (request-outcome
               "PUT" (concatenate 'string base "/perm")
               :version version :follow-redirects t :timeout #+ecl 12 #-ecl 4
               :headers '(("Content-Type" . "text/plain"))
               :body "perm-body")
            (is (equal '(:response 200 "after-308") outcome)
                "~A 308 outcome ~S" version outcome)
            (is (= 1 calls))
            (let ((req (first a-reqs)))
              (is (string= "PUT" (getf req :method)))
              (is (string= "/after-308" (getf req :path)))
              (is (string= "text/plain" (getf req :content-type)))
              (is (string= "perm-body" (getf req :body))))))))))

;;; ---- plain HTTP proxy, cookie jar and pooling ----

(test h1-plain-proxy-target-host-and-auth
  "A plain HTTP proxy receives an absolute-form target, Proxy-Authorization
from the proxy URL, and Host naming the target (not the proxy), with default
ports omitted."
  (with-raw-loop
    (let ((seen nil))
      (multiple-value-bind (port requests-fn)
          (raw-keepalive-proxy-server
           (lambda (conn text head)
             (declare (ignore conn text))
             (push (list :target (request-path head)
                         :host (request-header head "host")
                         :proxy-auth
                         (request-header head "proxy-authorization"))
                   seen)
             (http1-response
              "200 OK"
              (list (cons "Content-Length" "2"))
              "ok")))
        (let ((proxy (format nil "http://user:pass@127.0.0.1:~A" port)))
          (multiple-value-bind (outcome calls)
              (request-outcome
               "GET" "http://127.0.0.1:8991/foo?x=1#frag"
               :version :1.1 :proxy proxy :keep-alive nil
               :follow-redirects nil :timeout 3)
            (is (equal '(:response 200 "ok") outcome) "~S" outcome)
            (is (= 1 calls)))
          (multiple-value-bind (outcome calls)
              (request-outcome
               "GET" "http://example.com/path"
               :version :1.1 :proxy proxy :keep-alive nil
               :follow-redirects nil :timeout 3)
            (is (equal '(:response 200 "ok") outcome) "~S" outcome)
            (is (= 1 calls)))
          (let ((reqs (reverse seen)))
            (is (= 2 (length reqs)))
            (let ((first-req (first reqs))
                  (second-req (second reqs)))
              (is (string= "http://127.0.0.1:8991/foo?x=1"
                           (getf first-req :target)))
              (is (string= "127.0.0.1:8991" (getf first-req :host)))
              (is (string= "Basic dXNlcjpwYXNz"
                           (getf first-req :proxy-auth)))
              (is (string= "http://example.com/path"
                           (getf second-req :target)))
              (is (string= "example.com" (getf second-req :host)))
              (is (string= "Basic dXNlcjpwYXNz"
                           (getf second-req :proxy-auth))))))))))

(test proxy-cookie-jar-and-pool-keyed-separately
  "Behind HTTP_PROXY the pool key is the proxy endpoint while the cookie jar
is keyed by the target host: requests to different target hosts reuse the
proxy connection without leaking one origin's cookie to another."
  (with-raw-loop
    (let ((seen nil))
      (multiple-value-bind (port requests-fn accepted-fn)
          (raw-keepalive-proxy-server
           (lambda (conn text head)
             (declare (ignore conn text))
             (let ((host (request-header head "host"))
                   (target (request-path head)))
               (push (list :host host
                           :target target
                           :cookie (request-header head "cookie"))
                     seen)
               (http1-response
                "200 OK"
                (append (list (cons "Content-Length" "2"))
                        (when (search "/set" target)
                          (list (cons "Set-Cookie" "a=1; Path=/"))))
                "ok"))))
        (let ((proxy (format nil "http://127.0.0.1:~A" port))
              (jar (make-hash-table :test 'equal)))
          (dolist (url '("http://a.test/set"
                         "http://a.test/two"
                         "http://b.test/other"
                         "http://a.test/again"))
            (multiple-value-bind (outcome calls)
                (request-outcome
                 "GET" url
                 :version :1.1 :proxy proxy :cookie-jar jar
                 :keep-alive t :follow-redirects nil :timeout 3)
              (is (equal '(:response 200 "ok") outcome)
                  "~A ~S" url outcome)
              (is (= 1 calls))))
          (let ((reqs (reverse seen)))
            (is (= 4 (length reqs)))
            (is (string= "a.test" (getf (nth 0 reqs) :host)))
            (is (string= "a.test" (getf (nth 1 reqs) :host)))
            (is (null (getf (nth 0 reqs) :cookie)))
            (is (string= "a=1" (getf (nth 1 reqs) :cookie)))
            (is (string= "b.test" (getf (nth 2 reqs) :host)))
            (is (null (getf (nth 2 reqs) :cookie)))
            (is (string= "a.test" (getf (nth 3 reqs) :host)))
            (is (string= "a=1" (getf (nth 3 reqs) :cookie)))
            (is (string= "http://a.test/set"
                         (getf (nth 0 reqs) :target)))
            (is (string= "http://b.test/other"
                         (getf (nth 2 reqs) :target))))
          (is (= 1 (funcall accepted-fn))
              "the same proxy connection should serve every target host"))))))

;;; ---- HTTPS CONNECT proxy ----

(test https-connect-proxy-auth-all-versions
  "HTTPS over an HTTP CONNECT proxy with credentials works for :1.1, :2 and
:auto: the CONNECT names the target authority and carries proxy auth, the
tunnel forwards TLS, and the origin sees the target Host, not the proxy."
  (with-raw-loop
    (dolist (version '(:1.1 :2 :auto))
      (cl-cht:cht-clrhash balkort::*negotiated-version*)
      (cl-cht:cht-clrhash balkort::*alt-svc*)
      (let ((seen nil))
        (let* ((app (start-tls-app
                     (lambda (env)
                       (push (capture-request env) seen)
                       (list 200 (list :content-type "text/plain")
                             (list "ok")))))
               (target-port (tls-app-port app)))
          (multiple-value-bind (proxy-port requests-fn)
              (raw-connect-proxy target-port)
            (let* ((proxy-url (format nil "http://puser:ppass@127.0.0.1:~A"
                                      proxy-port))
                   (target-url (format nil "https://127.0.0.1:~A/via-tunnel"
                                       target-port)))
              (multiple-value-bind (outcome calls)
                  (request-outcome
                   "GET" target-url
                   :version version :proxy proxy-url
                   :follow-redirects nil :timeout 4)
                (is (equal '(:response 200 "ok") outcome)
                    "~A outcome ~S" version outcome)
                (is (= 1 calls)))
              (let ((connect-head (first (funcall requests-fn)))
                    (req (first seen)))
                (is (not (null connect-head)))
                (is (search (format nil "CONNECT 127.0.0.1:~A HTTP/1.1"
                                    target-port)
                            connect-head))
                (is (search (format nil "Host: 127.0.0.1:~A" target-port)
                            connect-head))
                (is (search "Proxy-Authorization: Basic cHVzZXI6cHBhc3M="
                            connect-head))
                (is (not (null req)))
                (is (string= (format nil "127.0.0.1:~A" target-port)
                             (getf req :host)))
                (is (null (getf req :proxy-auth)))))))))))

(test https-connect-proxy-refusal-errors
  "A 407 refusal of CONNECT reaches ON-ERROR for :1.1, :2 and :auto and never
runs ON-RESPONSE."
  (with-raw-loop
    (let ((seen nil))
      (multiple-value-bind (proxy-port requests-fn)
          (raw-connect-proxy 443 :refuse t)
        (declare (ignore requests-fn))
        (let ((proxy-url (format nil "http://127.0.0.1:~A" proxy-port)))
          (dolist (version '(:1.1 :2 :auto))
            (multiple-value-bind (outcome calls)
                (request-outcome
                 "GET" "https://127.0.0.1:4443/refused"
                 :version version :proxy proxy-url
                 :follow-redirects nil :timeout 2)
              (is (consp outcome))
              (is (eq :error (first outcome))
                  "~A refusal outcome ~S" version outcome)
              (is (= 1 calls))
              (is (search "refused CONNECT"
                          (princ-to-string (second outcome)))))))))))

(test https-proxy-env-selection-and-no-proxy-bypass
  "HTTPS uses HTTPS_PROXY (not HTTP_PROXY) through the CONNECT path, and
NO_PROXY bypasses the environment proxy and connects directly. Environment
values are restored afterwards."
  (with-raw-loop
    (let* ((app (start-tls-app
                 (lambda (env)
                   (declare (ignore env))
                   (list 200 (list :content-type "text/plain")
                         (list "direct-ok")))))
           (target-port (tls-app-port app))
           (target-url (format nil "https://127.0.0.1:~A/env" target-port)))
      (multiple-value-bind (proxy-port requests-fn)
          (raw-connect-proxy target-port)
        (with-env-vars (("HTTP_PROXY" "http://wrong.invalid:1")
                        ("http_proxy" nil)
                        ("HTTPS_PROXY"
                         (format nil "http://envuser:envpass@127.0.0.1:~A"
                                 proxy-port))
                        ("https_proxy" nil)
                        ("ALL_PROXY" nil)
                        ("all_proxy" nil)
                        ("NO_PROXY" nil)
                        ("no_proxy" nil))
          (multiple-value-bind (outcome calls)
              (request-outcome
               "GET" target-url :version :auto
               :follow-redirects nil :timeout 4)
            (is (equal '(:response 200 "direct-ok") outcome) "~S" outcome)
            (is (= 1 calls)))
          (let ((connects (funcall requests-fn)))
            (is (= 1 (length connects)))
            (is (search "Proxy-Authorization: Basic ZW52dXNlcjplbnZwYXNz"
                        (first connects)))))
        ;; NO_PROXY must bypass the proxy and connect straight to the origin.
        (with-env-vars (("HTTP_PROXY" "http://wrong.invalid:1")
                        ("http_proxy" nil)
                        ("HTTPS_PROXY"
                         (format nil "http://127.0.0.1:~A" proxy-port))
                        ("https_proxy" nil)
                        ("NO_PROXY" "127.0.0.1")
                        ("no_proxy" nil))
          (multiple-value-bind (outcome calls)
              (request-outcome
               "GET" target-url :version :auto
               :follow-redirects nil :timeout 4)
            (is (equal '(:response 200 "direct-ok") outcome) "~S" outcome)
            (is (= 1 calls)))
          (is (= 1 (length (funcall requests-fn)))
              "NO_PROXY bypass must not use the proxy"))))))

;;; ---- HTTPS/1.1 connection pooling ----

(test h1-https-pooling-and-close
  "HTTPS/1.1 reuses an idle TLS connection for sequential keep-alive requests
(:1.1 and :auto); Connection: close and :keep-alive nil open a new connection."
  (with-raw-loop
    ;; Direct :1.1 pool: same server-side remote port for both requests.
    (let ((ports-seen nil))
      (let ((app (start-tls-app
                  (lambda (env)
                    (push (getf env :remote-port) ports-seen)
                    (list 200 (list :content-type "text/plain")
                          (list "ok")))
                  :alpn '("http/1.1"))))
        (let ((url (format nil "https://127.0.0.1:~A/" (tls-app-port app))))
          (dotimes (i 2)
            (multiple-value-bind (outcome calls)
                (request-outcome "GET" url :version :1.1
                                 :keep-alive t :follow-redirects nil
                                 :timeout 3)
              (is (equal '(:response 200 "ok") outcome) "~S" outcome)
              (is (= 1 calls)))))
        (is (= 2 (length ports-seen)))
        (is (= 1 (length (remove-duplicates ports-seen))))))
    ;; :auto selecting HTTP/1.1 pools it too.
    (cl-cht:cht-clrhash balkort::*negotiated-version*)
    (let ((ports-seen nil))
      (let ((app (start-tls-app
                  (lambda (env)
                    (push (getf env :remote-port) ports-seen)
                    (list 200 (list :content-type "text/plain")
                          (list "ok")))
                  :alpn '("http/1.1"))))
        (let ((url (format nil "https://127.0.0.1:~A/" (tls-app-port app))))
          (dotimes (i 2)
            (multiple-value-bind (outcome calls)
                (request-outcome "GET" url :version :auto
                                 :keep-alive t :follow-redirects nil
                                 :timeout 3)
              (is (equal '(:response 200 "ok") outcome) "~S" outcome)
              (is (= 1 calls)))))
        (is (= 2 (length ports-seen)))
        (is (= 1 (length (remove-duplicates ports-seen))))))
    ;; Response Connection: close is not pooled.
    (let ((answers 0))
      (let ((server (raw-tls-h1-server
                     (lambda (conn head srv)
                       (declare (ignore head))
                       (incf answers)
                       (cl-pnet-tls-server:tls-server-send
                        srv conn
                        (bytes (http1-response
                                "200 OK"
                                (list (cons "Content-Length" "2")
                                      (cons "Connection" "close"))
                                "ok")))
                       :close))))
        (let ((url (format nil "https://127.0.0.1:~A/"
                           (tls-h1-server-port server))))
          (dotimes (i 2)
            (multiple-value-bind (outcome calls)
                (request-outcome "GET" url :version :1.1
                                 :keep-alive t :follow-redirects nil
                                 :timeout 3)
              (is (equal '(:response 200 "ok") outcome) "~S" outcome)
              (is (= 1 calls)))))
        (is (= 2 answers))))
    ;; :keep-alive nil never pools.
    (let ((ports-seen nil))
      (let ((app (start-tls-app
                  (lambda (env)
                    (push (getf env :remote-port) ports-seen)
                    (list 200 (list :content-type "text/plain")
                          (list "ok")))
                  :alpn '("http/1.1"))))
        (let ((url (format nil "https://127.0.0.1:~A/" (tls-app-port app))))
          (dotimes (i 2)
            (multiple-value-bind (outcome calls)
                (request-outcome "GET" url :version :1.1
                                 :keep-alive nil :follow-redirects nil
                                 :timeout 3)
              (is (equal '(:response 200 "ok") outcome) "~S" outcome)
              (is (= 1 calls)))))
        (is (= 2 (length ports-seen)))
        (is (= 2 (length (remove-duplicates ports-seen))))))))

;;; ---- URL errors, fallback addresses and response limits ----

(defun outcome-without-sync-error (method url version)
  "Run REQUEST-OUTCOME, returning (values SYNC-ERROR RESULT CALLS)."
  (let ((sync nil) (result nil) (calls 0))
    (handler-case
        (multiple-value-bind (r c)
            (request-outcome method url :version version :timeout 1)
          (setf result r calls c))
      (error (e) (setf sync e)))
    (values sync result calls)))

(test url-and-request-building-errors-reach-on-error
  "Malformed URLs and request-building errors reach ON-ERROR instead of
escaping synchronously from HTTP/1.1, HTTP/2, :AUTO, HTTP/3 and WebSocket."
  (with-raw-loop
    (dolist (version '(:1.1 :2 :auto :3))
      (dolist (url '("http://127.0.0.1:99999/" "http:///"))
        (multiple-value-bind (sync result calls)
            (outcome-without-sync-error "GET" url version)
          (is (null sync) "~A ~A signalled ~A" version url sync)
          (is (consp result) "~A ~A no callback" version url)
          (is (eq :error (first result)) "~A ~A outcome ~S" version url result)
          (is (= 1 calls) "~A ~A calls ~S" version url calls))))
    ;; HTTP/1.1 request-building validation reports through ON-ERROR.
    (multiple-value-bind (port accepted closed)
        (stalling-tcp-listener)
      (declare (ignore accepted closed))
      (let ((sync nil) (result nil))
        (handler-case
            (balkort:http-request
             "GET" (format nil "http://127.0.0.1:~A/" port)
             :version :1.1 :timeout 1 :follow-redirects nil
             :headers (list (cons "X-Bad"
                                  (format nil "bad~Cvalue" #\Return)))
             :on-response (lambda (&rest a)
                            (declare (ignore a))
                            (setf result :response))
             :on-error (lambda (e) (setf result (list :error e))))
          (error (e) (setf sync e)))
        (is (null sync) "request building signalled ~A" sync)
        (is (wait-until (lambda () result) 2))
        (is (and (consp result) (eq :error (first result))) "~S" result)
        (is (search "invalid HTTP header value"
                    (princ-to-string (second result))))))
    ;; WebSocket parse errors go to ON-ERROR and the call returns NIL.
    (let ((sync nil) (errs nil) (ws :unset))
      (handler-case
          (setf ws (balkort.websocket:websocket-connect
                    "http://127.0.0.1:99999/" :version :h1 :timeout 1
                    :on-error (lambda (&rest args) (push args errs))))
        (error (e) (setf sync e)))
      (is (null sync) "websocket parse signalled ~A" sync)
      (is (null ws))
      (is (= 1 (length errs))))
    ;; A malformed Location on a redirect reaches ON-ERROR, not a signal.
    (let* ((bad (format nil "http://127.0.0.1:99999/next"))
           (response (bytes (http1-response
                             "302 Found"
                             (list (cons "Location" bad)
                                   (cons "Content-Length" "0")
                                   (cons "Connection" "close"))
                             "")))
           (port (raw-h1-server (raw-h1-responder response))))
      (dolist (version '(:1.1 :auto))
        (multiple-value-bind (sync result calls)
            (outcome-without-sync-error
             "GET" (format nil "http://127.0.0.1:~A/start" port) version)
          (is (null sync) "~A bad Location signalled ~A" version sync)
          (is (consp result))
          (is (eq :error (first result)) "~A ~S" version result)
          (is (= 1 calls)))))
    ;; The HTTP/2 redirect path does the same.
    (let ((app (lambda (env)
                 (declare (ignore env))
                 (list 302
                       (list :location "http://127.0.0.1:99999/next")
                       nil))))
      (let ((server (start-tls-app app :alpn '("h2"))))
        (let ((url (format nil "https://127.0.0.1:~A/start"
                           (tls-app-port server))))
          (multiple-value-bind (sync result calls)
              (outcome-without-sync-error "GET" url :2)
            (is (null sync) "h2 bad Location signalled ~A" sync)
            (is (consp result))
            (is (eq :error (first result)) "~S" result)
            (is (= 1 calls))))))))

(test address-fallback-and-single-timeout
  "A resolver returning a refused address then a stalled one falls back
within the same single timeout for HTTP/1.1, HTTP/2 and :AUTO."
  (with-raw-loop
    (dolist (version '(:1.1 :2 :auto))
      (multiple-value-bind (port accepted closed)
          (stalling-tcp-listener)
        (declare (ignore accepted))
        (let ((result nil)
              (start (get-internal-real-time)))
          (balkort:http-request
           "GET" (format nil "http://stall.invalid:~A/" port)
           :version version :timeout 0.3 :follow-redirects nil
           :resolver (lambda (host ok err)
                       (declare (ignore host err))
                       ;; A broadcast address is rejected by connect()
                       ;; immediately on Linux, FreeBSD and Windows.  A
                       ;; loopback address with no listener (127.0.0.2) is
                       ;; refused at once on Linux/FreeBSD but Windows takes
                       ;; about two seconds to report WSAECONNREFUSED, which
                       ;; would consume the whole timeout before fallback.
                       (funcall ok '("255.255.255.255" "127.0.0.1")))
           :on-response (lambda (&rest args)
                          (declare (ignore args))
                          (setf result :response))
           :on-error (lambda (e) (setf result (list :error e))))
          (is (wait-until (lambda () result) 2)
              "~A stalled without a timeout" version)
          (is (consp result) "~A got ~S" version result)
          (is (search "timeout"
                      (string-downcase (princ-to-string (second result))))
              "~A error ~S" version result)
          (is (< (- (get-internal-real-time) start)
                 (* 2 internal-time-units-per-second))
              "~A took too long" version)
          (is (wait-until (lambda () (>= (funcall closed) 1)) 1)
              "~A left the stalled connection open" version))))))

(test h1-response-limits-fail-cleanly-on-wire
  "Oversized response lines, header counts, chunk lines, trailers and body
limits reach ON-ERROR over a real socket and close the connection."
  (with-raw-loop
    (labels ((run-limit (response &key body-limit)
               (multiple-value-bind (port closed accepted)
                   (raw-h1-send-and-count-close response)
                 (declare (ignore accepted))
                 (let ((result nil)
                       (url (format nil "http://127.0.0.1:~A/" port)))
                   (if body-limit
                       (balkort.http1:http1-request
                        "GET" url
                        :timeout 2 :follow-redirects nil :keep-alive t
                        :body-limit body-limit
                        :on-response (lambda (&rest a)
                                       (declare (ignore a))
                                       (setf result :response))
                        :on-error (lambda (e) (setf result (list :error e))))
                       (balkort:http-request
                        "GET" url
                        :version :1.1 :timeout 2 :follow-redirects nil
                        :keep-alive t
                        :on-response (lambda (&rest a)
                                       (declare (ignore a))
                                       (setf result :response))
                        :on-error (lambda (e) (setf result (list :error e)))))
                   (wait-until (lambda () result) 3)
                   (wait-until (lambda () (>= (funcall closed) 1)) 1)
                   (values result (funcall closed)))))
             (check-limit (name response expected &key body-limit)
               (multiple-value-bind (result closed)
                   (run-limit response :body-limit body-limit)
                 (is (consp result) "~A no outcome" name)
                 (is (eq :error (first result)) "~A outcome ~S" name result)
                 (is (search expected
                             (princ-to-string (second result)))
                     "~A error ~S" name result)
                 (is (>= closed 1) "~A left the connection open" name))))
      (check-limit
       "long response line"
       (concatenate 'string "HTTP/1.1 200 OK" +crlf+
                    "X-Long: " (make-string 9000 :initial-element #\x)
                    +crlf+ "Content-Length: 0" +crlf+ +crlf+)
       "line exceeds")
      (check-limit
       "too many response headers"
       (with-output-to-string (s)
         (format s "HTTP/1.1 200 OK~A" +crlf+)
         (dotimes (i 130)
           (format s "X-N-~D: v~A" i +crlf+))
         (format s "Content-Length: 0~A~A" +crlf+ +crlf+))
       "too many headers")
      (check-limit
       "too long chunk-size line"
       (concatenate 'string "HTTP/1.1 200 OK" +crlf+
                    "Transfer-Encoding: chunked" +crlf+ +crlf+
                    (make-string 20 :initial-element #\f) +crlf+ "x")
       "chunk size is too long")
      (check-limit
       "too many trailers"
       (with-output-to-string (s)
         (format s "HTTP/1.1 200 OK~ATransfer-Encoding: chunked~A~A0~A"
                 +crlf+ +crlf+ +crlf+ +crlf+)
         (dotimes (i 130)
           (format s "X-T-~D: v~A" i +crlf+))
         (format s "~A" +crlf+))
       "too many trailers")
      (check-limit
       "chunked body over :BODY-LIMIT"
       (concatenate 'string "HTTP/1.1 200 OK" +crlf+
                    "Transfer-Encoding: chunked" +crlf+ +crlf+
                    "14" +crlf+ (make-string 20 :initial-element #\z)
                    +crlf+ "0" +crlf+ +crlf+)
       "body exceeds" :body-limit 10))))

(test h1-retry-policy-and-stale-connection
  "Stale pooled connections are resent only for safe methods and :RETRIES
never repeats POST."
  (with-raw-loop
    ;; Safe GET on a stale pooled connection opens a fresh connection.
    (multiple-value-bind (port accepted requests)
        (stale-h1-server)
      (multiple-value-bind (outcome calls)
          (request-outcome "GET" (format nil "http://127.0.0.1:~A/one" port)
                           :version :1.1 :follow-redirects nil :timeout 3)
        (is (equal '(:response 200 "ok") outcome) "~S" outcome)
        (is (= 1 calls)))
      (multiple-value-bind (outcome calls)
          (request-outcome "GET" (format nil "http://127.0.0.1:~A/two" port)
                           :version :1.1 :follow-redirects nil :timeout 3)
        (is (equal '(:response 200 "fresh") outcome) "~S" outcome)
        (is (= 1 calls)))
      (is (= 2 (funcall accepted)))
      (is (= 3 (funcall requests))))
    ;; POST on a stale pooled connection fails without a resend.
    (multiple-value-bind (port accepted requests)
        (stale-h1-server)
      (multiple-value-bind (outcome calls)
          (request-outcome "GET" (format nil "http://127.0.0.1:~A/one" port)
                           :version :1.1 :follow-redirects nil :timeout 3)
        (is (equal '(:response 200 "ok") outcome))
        (is (= 1 calls)))
      (multiple-value-bind (outcome calls)
          (request-outcome "POST" (format nil "http://127.0.0.1:~A/two" port)
                           :version :1.1 :follow-redirects nil :timeout 3
                           :body "payload")
        (is (consp outcome))
        (is (eq :error (first outcome)) "POST was resent: ~S" outcome)
        (is (= 1 calls)))
      (is (= 1 (funcall accepted)))
      (is (= 2 (funcall requests)))
      (sleep 0.2)
      (is (= 1 (funcall accepted))))
    ;; Fresh connection failures: POST is never retried even with :RETRIES.
    (multiple-value-bind (port accepted)
        (flaky-h1-server)
      (multiple-value-bind (outcome calls)
          (request-outcome "POST" (format nil "http://127.0.0.1:~A/" port)
                           :version :1.1 :follow-redirects nil :timeout 3
                           :retries 2 :body "payload")
        (is (consp outcome))
        (is (eq :error (first outcome)))
        (is (= 1 calls)))
      (sleep 1.3)
      (is (= 1 (funcall accepted)) "POST was retried"))
    ;; A safe GET is retried when :RETRIES allows it.
    (multiple-value-bind (port accepted)
        (flaky-h1-server)
      (multiple-value-bind (outcome calls)
          (request-outcome "GET" (format nil "http://127.0.0.1:~A/" port)
                           :version :1.1 :follow-redirects nil :timeout 4
                           :retries 1)
        (is (equal '(:response 200 "ok") outcome) "~S" outcome)
        (is (= 1 calls)))
      (is (= 2 (funcall accepted))))))

;;; ---- HTTP/2 stale and retry policy ----

(defun stale-h2-server (&key (fresh-responds t))
  "First connection answers the first request \"ok\", then closes on the next
request. Later connections answer \"fresh\" (or close unanswered when
FRESH-RESPONDS is NIL). Returns (values port accepted-fn requests-fn)."
  (let ((accepted 0) (requests 0) (conns nil))
    (let* ((port
             (raw-h2-server
              (make-h2-accumulator
               (lambda (srv conn frames)
                 (let ((close nil))
                   (unless (member conn conns :test #'eq)
                     (push conn conns)
                     (incf accepted))
                   (dolist (f frames)
                     (when (= (getf f :type) balkort.h2:+frame-headers+)
                       (incf requests)
                       (let ((sid (getf f :stream-id)))
                         (cond
                           ((= accepted 1)
                            (if (= requests 1)
                                (send-h2-response srv conn sid "ok")
                                (setf close t)))
                           (fresh-responds
                            (send-h2-response srv conn sid "fresh"))))))
                   (when close :close)))))))
      (values port
              (lambda () accepted)
              (lambda () requests)))))

(test h2-retry-policy-and-stale-connection
  "HTTP/2 resends a safe request on a fresh connection when a pooled one is
stale, and never repeats POST on stale pooled connections or connection
failures."
  (with-raw-loop
    ;; Safe GET on a stale pooled HTTP/2 connection.
    (multiple-value-bind (port accepted requests)
        (stale-h2-server)
      (let ((one (format nil "https://127.0.0.1:~A/one" port))
            (two (format nil "https://127.0.0.1:~A/two" port)))
        (multiple-value-bind (outcome calls)
            (request-outcome "GET" one :version :2 :verify nil
                             :follow-redirects nil :timeout 3)
          (is (equal '(:response 200 "ok") outcome) "~S" outcome)
          (is (= 1 calls)))
        (multiple-value-bind (outcome calls)
            (request-outcome "GET" two :version :2 :verify nil
                             :follow-redirects nil :timeout 5)
          (is (equal '(:response 200 "fresh") outcome) "~S" outcome)
          (is (= 1 calls)))
        (is (= 2 (funcall accepted)))
        (is (= 3 (funcall requests)))))
    ;; POST on a stale pooled HTTP/2 connection must not be resent.
    (multiple-value-bind (port accepted requests)
        (stale-h2-server)
      (let ((one (format nil "https://127.0.0.1:~A/one" port))
            (two (format nil "https://127.0.0.1:~A/two" port)))
        (multiple-value-bind (outcome calls)
            (request-outcome "GET" one :version :2 :verify nil
                             :follow-redirects nil :timeout 3)
          (is (equal '(:response 200 "ok") outcome))
          (is (= 1 calls)))
        (multiple-value-bind (outcome calls)
            (request-outcome "POST" two :version :2 :verify nil
                             :follow-redirects nil :timeout 4 :retries 2
                             :body "payload")
          (is (consp outcome))
          (is (eq :error (first outcome)) "POST was resent: ~S" outcome)
          (is (= 1 calls)))
        (is (= 1 (funcall accepted)))
        (is (= 2 (funcall requests)))
        (sleep 0.2)
        (is (= 1 (funcall accepted)))))
    ;; Fresh connection failures: POST not retried, GET retried when allowed.
    (multiple-value-bind (port accepted)
        (closing-tcp-listener)
      (let ((url (format nil "https://127.0.0.1:~A/" port)))
        (multiple-value-bind (outcome calls)
            (request-outcome "POST" url :version :2 :verify nil
                             :follow-redirects nil :timeout 4 :retries 2
                             :body "payload")
          (is (consp outcome))
          (is (eq :error (first outcome)))
          (is (= 1 calls)))
        (sleep 1.2)
        (is (= 1 (funcall accepted)) "H2 POST retried on connection failure")))
    (multiple-value-bind (port accepted)
        (closing-tcp-listener)
      (let ((url (format nil "https://127.0.0.1:~A/" port)))
        (multiple-value-bind (outcome calls)
            (request-outcome "GET" url :version :2 :verify nil
                             :follow-redirects nil :timeout 5 :retries 1)
          (is (consp outcome))
          (is (eq :error (first outcome)))
          (is (= 1 calls)))
        (is (= 2 (funcall accepted))
            "H2 GET did not retry on connection failure")))))

;;; ---- ON-HEADERS, :COLLECT-BODY and :BODY-LIMIT across protocols ----

(test on-headers-order-redirect-bodyless-and-collect-body
  "ON-HEADERS fires once for the final head, before any body callback, skips
followed redirects and interim answers, fires for bodyless answers, and
:COLLECT-BODY NIL avoids the body limit while still streaming."
  (with-raw-loop
    ;; HTTP/1.1 raw: interim 103 is skipped, the final head comes first.
    (let* ((events nil)
           (port (raw-h1-server
                  (raw-h1-responder
                   (bytes (concatenate 'string
                                       (http1-response "103 Early Hints" '(("Link" . "</x>")) "")
                                       (http1-response
                                        "200 OK"
                                        '(("Content-Length" . "5"))
                                        "hello")))))))
      (balkort:http-request
       "GET" (format nil "http://127.0.0.1:~A/" port)
       :version :1.1 :timeout 3 :follow-redirects nil
       :on-headers (lambda (status headers)
                     (declare (ignore headers))
                     (push (list :headers status) events))
       :on-data (lambda (chunk)
                  (push (list :data (length chunk)) events))
       :on-response (lambda (status headers body &optional trailers)
                      (declare (ignore status headers trailers))
                      (push (list :response body) events))
       :on-error (lambda (e) (push (list :error e) events)))
      (is (wait-until (lambda () (find :response events :key #'first))))
      (is (equal (reverse events)
                 '((:headers 200) (:data 5) (:response "hello"))))
      (is (= 1 (count :headers (reverse events) :key #'first))))
    ;; Redirect: only the final response's head is delivered.
    (let* ((events nil)
           (port (raw-h1-server
                  (lambda (conn buf)
                    (cl-pnet:send-data
                     conn
                     (bytes
                      (if (equal (request-path buf) "/start")
                          (http1-response
                           "302 Found"
                           '(("Location" . "/final")
                             ("Content-Length" . "0"))
                           "")
                          (http1-response
                           "200 OK"
                           '(("Content-Length" . "2"))
                           "ok"))))
                    (cl-pnet:close-connection conn)
                    nil))))
      (balkort:http-request
       "GET" (format nil "http://127.0.0.1:~A/start" port)
       :version :1.1 :timeout 3 :follow-redirects t
       :on-headers (lambda (status headers)
                     (declare (ignore headers))
                     (push (list :headers status) events))
       :on-response (lambda (status headers body &optional trailers)
                      (declare (ignore status headers trailers))
                      (push (list :response body) events))
       :on-error (lambda (e) (push (list :error e) events)))
      (is (wait-until (lambda () (find :response events :key #'first))))
      (is (equal (reverse events) '((:headers 200) (:response "ok")))))
    ;; Bodyless 204 still delivers the head.
    (let* ((events nil)
           (port (raw-h1-server
                  (raw-h1-responder
                   (bytes (http1-response "204 No Content" '() ""))))))
      (balkort:http-request
       "GET" (format nil "http://127.0.0.1:~A/" port)
       :version :1.1 :timeout 3 :follow-redirects nil
       :on-headers (lambda (status headers)
                     (declare (ignore headers))
                     (push (list :headers status) events))
       :on-response (lambda (status headers body &optional trailers)
                      (declare (ignore status headers trailers))
                      (push (list :response body) events))
       :on-error (lambda (e) (push (list :error e) events)))
      (is (wait-until (lambda () (find :response events :key #'first))))
      (is (equal (reverse events) '((:headers 204) (:response ""))))))
  ;; TLS app for HTTP/1.1, HTTP/2 and :AUTO: ordering, redirect filtering and
  ;; uncollected streaming past a tiny :BODY-LIMIT.
  (let ((app (lambda (env)
               (let ((path (or (getf env :path-info) "/")))
                 (cond
                   ((string= path "/start")
                    '(302 (:location "/final") ("")))
                   ((string= path "/empty")
                    '(204 () ("")))
                   (t
                    '(200 (:content-type "text/plain")
                      ("0123456789abcdefghij"))))))))
    (let ((server (start-tls-app app :alpn '("h2" "http/1.1"))))
      (with-raw-loop
        (dolist (version '(:1.1 :2 :auto))
          ;; Ordering on an ordinary body.
          (let* ((events nil)
                 (url (format nil "https://127.0.0.1:~A/final"
                              (tls-app-port server))))
            (balkort:http-request
             "GET" url :version version :verify nil :timeout 4
             :follow-redirects nil
             :on-headers (lambda (status headers)
                           (declare (ignore headers))
                           (push (list :headers status) events))
             :on-data (lambda (chunk)
                        (push (list :data (length chunk)) events))
             :on-response (lambda (status headers body &optional trailers)
                            (declare (ignore status headers trailers))
                            (push (list :response body) events))
             :on-error (lambda (e) (push (list :error e) events)))
            (is (wait-until (lambda ()
                              (or (find :response events :key #'first)
                                  (find :error events :key #'first)))))
            (is (equal (reverse events)
                       '((:headers 200) (:data 20) (:response "0123456789abcdefghij")))
                "~A events ~S" version (reverse events)))
          ;; Followed redirect does not expose the 302 head.
          (let* ((events nil)
                 (url (format nil "https://127.0.0.1:~A/start"
                              (tls-app-port server))))
            (balkort:http-request
             "GET" url :version version :verify nil :timeout 4
             :follow-redirects t
             :on-headers (lambda (status headers)
                           (declare (ignore headers))
                           (push (list :headers status) events))
             :on-response (lambda (status headers body &optional trailers)
                            (declare (ignore status headers trailers))
                            (push (list :response body) events))
             :on-error (lambda (e) (push (list :error e) events)))
            (is (wait-until (lambda ()
                              (or (find :response events :key #'first)
                                  (find :error events :key #'first)))))
            (is (equal (reverse events)
                       '((:headers 200) (:response "0123456789abcdefghij")))
                "~A redirect events ~S" version (reverse events)))
          ;; Bodyless delivers ON-HEADERS.
          (let* ((events nil)
                 (url (format nil "https://127.0.0.1:~A/empty"
                              (tls-app-port server))))
            (balkort:http-request
             "GET" url :version version :verify nil :timeout 4
             :follow-redirects nil
             :on-headers (lambda (status headers)
                           (declare (ignore headers))
                           (push (list :headers status) events))
             :on-response (lambda (status headers body &optional trailers)
                            (declare (ignore status headers trailers))
                            (push (list :response body) events))
             :on-error (lambda (e) (push (list :error e) events)))
            (is (wait-until (lambda ()
                              (or (find :response events :key #'first)
                                  (find :error events :key #'first)))))
            (is (equal (reverse events) '((:headers 204) (:response "")))
                "~A empty events ~S" version (reverse events)))
          ;; Uncollected body streams past BODY-LIMIT and ON-RESPONSE gets NIL.
          (let* ((chunks nil) (response nil) (error nil)
                 (url (format nil "https://127.0.0.1:~A/final"
                              (tls-app-port server))))
            (balkort:http-request
             "GET" url :version version :verify nil :timeout 4
             :follow-redirects nil :body-limit 4 :collect-body nil
             :on-data (lambda (chunk)
                        (push (length chunk) chunks))
             :on-response (lambda (status headers body &optional trailers)
                            (declare (ignore headers trailers))
                            (setf response (list status body)))
             :on-error (lambda (e) (setf error e)))
            (is (wait-until (lambda () (or response error))))
            (is (null error) "~A uncollected error ~A" version error)
            (is (equal response '(200 nil)) "~A uncollected ~S" version response)
            (is (= 20 (reduce #'+ chunks))))
          ;; Collected body over the limit fails clearly.
          (let* ((response nil) (error nil)
                 (url (format nil "https://127.0.0.1:~A/final"
                              (tls-app-port server))))
            (balkort:http-request
             "GET" url :version version :verify nil :timeout 4
             :follow-redirects nil :body-limit 4
             :on-response (lambda (&rest args)
                            (declare (ignore args))
                            (setf response t))
             :on-error (lambda (e) (setf error e)))
            (is (wait-until (lambda () (or response error))))
            (is (null response) "~A over-limit delivered response" version)
            (is (not (null error)) "~A over-limit no error" version)
            (is (search "body exceeds" (princ-to-string error))
                "~A over-limit error ~S" version error)))))))

(defun redirect-body-callback-outcome (url version collect-body
                                       &key (follow-redirects t) (max-redirects 5))
  "Request URL (which redirects with a body) and return (values EVENTS DATA
BODY ERROR). EVENTS records :HEADERS/:DATA in callback order."
  (let ((events nil) (data "") (body :unset) (error :unset))
    (balkort:http-request
     "GET" url :version version :verify nil
     ;; A multi-hop chain opens a new QUIC connection per hop, and ECL's
     ;; pure-Lisp handshake takes about two seconds each.
     :timeout #+ecl 12 #-ecl 4
     :follow-redirects follow-redirects :max-redirects max-redirects
     :collect-body collect-body
     :on-headers (lambda (status headers)
                   (declare (ignore headers))
                   (push (list :headers status) events))
     :on-data (lambda (chunk)
                (push :data events)
                (setf data (concatenate 'string data
                                        (map 'string #'code-char chunk))))
     :on-response (lambda (status headers response-body &optional trailers)
                    (declare (ignore headers trailers))
                    (setf body (list status response-body)))
     :on-error (lambda (e) (setf error e)))
    (is (wait-until (lambda () (or (not (eq body :unset))
                                   (not (eq error :unset))))
                    #+ecl 15 #-ecl 5)
        "redirect request timed out")
    (values (reverse events) data body
            (if (eq error :unset) nil error))))

(test redirect-body-not-delivered-to-on-data
  "A followed redirect's own body is never passed to ON-DATA (nor is its
head to ON-HEADERS); only the final response body is delivered, over
HTTP/1.1, HTTP/2, :AUTO, plain HTTP and TLS."
  ;; Raw plain HTTP.
  (with-raw-loop
    (let* ((port
             (raw-h1-server
              (lambda (conn buf)
                (let ((redirect (string= (request-path buf) "/start")))
                  (cl-pnet:send-data
                   conn
                   (bytes
                    (if redirect
                        (http1-response
                         "302 Found"
                         '(("Location" . "/final")
                           ("Content-Length" . "13")
                           ("Connection" . "close"))
                         "REDIRECT-BODY")
                        (http1-response
                         "200 OK"
                         '(("Content-Length" . "10")
                           ("Connection" . "close"))
                         "final-body"))))
                  (cl-pnet:close-connection conn)
                  nil))))
           (url (format nil "http://127.0.0.1:~A/start" port)))
      (dolist (version '(:1.1 :auto))
        (multiple-value-bind (events data body error)
            (redirect-body-callback-outcome url version nil)
          (is (null error) "~A plain redirect error ~A" version error)
          (is (equal data "final-body")
              "~A plain ON-DATA got ~S" version data)
          (is (equal body '(200 nil))
              "~A plain ON-RESPONSE got ~S" version body)
          (is (every (lambda (e)
                       (or (equal e '(:headers 200)) (eq e :data)))
                     events)
              "~A plain redirect exposed callbacks ~S" version events)
          (is (equal (first events) '(:headers 200))
              "~A plain callback order ~S" version events))
        ;; An unfollowed or exhausted redirect still delivers its body.
        (dolist (options '((:follow-redirects nil) (:max-redirects 0)))
          (multiple-value-bind (events data body error)
              (apply #'redirect-body-callback-outcome url version t options)
            (is (null error) "~A ~S error ~A" version options error)
            (is (equal data "REDIRECT-BODY")
                "~A ~S ON-DATA got ~S" version options data)
            (is (equal body '(302 "REDIRECT-BODY"))
                "~A ~S ON-RESPONSE got ~S" version options body)
            (is (equal (first events) '(:headers 302))
                "~A ~S callback order ~S" version options events))))))
  ;; TLS app over HTTP/1.1, HTTP/2 and :AUTO, both collected and streamed.
  (let ((server (start-tls-app
                 (lambda (env)
                   (let ((path (or (getf env :path-info) "/")))
                     (if (string= path "/start")
                         '(302 (:location "/final") ("REDIRECT-BODY"))
                         '(200 (:content-type "text/plain")
                           ("final-body")))))
                 :alpn '("h2" "http/1.1"))))
    (let ((url (format nil "https://127.0.0.1:~A/start"
                       (tls-app-port server))))
      (with-raw-loop
        (dolist (version '(:1.1 :2 :auto))
          (dolist (collect-body '(nil t))
            (multiple-value-bind (events data body error)
                (redirect-body-callback-outcome url version collect-body)
              (is (null error)
                  "~A/~S redirect error ~A" version collect-body error)
              (is (equal data "final-body")
                  "~A/~S ON-DATA got ~S" version collect-body data)
              (is (equal body
                         (list 200 (if collect-body "final-body" nil)))
                  "~A/~S ON-RESPONSE got ~S" version collect-body body)
              (is (every (lambda (e)
                           (or (equal e '(:headers 200)) (eq e :data)))
                         events)
                  "~A/~S redirect exposed callbacks ~S"
                  version collect-body events)
              (is (equal (first events) '(:headers 200))
                  "~A/~S callback order ~S"
                  version collect-body events))))
        ;; An unfollowed or exhausted redirect still delivers its body.
        (dolist (version '(:1.1 :2 :auto))
          (dolist (options '((:follow-redirects nil) (:max-redirects 0)))
            (multiple-value-bind (events data body error)
                (apply #'redirect-body-callback-outcome url version t options)
              (is (null error) "~A ~S error ~A" version options error)
              (is (equal data "REDIRECT-BODY")
                  "~A ~S ON-DATA got ~S" version options data)
              (is (equal body '(302 "REDIRECT-BODY"))
                  "~A ~S ON-RESPONSE got ~S" version options body)
              (is (equal (first events) '(:headers 302))
                  "~A ~S callback order ~S" version options events))))))))

(test on-headers-cancel-stops-every-callback
  "Cancelling from inside ON-HEADERS runs no body, response or error callback
over HTTP/1.1, HTTP/2 and :AUTO."
  (let ((app (lambda (env)
               (declare (ignore env))
               '(200 (:content-type "text/plain") ("hello")))))
    (let ((server (start-tls-app app :alpn '("h2" "http/1.1"))))
      (with-raw-loop
        (dolist (version '(:1.1 :2 :auto))
          (let* ((handle nil) (late nil)
                 (url (format nil "https://127.0.0.1:~A/"
                              (tls-app-port server))))
            (setf handle
                  (balkort:http-request
                   "GET" url :version version :verify nil :timeout 4
                   :follow-redirects nil
                   :on-headers (lambda (&rest args)
                                 (declare (ignore args))
                                 (balkort:cancel-request handle)
                                 (push :headers late))
                   :on-data (lambda (&rest args)
                              (declare (ignore args))
                              (push :data late))
                   :on-response (lambda (&rest args)
                                  (declare (ignore args))
                                  (push :response late))
                   :on-error (lambda (&rest args)
                               (declare (ignore args))
                               (push :error late))))
            (is (wait-until (lambda () (member :headers late)) 3)
                "~A no ON-HEADERS" version)
            (sleep 0.2)
            (is (equal '(:headers) late)
                "~A callbacks after cancel: ~S" version (reverse late))))))))

(test h3-on-headers-collect-body-and-limits
  "HTTP/3 delivers ON-HEADERS before ON-DATA, fires it for bodyless answers,
honours :COLLECT-BODY NIL despite :BODY-LIMIT, fails over-limit collected
bodies clearly, and stops after a cancel inside ON-HEADERS."
  (let ((sock nil) (port nil))
    (multiple-value-setq (sock port)
      (start-quic-server
       :address "127.0.0.1" :port 0
       :cert-path (cert "server-cert.pem")
       :key-path (cert "server-key.pem")
       :app (lambda (env)
              (let ((path (or (getf env :path-info) "/")))
                (cond
                  ((string= path "/empty")
                   '(204 () ("")))
                  ((string= path "/redirect")
                   '(302 (:location "/final") ("")))
                  (t
                   '(200 (:content-type "text/plain")
                     ("0123456789abcdefghij"))))))))
    (let ((loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                       :name "balkort-h3-limits-loop")))
      (sleep 0.3)
      (unwind-protect
           (let ((base (format nil "https://127.0.0.1:~A" port)))
             ;; Ordering.
             (let ((events nil))
               (balkort:http-request
                "GET" (concatenate 'string base "/final")
                :version :3 :verify nil :timeout 5
                :on-headers (lambda (status headers)
                              (declare (ignore headers))
                              (push (list :headers status) events))
                :on-data (lambda (chunk)
                           (push (list :data (length chunk)) events))
                :on-response (lambda (status headers body &optional trailers)
                               (declare (ignore status headers trailers))
                               (push (list :response body) events))
                :on-error (lambda (e) (push (list :error e) events)))
               (is (wait-until
                    (lambda () (or (find :response events :key #'first)
                                   (find :error events :key #'first)))
                    8)
                   "h3 ordering timed out")
               (is (equal (reverse events)
                          '((:headers 200) (:data 20)
                            (:response "0123456789abcdefghij")))
                   "h3 ordering ~S" (reverse events)))
             ;; Bodyless response still delivers ON-HEADERS.
             (let ((events nil))
               (balkort:http-request
                "GET" (concatenate 'string base "/empty")
                :version :3 :verify nil :timeout 5
                :on-headers (lambda (status headers)
                              (declare (ignore headers))
                              (push (list :headers status) events))
                :on-response (lambda (status headers body &optional trailers)
                               (declare (ignore status headers trailers))
                               (push (list :response body) events))
                :on-error (lambda (e) (push (list :error e) events)))
               (is (wait-until
                    (lambda () (or (find :response events :key #'first)
                                   (find :error events :key #'first)))
                    8)
                   "h3 empty timed out")
               (is (equal (reverse events) '((:headers 204) (:response "")))
                   "h3 empty events ~S" (reverse events)))
             ;; Uncollected streams past a small limit.
             (let ((chunks nil) (response nil) (error nil))
               (balkort:http-request
                "GET" (concatenate 'string base "/final")
                :version :3 :verify nil :timeout 5
                :collect-body nil :body-limit 4
                :on-data (lambda (chunk) (push (length chunk) chunks))
                :on-response (lambda (status headers body &optional trailers)
                               (declare (ignore headers trailers))
                               (setf response (list status body)))
                :on-error (lambda (e) (setf error e)))
               (is (wait-until (lambda () (or response error)) 8)
                   "h3 uncollected timed out")
               (is (null error) "h3 uncollected error ~A" error)
               (is (equal response '(200 nil)) "h3 uncollected ~S" response)
               (is (= 20 (reduce #'+ chunks))))
             ;; Over-limit collected body fails clearly.
             (let ((response nil) (error nil))
               (balkort:http-request
                "GET" (concatenate 'string base "/final")
                :version :3 :verify nil :timeout 5 :body-limit 4
                :on-response (lambda (&rest args)
                               (declare (ignore args))
                               (setf response t))
                :on-error (lambda (e) (setf error e)))
               (is (wait-until (lambda () (or response error)) 8)
                   "h3 limit timed out")
               (is (null response) "h3 over-limit delivered response")
               (is (not (null error)) "h3 over-limit no error")
               (is (search "body exceeds" (princ-to-string error))
                   "h3 over-limit error ~S" error))
             ;; Cancelling inside ON-HEADERS stops all later callbacks.
             (let ((handle nil) (late nil))
               (setf handle
                     (balkort:http-request
                      "GET" (concatenate 'string base "/final")
                      :version :3 :verify nil :timeout 5
                      :on-headers (lambda (&rest args)
                                    (declare (ignore args))
                                    (balkort:cancel-request handle)
                                    (push :headers late))
                      :on-data (lambda (&rest args)
                                 (declare (ignore args))
                                 (push :data late))
                      :on-response (lambda (&rest args)
                                     (declare (ignore args))
                                     (push :response late))
                      :on-error (lambda (&rest args)
                                  (declare (ignore args))
                                  (push :error late))))
               (is (wait-until (lambda () (member :headers late)) 8)
                   "h3 no ON-HEADERS")
               (sleep 0.3)
               (is (equal '(:headers) late)
                   "h3 callbacks after cancel: ~S" (reverse late))))
        (ignore-errors (cl-pnet-quic:quic-server-stop sock))
        (ignore-errors (cl-pnet:event-loop-stop))
        (ignore-errors (bt:join-thread loop-thread))))))

(test h3-redirect-following-and-callbacks
  "HTTP/3 follows 301/302/303/307/308 redirects within the one timeout and
handle, suppresses a followed redirect's own head and body, and applies the
shared redirect method/body/header policy across hops."
  (let ((captured nil) (sock nil) (port nil))
    (multiple-value-setq (sock port)
      (start-quic-server
       :address "127.0.0.1" :port 0
       :cert-path (cert "server-cert.pem")
       :key-path (cert "server-key.pem")
       :app (lambda (env)
              (let ((path (or (getf env :path-info) "/")))
                (cond
                  ((string= path "/start")
                   '(302 (:location "/final") ("REDIRECT-BODY")))
                  ((string= path "/final")
                   '(200 (:content-type "text/plain") ("final-body")))
                  ((string= path "/hop")
                   '(302 (:location "/hop2") ("hop-body")))
                  ((string= path "/hop2")
                   '(307 (:location "/echo") ("hop2-body")))
                  ((string= path "/see")
                   '(303 (:location "/echo") ("see-body")))
                  ((string= path "/temp")
                   '(307 (:location "/echo") ("temp-body")))
                  ((string= path "/echo")
                   (push (list :method (string-upcase
                                        (string (getf env :request-method)))
                               :path (or (getf env :path-info) "")
                               :body (or (env-body-string env) "")
                               :x-keep (env-header env "x-keep")
                               :authorization
                               (env-header env "authorization"))
                         captured)
                   '(200 (:content-type "text/plain") ("echoed")))
                  (t '(404 () ("not found"))))))))
    (let ((loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                       :name "balkort-h3-redirect-loop")))
      (sleep 0.3)
      (unwind-protect
           (let ((base (format nil "https://127.0.0.1:~A" port)))
             (dolist (collect-body '(nil t))
               (multiple-value-bind (events data body error)
                   (redirect-body-callback-outcome
                    (concatenate 'string base "/start") :3 collect-body)
                 (is (null error) "h3/~S redirect error ~A" collect-body error)
                 (is (equal data "final-body")
                     "h3/~S ON-DATA got ~S" collect-body data)
                 (is (equal body
                            (list 200 (if collect-body "final-body" nil)))
                     "h3/~S ON-RESPONSE got ~S" collect-body body)
                 (is (every (lambda (e)
                              (or (equal e '(:headers 200)) (eq e :data)))
                            events)
                     "h3/~S redirect exposed callbacks ~S"
                     collect-body events)
                 (is (equal (first events) '(:headers 200))
                     "h3/~S callback order ~S" collect-body events)))
             ;; An unfollowed or exhausted redirect still delivers its body.
             (dolist (options '((:follow-redirects nil) (:max-redirects 0)))
               (multiple-value-bind (events data body error)
                   (apply #'redirect-body-callback-outcome
                          (concatenate 'string base "/start")
                          :3 t options)
                 (is (null error) "h3 ~S error ~A" options error)
                 (is (equal data "REDIRECT-BODY")
                     "h3 ~S ON-DATA got ~S" options data)
                 (is (equal body '(302 "REDIRECT-BODY"))
                     "h3 ~S ON-RESPONSE got ~S" options body)
                 (is (equal (first events) '(:headers 302))
                     "h3 ~S callback order ~S" options events)))
             ;; A chain dropping the body on the first hop must not recover the
             ;; original body on the second; 307 preserves a later one.
             (setf captured nil)
             (multiple-value-bind (events data body error)
                 (redirect-body-callback-outcome
                  (concatenate 'string base "/hop") :3 t)
               (declare (ignore events data))
               (is (null error) "h3 hop error ~A" error)
               (is (equal body '(200 "echoed")) "h3 hop response ~S" body))
             (let ((seen (first captured)))
               (is (equal "GET" (getf seen :method)) "h3 hop method ~S" seen)
               (is (equal "" (getf seen :body)) "h3 hop body ~S" seen))
             ;; 303 POST becomes a bodyless GET and keeps same-origin fields.
             (setf captured nil)
             (let ((response nil) (error nil))
               (balkort:http-request
                "POST" (concatenate 'string base "/see")
                :version :3 :verify nil
                :timeout #+ecl 12 #-ecl 5 :follow-redirects t
                :headers '(("Content-Type" . "text/plain")
                           ("X-Keep" . "yes")
                           ("Authorization" . "Bearer token"))
                :body "payload"
                :on-response (lambda (s h b &optional tr)
                               (declare (ignore h tr))
                               (setf response (list s b)))
                :on-error (lambda (e) (setf error e)))
               (is (wait-until (lambda () (or response error))
                               #+ecl 15 #-ecl 6))
               (is (null error) "h3 303 error ~A" error)
               (is (equal response '(200 "echoed")) "h3 303 response ~S" response))
             (let ((seen (first captured)))
               (is (equal "GET" (getf seen :method)) "h3 303 method ~S" seen)
               (is (equal "" (getf seen :body)) "h3 303 body ~S" seen)
               (is (equal "yes" (getf seen :x-keep)) "h3 303 header ~S" seen)
               (is (equal "Bearer token" (getf seen :authorization))
                   "h3 303 authorization ~S" seen))
             ;; 307 POST preserves method and body.
             (setf captured nil)
             (let ((response nil) (error nil))
               (balkort:http-request
                "POST" (concatenate 'string base "/temp")
                :version :3 :verify nil
                :timeout #+ecl 12 #-ecl 5 :follow-redirects t
                :headers '(("Content-Type" . "text/plain")
                           ("X-Keep" . "yes"))
                :body "payload"
                :on-response (lambda (s h b &optional tr)
                               (declare (ignore h tr))
                               (setf response (list s b)))
                :on-error (lambda (e) (setf error e)))
               (is (wait-until (lambda () (or response error))
                               #+ecl 15 #-ecl 6))
               (is (null error) "h3 307 error ~A" error)
               (is (equal response '(200 "echoed")) "h3 307 response ~S" response))
             (let ((seen (first captured)))
               (is (equal "POST" (getf seen :method)) "h3 307 method ~S" seen)
               (is (equal "payload" (getf seen :body)) "h3 307 body ~S" seen)
               (is (equal "yes" (getf seen :x-keep)) "h3 307 header ~S" seen)))
        (ignore-errors (stop-quic-server sock))
        (ignore-errors (cl-pnet:event-loop-stop))
        (ignore-errors (bt:join-thread loop-thread))))))

;;; ---- upload progress ----

(test upload-progress-across-protocols
  "ON-UPLOAD-PROGRESS reports (SENT TOTAL) with the body octet total over
HTTP/1.1, HTTP/2, :AUTO and HTTP/3, and is not called for a bodyless GET."
  (let ((body (make-string 40000 :initial-element #\u)))
    ;; Plain HTTP/1.1 raw.
    (with-raw-loop
      (let* ((progress nil) (status nil) (resp nil) (error nil)
             (payload "upload-body")
             (port (raw-h1-server
                    (raw-h1-responder
                     (bytes (http1-response
                             "200 OK" '(("Content-Length" . "2")) "ok"))))))
        (balkort:http-request
         "POST" (format nil "http://127.0.0.1:~A/" port)
         :version :1.1 :body payload :timeout 3 :follow-redirects nil
         :on-upload-progress (lambda (sent total)
                               (push (list sent total) progress))
         :on-response (lambda (s h b &optional tr)
                        (declare (ignore h tr))
                        (setf status s resp b))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or status error)) 4))
        (is (null error))
        (is (eql 200 status))
        (is (equal "ok" resp))
        (let ((seen (reverse progress))
              (total (length payload)))
          (is (plusp (length seen)) "h1 upload progress never fired")
          (is (every (lambda (p)
                       (and (= (second p) total)
                            (<= 0 (first p) total)))
                     seen)
              "h1 progress ~S" seen)
          (is (equal (car (last seen)) (list total total))
              "h1 final progress ~S" seen))))
  ;; TLS HTTP/1.1, HTTP/2 and AUTO.
  (let ((app (lambda (env)
               (declare (ignore env))
               '(200 (:content-type "text/plain") ("ok")))))
    (let ((server (start-tls-app app :alpn '("h2" "http/1.1"))))
      (with-raw-loop
        (dolist (version '(:1.1 :2 :auto))
          (let ((progress nil) (status nil) (resp nil) (error nil)
                (url (format nil "https://127.0.0.1:~A/"
                             (tls-app-port server))))
            (balkort:http-request
             "POST" url :version version :verify nil :body body
             :timeout 5 :follow-redirects nil
             :on-upload-progress (lambda (sent total)
                                   (push (list sent total) progress))
             :on-response (lambda (s h b &optional tr)
                            (declare (ignore h tr))
                            (setf status s resp b))
             :on-error (lambda (e) (setf error e)))
            (is (wait-until (lambda () (or status error)) 6)
                "~A upload timed out" version)
            (is (null error) "~A upload error ~A" version error)
            (is (eql 200 status) "~A upload status ~S" version status)
            (is (equal "ok" resp) "~A upload body ~S" version resp)
            (let ((seen (reverse progress)))
              (is (plusp (length seen))
                  "~A upload progress never fired" version)
              (is (every (lambda (p)
                           (and (= (second p) (length body))
                                (<= 0 (first p) (length body))))
                         seen)
                  "~A progress ~S" version seen)
              (is (equal (car (last seen))
                         (list (length body) (length body)))
                  "~A final progress ~S" version seen))
            ;; GET has no body, so no upload progress.
            (let ((get-progress nil) (get-status nil) (get-error nil))
              (balkort:http-request
               "GET" url :version version :verify nil :timeout 5
               :follow-redirects nil
               :on-upload-progress (lambda (sent total)
                                     (push (list sent total) get-progress))
               :on-response (lambda (s h b &optional tr)
                              (declare (ignore h b tr))
                              (setf get-status s))
               :on-error (lambda (e) (setf get-error e)))
              (is (wait-until (lambda () (or get-status get-error)) 6))
              (is (null get-error))
              (is (eql 200 get-status))
              (is (null get-progress)
                  "~A GET fired upload progress ~S"
                  version get-progress))))))))
  ;; HTTP/3.
  (let ((sock nil) (port nil))
    (multiple-value-setq (sock port)
      (start-quic-server
       :address "127.0.0.1" :port 0
       :cert-path (cert "server-cert.pem")
       :key-path (cert "server-key.pem")
       :app (lambda (env)
              (declare (ignore env))
              '(200 (:content-type "text/plain") ("ok")))))
    (let ((loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                       :name "balkort-upload-h3-loop")))
      (sleep 0.3)
      (unwind-protect
           (let ((progress nil) (status nil) (resp nil) (error nil)
                 (payload "upload-body")
                 (url (format nil "https://127.0.0.1:~A/" port)))
             (balkort:http-request
              "POST" url :version :3 :verify nil :body payload
              :timeout 5
              :on-upload-progress (lambda (sent total)
                                    (push (list sent total) progress))
              :on-response (lambda (s h b &optional tr)
                             (declare (ignore h tr))
                             (setf status s resp b))
              :on-error (lambda (e) (setf error e)))
             (is (wait-until (lambda () (or status error)) 8)
                 "h3 upload timed out")
             (is (null error) "h3 upload error ~A" error)
             (is (eql 200 status))
             (is (equal "ok" resp))
             (let ((seen (reverse progress))
                   (total (length payload)))
               (is (plusp (length seen)) "h3 upload progress never fired")
               (is (every (lambda (p)
                            (and (= (second p) total)
                                 (<= 0 (first p) total)))
                          seen)
                   "h3 progress ~S" seen)
               (is (equal (car (last seen)) (list total total))
                   "h3 final progress ~S" seen)))
        (ignore-errors (cl-pnet-quic:quic-server-stop sock))
        (ignore-errors (cl-pnet:event-loop-stop))
        (ignore-errors (bt:join-thread loop-thread))))))

;;; ---- no retry once response headers were delivered ----

(test no-retry-after-headers-h1-h2-auto
  "An error after ON-HEADERS was called does not retry the request, even
with :RETRIES 2, over HTTP/1.1, HTTP/2 and :AUTO."
  ;; HTTP/1.1: valid head, partial Content-Length body, close.
  (with-raw-loop
    (let ((accepted 0) (heads 0) (responses 0) (errors 0) (done nil))
      (let ((port (raw-h1-server
                   (lambda (conn buf)
                     (declare (ignore buf))
                     (incf accepted)
                     (cl-pnet:send-data
                      conn
                      (bytes (http1-response
                              "200 OK"
                              '(("Content-Length" . "10")
                                ("Connection" . "close"))
                              "hello")))
                     (cl-pnet:close-connection conn)
                     nil))))
        (balkort:http-request
         "GET" (format nil "http://127.0.0.1:~A/" port)
         :version :1.1 :timeout 3 :retries 2 :follow-redirects nil
         :on-headers (lambda (&rest args)
                       (declare (ignore args))
                       (incf heads))
         :on-response (lambda (&rest args)
                        (declare (ignore args))
                        (incf responses)
                        (setf done t))
         :on-error (lambda (e)
                     (declare (ignore e))
                     (incf errors)
                     (setf done t)))
        (is (wait-until (lambda () done) 4) "h1 no-headers error timed out")
        (sleep 1.2)
        (is (= 1 accepted) "h1 retried after headers")
        (is (= 1 heads) "h1 ON-HEADERS count ~A" heads)
        (is (= 0 responses) "h1 response delivered after partial body")
        (is (= 1 errors) "h1 error count ~A" errors))))
  ;; HTTP/2: HEADERS then connection close without END_STREAM.
  (with-raw-loop
    (let ((accepted 0) (requests 0) (heads 0) (responses 0) (errors 0)
          (done nil) (seen-conns (make-hash-table :test 'eq))
          (responded (make-hash-table :test 'eq)))
      (let ((port
              (raw-h2-server
               (make-h2-accumulator
                (lambda (srv conn frames)
                  (let ((close nil))
                    (unless (gethash conn seen-conns)
                      (setf (gethash conn seen-conns) t)
                      (incf accepted))
                    (dolist (f frames)
                      (when (= (getf f :type) balkort.h2:+frame-headers+)
                        (incf requests)
                        (let ((sid (getf f :stream-id)))
                          (unless (gethash sid responded)
                            (setf (gethash sid responded) t
                                  close t)
                            (let* ((hpack (balkort.hpack:make-hpack-context))
                                   (block (balkort.hpack:encode-headers
                                           hpack (list (list ":status" "200")
                                                       (list "content-length" "10")))))
                              (send-h2-frame
                               srv conn
                               (balkort.h2:make-frame
                                balkort.h2:+frame-headers+ sid block
                                balkort.h2:+flag-end-headers+))
                              (send-h2-frame
                               srv conn
                               (balkort.h2:make-frame
                                balkort.h2:+frame-data+ sid
                                (bytes "hello") 0)))))))
                    (when close :close)))))))
        (balkort:http-request
         "GET" (format nil "https://127.0.0.1:~A/" port)
         :version :2 :verify nil :timeout 4 :retries 2
         :follow-redirects nil
         :on-headers (lambda (&rest args)
                       (declare (ignore args))
                       (incf heads))
         :on-response (lambda (&rest args)
                        (declare (ignore args))
                        (incf responses)
                        (setf done t))
         :on-error (lambda (e)
                     (declare (ignore e))
                     (incf errors)
                     (setf done t)))
        (is (wait-until (lambda () done) 5) "h2 no-headers error timed out")
        (sleep 1.2)
        (is (= 1 accepted) "h2 retried after headers")
        (is (= 1 requests) "h2 request count ~A" requests)
        (is (= 1 heads) "h2 ON-HEADERS count ~A" heads)
        (is (= 0 responses) "h2 response delivered after partial body")
        (is (= 1 errors) "h2 error count ~A" errors))))
  ;; AUTO over h2 and http/1.1.
  (dolist (proto '("h2" "http/1.1"))
    (with-raw-loop
      (let ((accepted 0) (requests 0) (heads 0) (responses 0) (errors 0)
            (done nil) (seen-conns (make-hash-table :test 'eq))
            (responded (make-hash-table :test 'eq)))
        (let ((port
                (if (string= proto "h2")
                    (raw-h2-server
                     (make-h2-accumulator
                      (lambda (srv conn frames)
                        (let ((close nil))
                          (unless (gethash conn seen-conns)
                            (setf (gethash conn seen-conns) t)
                            (incf accepted))
                          (dolist (f frames)
                            (when (= (getf f :type)
                                     balkort.h2:+frame-headers+)
                              (incf requests)
                              (let ((sid (getf f :stream-id)))
                                (unless (gethash sid responded)
                                  (setf (gethash sid responded) t
                                        close t)
                                  (let* ((hpack
                                          (balkort.hpack:make-hpack-context))
                                         (block
                                          (balkort.hpack:encode-headers
                                           hpack
                                           (list (list ":status" "200")
                                                 (list "content-length" "10")))))
                                    (send-h2-frame
                                     srv conn
                                     (balkort.h2:make-frame
                                      balkort.h2:+frame-headers+ sid block
                                      balkort.h2:+flag-end-headers+))
                                    (send-h2-frame
                                     srv conn
                                     (balkort.h2:make-frame
                                      balkort.h2:+frame-data+ sid
                                      (bytes "hello") 0)))))))
                          (when close :close)))))
                    (raw-h2-server
                     (lambda (srv conn plain)
                       (declare (ignore plain))
                       (let ((close nil))
                         (unless (gethash conn seen-conns)
                           (setf (gethash conn seen-conns) t)
                           (incf accepted)
                           (incf requests)
                           (setf close t)
                           (cl-pnet-tls-server:tls-server-send
                            srv conn
                            (bytes (http1-response
                                    "200 OK"
                                    '(("Content-Length" . "10")
                                      ("Connection" . "close"))
                                    "hello"))))
                         (when close :close)))
                     :alpn '("http/1.1")))))
          (balkort:http-request
           "GET" (format nil "https://127.0.0.1:~A/" port)
           :version :auto :verify nil :timeout 4 :retries 2
           :follow-redirects nil
           :on-headers (lambda (&rest args)
                         (declare (ignore args))
                         (incf heads))
           :on-response (lambda (&rest args)
                          (declare (ignore args))
                          (incf responses)
                          (setf done t))
           :on-error (lambda (e)
                       (declare (ignore e))
                       (incf errors)
                       (setf done t)))
          (is (wait-until (lambda () done) 5)
              "AUTO ~A no-headers timed out" proto)
          (sleep 1.2)
          (is (= 1 accepted) "AUTO ~A retried after headers" proto)
          (is (= 1 requests) "AUTO ~A request count ~A" proto requests)
          (is (= 1 heads) "AUTO ~A ON-HEADERS count ~A" proto heads)
          (is (= 0 responses)
              "AUTO ~A response delivered after partial body" proto)
          (is (= 1 errors) "AUTO ~A error count ~A" proto errors))))))

;;; ---- WebSocket client regressions (audit A-H and follow-ups) ----

(defun raw-ws-h1-server (on-head &optional on-after)
  "Raw HTTP/1.1 server for WebSocket tests.
ON-HEAD is called with (CONN REQUEST-HEAD-BYTES) once the blank line ends
the request head.  When ON-AFTER is non-NIL it replaces the read callback
immediately after ON-HEAD, receiving (CONN DATA AFTER-BYTES) with DATA NIL
on EOF and AFTER-BYTES accumulated post-handshake bytes.  Returns the port."
  (let ((conns nil))
    (let ((listener
            (cl-pnet:make-tcp-listener
             "127.0.0.1" 0
             :on-accept
             (lambda (conn)
               (push conn conns)
               (let ((buf (make-array 0 :element-type '(unsigned-byte 8)
                                        :adjustable t :fill-pointer 0))
                     (answered nil))
                 (cl-pnet:on-data
                  conn
                  (lambda (data)
                    (cond
                      ((null data)
                       (when (and answered on-after)
                         (funcall on-after conn nil nil)))
                      (answered nil)
                      (t
                       (loop for b across data do (vector-push-extend b buf))
                       (let ((pos (search #(13 10 13 10) buf)))
                         (when pos
                           (setf answered t)
                           (let* ((head (subseq buf 0 (+ pos 4)))
                                  (rest (subseq buf (+ pos 4)))
                                  (after-buf (make-array 0
                                                        :element-type '(unsigned-byte 8)
                                                        :adjustable t
                                                        :fill-pointer 0)))
                             (loop for b across rest
                                   do (vector-push-extend b after-buf))
                             (funcall on-head conn head)
                             (when on-after
                               (cl-pnet:on-data
                                conn
                                (lambda (d)
                                  (if (null d)
                                      (funcall on-after conn nil after-buf)
                                      (progn
                                        (loop for b across d
                                              do (vector-push-extend b after-buf))
                                        (funcall on-after conn d after-buf))))))))))))))))))
      (teardown-after
       (lambda ()
         (ignore-errors (cl-pnet:close-listener listener))
         (dolist (c conns)
           (ignore-errors (cl-pnet:close-connection c)))))
      (cl-pnet:listener-bound-port listener))))

(defun ws-h1-handshake-bytes (key &key
                                   (status-line "HTTP/1.1 101 Switching Protocols")
                                   (upgrade "websocket")
                                   (connection "Upgrade")
                                   (accept :default)
                                   subprotocol
                                   extra-headers)
  "A raw HTTP/1.1 WebSocket handshake response for KEY."
  (let ((accept (if (eq accept :default)
                    (cl-websocket-codec:accept-key key)
                    accept)))
    (bytes
     (with-output-to-string (s)
       (format s "~A~A" status-line +crlf+)
       (when upgrade (format s "Upgrade: ~A~A" upgrade +crlf+))
       (when connection (format s "Connection: ~A~A" connection +crlf+))
       (when accept
         (format s "Sec-WebSocket-Accept: ~A~A" accept +crlf+))
       (when subprotocol
         (format s "Sec-WebSocket-Protocol: ~A~A" subprotocol +crlf+))
       (dolist (h extra-headers)
         (format s "~A: ~A~A" (car h) (cdr h) +crlf+))
       (format s "~A" +crlf+)))))

(defun ws-h1-close-frame (code reason)
  "An unmasked server-to-client close frame."
  (let* ((code-bytes (vector (ldb (byte 8 8) code) (ldb (byte 8 0) code)))
         (reason-bytes (if (and reason (plusp (length reason)))
                           (cl-websocket-codec:utf8-octets reason)
                           #())))
    (cl-websocket-codec:make-frame
     #x8
     (cl-websocket-codec:concat-octets code-bytes reason-bytes)
     :mask nil)))

(defun parse-client-ws-frame (buf)
  "First complete client-to-server frame in BUF, or NIL."
  (when (and buf (>= (length buf) 2))
    (multiple-value-bind (frame end)
        (cl-websocket-codec:parse-frame buf 0)
      (declare (ignore end))
      frame)))

(test websocket-h1-strict-handshake
  "HTTP/1.1 upgrade validation (defects A and B): reject a wrong or missing
Sec-WebSocket-Accept, non-101/malformed status lines, missing or wrong
Upgrade, and Connection without the Upgrade token; accept mixed-case valid
headers and a Connection list containing Upgrade."
  (with-raw-loop
    (flet ((try-reject (builder label)
             (let ((opened nil) (error nil))
               (let* ((port
                        (raw-ws-h1-server
                         (lambda (conn head)
                           (let ((key (request-header head "sec-websocket-key")))
                             (cl-pnet:send-data conn (funcall builder key))))))
                      (ws (balkort:websocket-connect
                           (format nil "ws://127.0.0.1:~A/ws" port)
                           :version :h1 :timeout 2 :close-timeout 0.2
                           :on-open (lambda (w) (declare (ignore w))
                                      (setf opened t))
                           :on-error (lambda (w e) (declare (ignore w))
                                       (setf error e)))))
                 (is (not (null (wait-until (lambda () (or opened error)) 3)))
                     "~A: neither opened nor failed" label)
                 (is (null opened) "~A reached ON-OPEN" label)
                 (is (consp error) "~A did not reach ON-ERROR: ~S" label error)
                 (when ws
                   (ignore-errors (balkort:websocket-cancel ws)))))))
      (dolist (case
               (list
                (cons "wrong Sec-WebSocket-Accept"
                      (lambda (key)
                        (ws-h1-handshake-bytes
                         key
                         :accept (cl-websocket-codec:accept-key
                                  "dGhlIHNhbXBsZSBub25jZQ=="))))
                (cons "missing Sec-WebSocket-Accept"
                      (lambda (key)
                        (ws-h1-handshake-bytes key :accept nil)))
                (cons "200 status"
                      (lambda (key)
                        (ws-h1-handshake-bytes
                         key :status-line "HTTP/1.1 200 OK")))
                (cons "malformed 1010 status"
                      (lambda (key)
                        (ws-h1-handshake-bytes
                         key :status-line "HTTP/1.1 1010 Switching")))
                (cons "HTTP/1.0 status line"
                      (lambda (key)
                        (ws-h1-handshake-bytes
                         key :status-line "HTTP/1.0 101 Switching Protocols")))
                (cons "missing Upgrade"
                      (lambda (key)
                        (ws-h1-handshake-bytes key :upgrade nil)))
                (cons "wrong Upgrade"
                      (lambda (key)
                        (ws-h1-handshake-bytes key :upgrade "h2c")))
                (cons "missing Connection"
                      (lambda (key)
                        (ws-h1-handshake-bytes key :connection nil)))
                (cons "Connection without Upgrade token"
                      (lambda (key)
                        (ws-h1-handshake-bytes
                         key :connection "keep-alive")))))
        (try-reject (cdr case) (car case))))
    ;; Positive control: mixed-case values and a Connection list work.
    (let ((opened nil) (error nil))
      (let* ((port
               (raw-ws-h1-server
                (lambda (conn head)
                  (let ((key (request-header head "sec-websocket-key")))
                    (cl-pnet:send-data
                     conn
                     (ws-h1-handshake-bytes
                      key
                      :upgrade "WebSocket"
                      :connection "keep-alive, Upgrade"))))))
             (ws (balkort:websocket-connect
                  (format nil "ws://127.0.0.1:~A/ws" port)
                  :version :h1 :timeout 2 :close-timeout 0.2
                  :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                  :on-error (lambda (w e) (declare (ignore w)) (setf error e)))))
        (is (not (null (wait-until (lambda () (or opened error)) 3))))
        (is (null error) "valid handshake failed: ~S" error)
        (is (not (null opened)))
        (when ws
          (ignore-errors (balkort:websocket-cancel ws)))))))

(test websocket-h1-response-head-size-cap
  "Defect H: an HTTP/1.1 response head over 64 KiB is rejected as too large
and closed instead of buffered without bound; a large head under the cap
still opens the connection."
  (with-raw-loop
    ;; Over the cap, with no blank line at all.
    (let ((saw-eof nil))
      (let* ((port
               (raw-ws-h1-server
                (lambda (conn head)
                  (declare (ignore head))
                  (cl-pnet:send-data
                   conn
                   (bytes (concatenate 'string
                                       "HTTP/1.1 101 Switching Protocols" +crlf+
                                       "X-Pad: "
                                       (make-string (* 96 1024) :initial-element #\a)))))
                (lambda (conn data buf)
                  (declare (ignore conn buf))
                  (when (null data) (setf saw-eof t)))))
             (opened nil) (error nil)
             (ws (balkort:websocket-connect
                  (format nil "ws://127.0.0.1:~A/ws" port)
                  :version :h1 :timeout 3 :close-timeout 0.2
                  :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                  :on-error (lambda (w e) (declare (ignore w)) (setf error e)))))
        (is (not (null (wait-until (lambda () (or opened error)) 3))))
        (is (null opened) "oversized head reached ON-OPEN")
        (is (consp error) "oversized head gave no error")
        (is (member :response-head-too-large error))
        (is (not (null (wait-until (lambda () saw-eof) 2)))
            "client did not close the connection")
        (when ws
          (ignore-errors (balkort:websocket-cancel ws)))))
    ;; Under the cap: a 48 KiB extension header is accepted.
    (let ((opened nil) (error nil))
      (let* ((port
               (raw-ws-h1-server
                (lambda (conn head)
                  (let ((key (request-header head "sec-websocket-key")))
                    (cl-pnet:send-data
                     conn
                     (ws-h1-handshake-bytes
                      key
                      :extra-headers
                      (list (cons "X-Pad"
                                  (make-string (* 48 1024)
                                               :initial-element #\a)))))))))
             (ws (balkort:websocket-connect
                  (format nil "ws://127.0.0.1:~A/ws" port)
                  :version :h1 :timeout 3 :close-timeout 0.2
                  :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                  :on-error (lambda (w e) (declare (ignore w)) (setf error e)))))
        (is (not (null (wait-until (lambda () (or opened error)) 3))))
        (is (null error) "48 KiB head rejected: ~S" error)
        (is (not (null opened)))
        (when ws
          (ignore-errors (balkort:websocket-cancel ws)))))))

(test websocket-server-close-is-answered-and-closed
  "Defect D: receiving a server close frame sends a close frame back, closes
the TCP connection, and fires ON-CLOSE with the server's code and reason."
  (with-raw-loop
    (let ((client-frame nil) (saw-eof nil))
      (let* ((port
               (raw-ws-h1-server
                (lambda (conn head)
                  (let* ((key (request-header head "sec-websocket-key"))
                         (resp (ws-h1-handshake-bytes key))
                         (close (ws-h1-close-frame 1001 "bye")))
                    (cl-pnet:send-data
                     conn
                     (cl-websocket-codec:concat-octets resp close))))
                (lambda (conn data buf)
                  (declare (ignore conn data))
                  (when (null data) (setf saw-eof t))
                  (let ((frame (parse-client-ws-frame buf)))
                    (when frame
                      (cl-websocket-codec:validate-frame frame :masked t)
                      (setf client-frame frame))))))
             (opened nil) (closed nil) (error nil)
             (ws (balkort:websocket-connect
                  (format nil "ws://127.0.0.1:~A/ws" port)
                  :version :h1 :timeout 3 :close-timeout 1
                  :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                  :on-close (lambda (w code reason)
                              (declare (ignore w))
                              (setf closed (list code reason)))
                  :on-error (lambda (w e) (declare (ignore w)) (setf error e)))))
        (is (not (null (wait-until (lambda () (or opened error closed)) 3))))
        (is (null error) "unexpected error: ~S" error)
        (is (not (null opened)))
        (is (not (null (wait-until (lambda () closed) 3))))
        (is (eql 1001 (first closed)))
        (is (string= "bye" (second closed)))
        (is (not (null (wait-until (lambda () (and client-frame saw-eof)) 3)))
            "client did not answer close and close TCP")
        (is (eql 1001
                 (cl-websocket-codec:close-code
                  (cl-websocket-codec:ws-frame-payload client-frame))))
        (is (balkort.websocket:ws-closed ws))))))

(test websocket-protocol-errors-send-close-and-tear-down
  "Defect E (and F, single-frame limit): an RSV1 frame fails with 1002 and a
single text frame over :max-message-size fails with 1009; each sends a close
frame with that code, closes TCP, and fires ON-ERROR and ON-CLOSE."
  (with-raw-loop
    (dolist (case (list
                   (list "rsv1" #(193 1 120) 1002 nil)
                   (list "oversized invalid text" #(129 2 255 254) 1009 1)))
      (destructuring-bind (label bad-frame expected-code max-size) case
        (let ((client-frame nil) (saw-eof nil) (errors nil) (closed nil))
          (let* ((port
                   (raw-ws-h1-server
                    (lambda (conn head)
                      (let* ((key (request-header head "sec-websocket-key"))
                             (resp (ws-h1-handshake-bytes key)))
                        (cl-pnet:send-data
                         conn
                         (cl-websocket-codec:concat-octets resp bad-frame))))
                    (lambda (conn data buf)
                      (declare (ignore conn data))
                      (when (null data) (setf saw-eof t))
                      (let ((frame (parse-client-ws-frame buf)))
                        (when frame
                          (cl-websocket-codec:validate-frame frame :masked t)
                          (setf client-frame frame))))))
                 (opened nil)
                 (conn-args (list (format nil "ws://127.0.0.1:~A/ws" port)
                                  :version :h1 :timeout 3 :close-timeout 1
                                  :on-open (lambda (w) (declare (ignore w))
                                             (setf opened t))
                                  :on-close (lambda (w code reason)
                                              (declare (ignore w))
                                              (setf closed (list code reason)))
                                  :on-error (lambda (w e)
                                              (declare (ignore w))
                                              (push e errors))))
                 (ws (apply #'balkort:websocket-connect
                            (if max-size
                                (append conn-args
                                        (list :max-message-size max-size))
                                conn-args))))
            (is (not (null (wait-until
                            (lambda () (and errors closed)) 3)))
                "~A: no error/close" label)
            (is (not (null opened)) "~A: ON-OPEN did not fire" label)
            (is (= 1 (length errors)) "~A: errors ~S" label errors)
            (let ((e (first errors)))
              (is (typep e 'cl-websocket-codec:websocket-protocol-error)
                  "~A: error ~S" label e)
              (when (typep e 'cl-websocket-codec:websocket-protocol-error)
                (is (eql expected-code
                         (cl-websocket-codec:websocket-protocol-error-code e)))))
            (is (eql expected-code (first closed))
                "~A: close ~S" label closed)
            (is (not (null (wait-until
                            (lambda () (and client-frame saw-eof)) 3)))
                "~A: no close frame/EOF from client" label)
            (is (eql expected-code
                     (cl-websocket-codec:close-code
                      (cl-websocket-codec:ws-frame-payload client-frame)))
                "~A: on-wire close code" label)
            (is (balkort.websocket:ws-closed ws))))))))

(test websocket-default-fallback-race
  "Defect C: without :VERSION a cleartext ws:// URL races H2 and H1 and opens
against an HTTP/1.1-only server rather than timing out; a wss:// URL also
falls back to HTTP/1.1 over TLS (and offers the http/1.1 ALPN token)."
  ;; Cleartext: reject the H2 preface connection, answer the H1 GET.
  (with-raw-loop
    (let* ((port
             (raw-ws-h1-server
              (lambda (conn head)
                (if (and (>= (length head) 4)
                         (= (aref head 0) 71) (= (aref head 1) 69)
                         (= (aref head 2) 84) (= (aref head 3) 32))
                    (let ((key (request-header head "sec-websocket-key")))
                      (cl-pnet:send-data
                       conn (ws-h1-handshake-bytes key)))
                    (cl-pnet:close-connection conn)))))
           (opened nil) (error nil)
           (ws (balkort:websocket-connect
                (format nil "ws://127.0.0.1:~A/ws" port)
                :timeout 5 :close-timeout 0.2
                :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                :on-error (lambda (w e) (declare (ignore w)) (setf error e)))))
      (is (not (null (wait-until (lambda () (or opened error)) 6)))
          "default ws:// timed out instead of falling back to H1")
      (is (null error) "default ws:// reported error: ~S" error)
      (is (not (null opened)))
      (sleep 0.3)
      (is (null error) "losing attempt reported after open: ~S" error)
      (when ws
        (ignore-errors (balkort:websocket-cancel ws)))))
  ;; TLS: H3/H2 cannot negotiate, H1 with ALPN http/1.1 succeeds.
  (let ((app (lambda (env)
               (if (websocket-request-p env)
                   (accept
                    :on-message
                    (lambda (c payload &key opcode textp)
                      (declare (ignore opcode))
                      (if textp
                          (websocket-send-text c payload)
                          (websocket-send-binary c payload))))
                   '(200 (:content-type "text/plain") ("ok"))))))
    (with-app-loop (server app :alpn ("http/1.1"))
      (let ((opened nil) (msg nil) (closed nil) (error nil)
            (url (format nil "wss://127.0.0.1:~A/ws" (tls-app-port server))))
        (let ((ws (balkort:websocket-connect
                   url
                   :verify nil
                   :timeout #+ecl 12 #-ecl 6
                   :close-timeout 1
                   :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                   :on-message (lambda (w payload &key opcode textp)
                                 (declare (ignore w opcode))
                                 (when textp (setf msg payload)))
                   :on-close (lambda (w code reason)
                               (declare (ignore w))
                               (setf closed (list code reason)))
                   :on-error (lambda (w e) (declare (ignore w))
                               (setf error e)))))
          (is (not (null (wait-until (lambda () (or opened error)) 13))))
          (is (null error) "default wss:// error: ~S" error)
          (is (not (null opened)))
          (balkort:websocket-send-text ws "tls-h1")
          (is (not (null (wait-until (lambda () msg) 5))))
          (is (string= "tls-h1" msg))
          (balkort:websocket-close ws 1000 "bye")
          (is (not (null (wait-until (lambda () closed) 5)))))))))

(test websocket-subprotocol-selection-and-rejection
  "Defect G: WS-SUBPROTOCOL reports the server-selected protocol, not the
offered header; an unoffered selection is rejected and an omitted one is NIL."
  (with-raw-loop
    ;; Server selects one of the offered protocols.
    (let ((app (lambda (env)
                 (if (websocket-request-p env)
                     (accept :subprotocol "superchat")
                     '(200 (:content-type "text/plain") ("ok"))))))
      (let* ((port (start-plain-server app))
             (opened nil) (error nil)
             (ws (balkort:websocket-connect
                  (format nil "ws://127.0.0.1:~A/ws" port)
                  :version :h1 :timeout 3 :close-timeout 0.2
                  :subprotocol '("chat" "superchat")
                  :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                  :on-error (lambda (w e) (declare (ignore w)) (setf error e)))))
        (is (not (null (wait-until (lambda () (or opened error)) 3))))
        (is (null error) "valid subprotocol rejected: ~S" error)
        (is (not (null opened)))
        (is (string= "superchat"
                     (balkort.websocket:ws-subprotocol ws)))
        (when ws (ignore-errors (balkort:websocket-cancel ws)))))
    ;; Server selects a protocol the client did not offer.
    (let ((app (lambda (env)
                 (if (websocket-request-p env)
                     (accept :subprotocol "evil")
                     '(200 (:content-type "text/plain") ("ok"))))))
      (let* ((port (start-plain-server app))
             (opened nil) (error nil)
             (ws (balkort:websocket-connect
                  (format nil "ws://127.0.0.1:~A/ws" port)
                  :version :h1 :timeout 3 :close-timeout 0.2
                  :subprotocol '("chat" "superchat")
                  :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                  :on-error (lambda (w e) (declare (ignore w)) (setf error e)))))
        (is (not (null (wait-until (lambda () (or opened error)) 3))))
        (is (null opened) "unoffered subprotocol reached ON-OPEN")
        (is (consp error) "unoffered subprotocol was not rejected")
        (when ws (ignore-errors (balkort:websocket-cancel ws)))))
    ;; Server omits the header: valid, and reports NIL.
    (let ((app (lambda (env)
                 (if (websocket-request-p env)
                     (accept)
                     '(200 (:content-type "text/plain") ("ok"))))))
      (let* ((port (start-plain-server app))
             (opened nil) (error nil)
             (ws (balkort:websocket-connect
                  (format nil "ws://127.0.0.1:~A/ws" port)
                  :version :h1 :timeout 3 :close-timeout 0.2
                  :subprotocol "chat"
                  :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                  :on-error (lambda (w e) (declare (ignore w)) (setf error e)))))
        (is (not (null (wait-until (lambda () (or opened error)) 3))))
        (is (null error) "omitted server protocol failed: ~S" error)
        (is (not (null opened)))
        (is (null (balkort.websocket:ws-subprotocol ws)))
        (when ws (ignore-errors (balkort:websocket-cancel ws)))))))

(test websocket-close-handshake-and-timeout
  "Nice-to-have 1: WEBSOCKET-CLOSE sends a close frame and waits for the
server's reply or CLOSE-TIMEOUT instead of closing TCP immediately; ON-CLOSE
fires for the client's own close (reply, EOF, or timeout)."
  ;; Server replies: the reply is observed before the timeout, ON-CLOSE gets it.
  (with-raw-loop
    (let* ((app (lambda (env)
                  (if (websocket-request-p env)
                      (accept)
                      '(200 (:content-type "text/plain") ("ok")))))
           (port (start-plain-server app))
           (opened nil) (closed nil) (error nil)
           (ws (balkort:websocket-connect
                (format nil "ws://127.0.0.1:~A/ws" port)
                :version :h1 :timeout 3 :close-timeout 2
                :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                :on-close (lambda (w code reason)
                            (declare (ignore w))
                            (setf closed (list code reason)))
                :on-error (lambda (w e) (declare (ignore w)) (setf error e)))))
      (is (not (null (wait-until (lambda () (or opened error)) 3))))
      (is (null error))
      (is (not (null opened)))
      (balkort:websocket-close ws 1000 "bye")
      (is (not (null (wait-until (lambda () closed) 2)))
          "close reply not handled within 2s (timeout is 2s)")
      (is (eql 1000 (first closed)))
      (is (string= "" (or (second closed) "")))
      (is (balkort.websocket:ws-closed ws))))
  ;; Server never replies: TCP stays open until the close timeout.
  (with-raw-loop
    (let ((client-frame nil) (saw-eof nil))
      (let* ((port
               (raw-ws-h1-server
                (lambda (conn head)
                  (let ((key (request-header head "sec-websocket-key")))
                    (cl-pnet:send-data
                     conn (ws-h1-handshake-bytes key))))
                (lambda (conn data buf)
                  (declare (ignore conn data))
                  (cond
                    ((null data)
                     (setf saw-eof t))
                    (t
                     (let ((frame (parse-client-ws-frame buf)))
                       (when frame
                         (cl-websocket-codec:validate-frame
                          frame :masked t)
                         (setf client-frame frame))))))))
             (opened nil) (closed nil) (error nil)
             (close-timeout #-ecl 0.6 #+ecl 1.2)
             (ws (balkort:websocket-connect
                  (format nil "ws://127.0.0.1:~A/ws" port)
                  :version :h1 :timeout 3 :close-timeout close-timeout
                  :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                  :on-close (lambda (w code reason)
                              (declare (ignore w))
                              (setf closed (list code reason)))
                  :on-error (lambda (w e) (declare (ignore w)) (setf error e)))))
        (is (not (null (wait-until (lambda () (or opened error)) 3))))
        (is (null error))
        (is (not (null opened)))
        (let ((start (get-internal-real-time)))
          (balkort:websocket-close ws 1000 "bye")
          (is (not (null (wait-until (lambda () client-frame) 2)))
              "close frame never reached the server")
          (sleep 0.15)
          (is (null saw-eof)
              "TCP closed before the close timeout elapsed")
          (is (not (null (wait-until (lambda () closed) 4)))
              "ON-CLOSE did not fire after close timeout")
          (is (eql 1006 (first closed)))
          (is (string= "close timeout" (second closed)))
          (is (not (null (wait-until (lambda () saw-eof) 2)))
              "TCP was never closed after close timeout")
          (let ((elapsed (- (get-internal-real-time) start)))
            (is (>= elapsed (* (max 0.3 (- close-timeout 0.3))
                               internal-time-units-per-second)))
            (is (eql 1000
                     (cl-websocket-codec:close-code
                      (cl-websocket-codec:ws-frame-payload client-frame)))))
          (is (balkort.websocket:ws-closed ws)))))))

(test websocket-send-errors-are-reported
  "Nice-to-have 2: a failed WebSocket send reaches ON-ERROR instead of being
silently swallowed by IGNORE-ERRORS."
  (with-raw-loop
    (let* ((port
             (raw-ws-h1-server
              (lambda (conn head)
                (let ((key (request-header head "sec-websocket-key")))
                  (cl-pnet:send-data
                   conn (ws-h1-handshake-bytes key))))))
           (opened nil) (errors nil) (sync nil)
           (ws (balkort:websocket-connect
                (format nil "ws://127.0.0.1:~A/ws" port)
                :version :h1 :timeout 3 :close-timeout 0.2
                :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                :on-error (lambda (w e)
                            (declare (ignore w))
                            (push e errors)))))
      (is (not (null (wait-until (lambda () opened) 3))))
      (let ((transport (balkort.websocket::ws-conn-transport ws)))
        (is (not (null transport)))
        ;; Close the transport behind the WebSocket layer's back; the next
        ;; send must report the failure rather than dropping it.
        (cl-pnet:call-on-loop
         (lambda () (cl-pnet:close-connection transport)))
        (is (not (null (wait-until
                        (lambda () (cl-pnet:connection-closed transport)) 2))))
        (handler-case
            (balkort:websocket-send-text ws "lost")
          (error (e) (setf sync e)))
        (is (null sync) "send signalled synchronously: ~A" sync)
        (is (not (null (wait-until (lambda () errors) 2)))
            "send error was not reported")
        (is (= 1 (length errors)))
        (let ((e (first errors)))
          (is (typep e 'condition))
          (is (search "send failed"
                      (string-downcase (princ-to-string e)))))
        (is (= 0 (balkort:websocket-buffered-amount ws)))
        (ignore-errors (balkort:websocket-cancel ws))))))

(test websocket-buffered-amount-tracks-backpressure
  "Nice-to-have 3: WEBSOCKET-BUFFERED-AMOUNT / WS-BUFFERED-AMOUNT expose the
bytes queued in the transport, go positive under backpressure, and return 0
after cancellation."
  (with-raw-loop
    (let ((slept nil) (release (list nil)))
      (let* ((port
               (raw-ws-h1-server
                (lambda (conn head)
                  (let ((key (request-header head "sec-websocket-key")))
                    (cl-pnet:send-data
                     conn (ws-h1-handshake-bytes key))))
                (lambda (conn data buf)
                  (declare (ignore conn buf))
                  (when (and data (not slept))
                    (setf slept t)
                    ;; Block this loop's server read side so the client's
                    ;; kernel/transport queue fills.
                    (loop repeat 250
                          while (null (car release))
                          do (sleep 0.02))))))
             (opened nil) (error nil)
             (ws (balkort:websocket-connect
                  (format nil "ws://127.0.0.1:~A/ws" port)
                  :version :h1 :timeout 3 :close-timeout 0.2
                  :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                  :on-error (lambda (w e) (declare (ignore w)) (setf error e))))
             (payload (make-array 65536 :element-type '(unsigned-byte 8))))
        (is (not (null (wait-until (lambda () (or opened error)) 3))))
        (is (null error) "connect failed: ~S" error)
        (is (not (null opened)))
        (is (= 0 (balkort:websocket-buffered-amount ws)))
        (loop repeat 400
              while (zerop (balkort:websocket-buffered-amount ws))
              do (balkort:websocket-send-binary ws payload))
        (let ((buffered (balkort:websocket-buffered-amount ws)))
          (is (plusp buffered) "backpressure never produced queued bytes")
          (is (= buffered (balkort.websocket:ws-buffered-amount ws))))
        (setf (car release) t)
        (balkort:websocket-cancel ws)
        (is (= 0 (balkort:websocket-buffered-amount ws)))
        (is (= 0 (balkort.websocket:ws-buffered-amount ws)))))))

(test websocket-cancel-before-handshake
  "Nice-to-have 4: WEBSOCKET-CANCEL tears down a connection whose handshake
has not completed, for an explicit transport and for the default race, with
no ON-OPEN/ON-CLOSE/ON-ERROR callbacks."
  (with-raw-loop
    (multiple-value-bind (port accepted closed)
        (stalling-tcp-listener)
      (let ((events nil)
            (ws (balkort:websocket-connect
                 (format nil "ws://127.0.0.1:~A/ws" port)
                 :version :h1 :timeout 5
                 :on-open (lambda (w) (declare (ignore w)) (push :open events))
                 :on-close (lambda (w code reason)
                             (declare (ignore w code reason))
                             (push :close events))
                 :on-error (lambda (w e)
                             (declare (ignore w e))
                             (push :error events)))))
        (is (not (null (wait-until (lambda () (>= (funcall accepted) 1)) 2))))
        (is (not (balkort.websocket:ws-open ws)))
        (balkort:websocket-cancel ws)
        (is (balkort.websocket:ws-closed ws))
        (is (not (null (wait-until (lambda () (>= (funcall closed) 1)) 2)))
            "server never saw the cancelled connection close")
        (sleep 0.2)
        (is (null events) "callbacks after cancel: ~S" events)
        ;; Idempotent second cancel.
        (is (null (balkort:websocket-cancel ws)))))
    ;; Default race: both H2 and H1 attempts are cancelled.
    (multiple-value-bind (port accepted closed)
        (stalling-tcp-listener)
      (let ((events nil)
            (ws (balkort:websocket-connect
                 (format nil "ws://127.0.0.1:~A/ws" port)
                 :timeout 5
                 :on-open (lambda (w) (declare (ignore w)) (push :open events))
                 :on-close (lambda (w code reason)
                             (declare (ignore w code reason))
                             (push :close events))
                 :on-error (lambda (w e)
                             (declare (ignore w e))
                             (push :error events)))))
        (is (not (null (wait-until (lambda () (>= (funcall accepted) 2)) 2)))
            "default race did not open both attempts")
        (balkort:websocket-cancel ws)
        (is (balkort.websocket:ws-closed ws))
        (is (not (null (wait-until (lambda () (>= (funcall closed) 2)) 2)))
            "not all race attempts closed")
        (sleep 0.2)
        (is (null events) "race callbacks after cancel: ~S" events)))))

(test websocket-input-validation
  "Nice-to-have 5: CR/LF and other controls in :SUBPROTOCOL or :HEADERS are
rejected before any DNS lookup or connection, reporting through ON-ERROR."
  (with-raw-loop
    (multiple-value-bind (port accepted closed)
        (stalling-tcp-listener)
      (declare (ignore closed))
      (dolist (args
               (list
                (list :subprotocol
                      (format nil "chat~C~CX-Evil: 1" #\Return #\Newline))
                (list :subprotocol
                      (format nil "chat~CX-Evil: 1" #\Newline))
                (list :headers
                      (list (cons "X-Test"
                                  (format nil "ok~C~CX-Evil: 1"
                                          #\Return #\Newline))))
                (list :headers
                      (list (cons (format nil "Bad~CName" #\Return)
                                  "ok")))
                (list :headers
                      (list (cons "X-Test"
                                  (format nil "bad~Cvalue" #\Nul))))))
        (let ((errors nil) (sync nil) (ws :unset))
          (handler-case
              (setf ws (apply #'balkort:websocket-connect
                              (format nil "ws://127.0.0.1:~A/ws" port)
                              :version :h1 :timeout 1
                              :on-error (lambda (w e)
                                          (declare (ignore w))
                                          (push e errors))
                              args))
            (error (e) (setf sync e)))
          (is (null sync) "validation signalled synchronously: ~S" sync)
          (is (null ws) "invalid input returned a connection")
          (is (= 1 (length errors)) "errors ~S for ~S" errors args)
          (is (typep (first errors) 'condition))))
      (sleep 0.2)
      (is (= 0 (funcall accepted))
          "invalid input still opened a TCP connection"))))

;;; ---- HTTP/3 handshake fallback and Alt-Svc suppression ----

(test h3-handshake-timeout-fallback-suppresses-alt-svc
  "A QUIC handshake still incomplete after about a second falls back over ALPN
to HTTP/1.1, forgets the Alt-Svc entry, and ignores re-advertisements for a
few minutes. Once that suppression expires a new advertisement is learned."
  (with-raw-loop
    (let* ((quic-port (blackhole-udp-port))
           (tcp-hits 0)
           (tcp (start-tls-app
                 (lambda (env)
                   (declare (ignore env))
                   (incf tcp-hits)
                   (list 200
                         (list :content-type "text/plain"
                               :alt-svc (format nil "h3=\":~A\"" quic-port))
                         (list (format nil "tcp-~D" tcp-hits))))
                 :alpn '("http/1.1")))
           (tcp-port (tls-app-port tcp))
           (origin (balkort::%origin-key "127.0.0.1" tcp-port))
           (url (format nil "https://127.0.0.1:~A/" tcp-port)))
      (setf (cl-cht:cht-gethash origin balkort::*alt-svc*)
            (list "127.0.0.1" quic-port (+ (get-universal-time) 600)))
      (let ((body nil) (error nil) (start (get-internal-real-time)))
        (balkort:http-request
         "GET" url :version :auto :verify nil :timeout 6
         :follow-redirects nil
         :on-response (lambda (s h b &optional tr)
                        (declare (ignore s h tr))
                        (setf body b))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or body error)) 8))
        (let ((elapsed (/ (- (get-internal-real-time) start)
                          internal-time-units-per-second)))
          (is (null error) "fallback error ~A" error)
          (is (equal "tcp-1" body) "fallback body ~S" body)
          (is (>= elapsed 0.7) "fallback waited only ~,2F s" elapsed)
          (is (< elapsed 4.0) "fallback took ~,2F s" elapsed))
        (is (= 1 tcp-hits))
        (is (null (cl-cht:cht-gethash origin balkort::*alt-svc*))
            "timed-out advertisement was not forgotten")
        (is (not (null (cl-cht:cht-gethash
                        origin balkort::*alt-svc-suppressed*)))
            "timed-out advertisement was not suppressed"))
      ;; Immediate retry over TCP: the response re-advertises Alt-Svc, which
      ;; must be ignored while the origin is suppressed.
      (let ((body nil) (error nil) (start (get-internal-real-time)))
        (balkort:http-request
         "GET" url :version :auto :verify nil :timeout 4
         :follow-redirects nil
         :on-response (lambda (s h b &optional tr)
                        (declare (ignore s h tr))
                        (setf body b))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or body error)) 6))
        (is (null error) "second error ~A" error)
        (is (equal "tcp-2" body) "second body ~S" body)
        (is (= 2 tcp-hits))
        (is (< (- (get-internal-real-time) start)
               (* 0.8 internal-time-units-per-second))
            "suppressed origin tried HTTP/3 again")
        (is (null (cl-cht:cht-gethash origin balkort::*alt-svc*))))
      ;; Expiring the suppression lets a newly advertised alternative through.
      (setf (cl-cht:cht-gethash origin balkort::*alt-svc-suppressed*)
            (1- (get-universal-time)))
      (let ((body nil) (error nil))
        (balkort:http-request
         "GET" url :version :auto :verify nil :timeout 4
         :follow-redirects nil
         :on-response (lambda (s h b &optional tr)
                        (declare (ignore s h tr))
                        (setf body b))
         :on-error (lambda (e) (setf error e)))
        (is (wait-until (lambda () (or body error)) 6))
        (is (null error) "third error ~A" error)
        (is (equal "tcp-3" body) "third body ~S" body)
        (is (= 3 tcp-hits))
        (is (not (null (cl-cht:cht-gethash origin balkort::*alt-svc*)))
            "Alt-Svc was not learned again after suppression expired")))))

(test h3-direct-handshake-timeout
  "HANDSHAKE-TIMEOUT bounds only the QUIC handshake and reports
:HANDSHAKE-TIMEOUT before any request is sent."
  (with-raw-loop
    (let* ((port (blackhole-udp-port))
           (responses 0)
           (errors nil)
           (start (get-internal-real-time)))
      (balkort.http3:http3-request
       "GET" (format nil "https://127.0.0.1:~A/" port)
       :verify nil :timeout 5 :handshake-timeout 0.25
       :on-response (lambda (&rest a)
                      (declare (ignore a))
                      (incf responses))
       :on-error (lambda (e) (push e errors)))
      (is (wait-until (lambda () errors) 3))
      (let ((elapsed (/ (- (get-internal-real-time) start)
                        internal-time-units-per-second)))
        (is (>= elapsed 0.18) "handshake timeout fired early (~,2F s)" elapsed)
        (is (< elapsed 2.0) "handshake timeout fired late (~,2F s)" elapsed))
      (is (equal '(:handshake-timeout) errors))
      (sleep 0.2)
      (is (zerop responses))
      (is (equal '(:handshake-timeout) errors)))))

(test auto-cancel-during-h3-handshake
  "Cancelling an :AUTO request while its QUIC handshake is pending closes it
without callbacks and without falling back to ALPN later."
  (with-raw-loop
    (let* ((tcp-hits 0)
           (tcp (start-tls-app
                 (lambda (env)
                   (declare (ignore env))
                   (incf tcp-hits)
                   (list 200 (list :content-type "text/plain") (list "tcp")))
                 :alpn '("http/1.1")))
           (tcp-port (tls-app-port tcp))
           (quic-port (blackhole-udp-port))
           (origin (balkort::%origin-key "127.0.0.1" tcp-port))
           (calls nil)
           (handle nil))
      (setf (cl-cht:cht-gethash origin balkort::*alt-svc*)
            (list "127.0.0.1" quic-port (+ (get-universal-time) 600)))
      (cl-pnet:call-on-loop
       (lambda ()
         (setf handle
               (balkort:http-request
                "GET" (format nil "https://127.0.0.1:~A/" tcp-port)
                :version :auto :verify nil :timeout 6
                :follow-redirects nil
                :on-response (lambda (&rest a)
                               (declare (ignore a))
                               (push :response calls))
                :on-error (lambda (e) (push (list :error e) calls))))))
      (is (wait-until (lambda () handle) 2))
      (sleep 0.15)
      (cl-pnet:call-on-loop (lambda () (balkort:cancel-request handle)))
      (sleep 1.3)
      (is (null calls) "callbacks after cancel: ~S" calls)
      (is (zerop tcp-hits) "cancelled H3 handshake fell back to TCP"))))

;;; ---- HTTP/2 connection sharing, capacity, isolation and upload fairness ----

(defun h2-recording-scenario (state &key max-concurrent delay)
  "Raw HTTP/2 server recording connection count, request streams, DATA frames,
RST_STREAM frames and ordered header/response events in STATE's plist.
With MAX-CONCURRENT advertise SETTINGS_MAX_CONCURRENT_STREAMS; DELAY seconds
before each response."
  (let ((accs (make-hash-table :test 'eq)))
    (labels ((record (key value)
               (push value (getf (car state) key)))
             (respond (srv conn sid)
               (record :responses sid)
               (record :events (list :respond sid))
               (send-h2-response srv conn sid "ok"))
             (on-frames (srv conn frames)
               (dolist (f frames)
                 (let ((sid (getf f :stream-id))
                       (ft (getf f :type)))
                   (cond
                     ((= ft balkort.h2:+frame-headers+)
                      (record :headers sid)
                      (record :events (list :headers sid))
                      (let ((s srv) (c conn) (id sid) (d delay))
                        (if (and d (plusp d))
                            (cl-pnet:timer-start
                             d 0
                             (lambda ()
                               (unless (member id (getf (car state) :cancelled))
                                 (respond s c id))))
                            (respond s c id))))
                     ((= ft balkort.h2:+frame-data+)
                      (record :data (list sid (length (getf f :payload))
                                          (getf f :flags))))
                     ((= ft balkort.h2:+frame-rst-stream+)
                      (let ((code (frame-u32 (getf f :payload))))
                        (record :resets (list sid code))
                        (record :cancelled sid)
                        (record :events (list :reset sid code))))))))
             (settings-payload ()
               (if max-concurrent
                   (let ((v (make-array 6 :element-type '(unsigned-byte 8))))
                     (setf (aref v 0) 0 (aref v 1) 3
                           (aref v 2) 0 (aref v 3) 0
                           (aref v 4) 0 (aref v 5) max-concurrent)
                     v)
                   #()))
             (scenario (srv conn plain)
               (let ((acc (gethash conn accs)))
                 (unless acc
                   (setf acc (make-h2-accumulator #'on-frames)
                         (gethash conn accs) acc)
                   (record :conns conn)
                   (send-h2-frame
                    srv conn
                    (balkort.h2:make-frame
                     balkort.h2:+frame-settings+ 0 (settings-payload) 0)))
                 (funcall acc srv conn plain))))
      (raw-h2-server #'scenario))))

(defun h2-upload-scenario (state)
  "Raw HTTP/2 server for the shared-upload test. Answers WINDOW_UPDATE for
every DATA frame (connection and stream), records DATA frame shapes, and
responds 200 when each stream's END_STREAM arrives."
  (let ((accs (make-hash-table :test 'eq)))
    (labels ((record (key value)
               (push value (getf (car state) key)))
             (on-frames (srv conn frames)
               (dolist (f frames)
                 (let ((sid (getf f :stream-id))
                       (ft (getf f :type))
                       (flags (getf f :flags))
                       (payload (getf f :payload)))
                   (cond
                     ((= ft balkort.h2:+frame-headers+)
                      (record :headers sid))
                     ((= ft balkort.h2:+frame-data+)
                      (let ((n (length payload)))
                        (record :data (list sid n flags))
                        (when (plusp n)
                          (send-h2-frame
                           srv conn
                           (balkort.h2:make-frame
                            balkort.h2:+frame-window-update+ 0
                            (balkort.h2:encode-window-update n) 0))
                          (send-h2-frame
                           srv conn
                           (balkort.h2:make-frame
                            balkort.h2:+frame-window-update+ sid
                            (balkort.h2:encode-window-update n) 0)))
                        (when (logtest flags balkort.h2:+flag-end-stream+)
                          (record :ended sid)
                          (unless (member sid (getf (car state) :responded))
                            (record :responded sid)
                            (send-h2-response srv conn sid "ok")))))))))
             (scenario (srv conn plain)
               (let ((acc (gethash conn accs)))
                 (unless acc
                   (setf acc (make-h2-accumulator #'on-frames)
                         (gethash conn accs) acc)
                   (record :conns conn)
                   (send-h2-frame
                    srv conn
                    (balkort.h2:make-frame
                     balkort.h2:+frame-settings+ 0 #() 0)))
                 (funcall acc srv conn plain))))
      (raw-h2-server #'scenario))))

(test h2-concurrent-requests-share-one-connection
  "Two concurrent :2 requests to the same origin use one connection and run
on streams 1 and 3 instead of opening a connection each."
  (with-raw-loop
    (let* ((state (list (list :conns nil :headers nil :data nil
                              :resets nil :events nil :responses nil
                              :cancelled nil)))
           (port (h2-recording-scenario state :delay 0.08))
           (url (format nil "https://127.0.0.1:~A/" port))
           (results (make-array 2 :initial-element nil)))
      (dotimes (i 2)
        (let ((idx i))
          (cl-pnet:call-on-loop
           (lambda ()
             (balkort:http-request
              "GET" url :version :2 :verify nil :timeout 5
              :follow-redirects nil
              :on-response (lambda (s h b &optional tr)
                             (declare (ignore h tr))
                             (setf (aref results idx) (list s b)))
              :on-error (lambda (e)
                          (setf (aref results idx) (list :error e))))))))
      (is (wait-until (lambda () (every #'identity results)) 8))
      (is (equal '((200 "ok") (200 "ok")) (coerce results 'list)))
      (is (= 1 (length (getf (car state) :conns)))
          "opened ~D connections" (length (getf (car state) :conns)))
      (is (equal '(1 3) (sort (copy-list (getf (car state) :headers)) #'<))))))

(test auto-cold-concurrent-requests-share-one-connection
  "Two concurrent cold :AUTO requests coordinate their TLS/ALPN connection
and then share the HTTP/2 connection instead of opening one each."
  (with-raw-loop
    (let* ((state (list (list :conns nil :headers nil :data nil
                              :resets nil :events nil :responses nil
                              :cancelled nil)))
           (port (h2-recording-scenario state :delay 0.08))
           (url (format nil "https://127.0.0.1:~A/" port))
           (results (make-array 2 :initial-element nil)))
      (dotimes (i 2)
        (let ((idx i))
          (cl-pnet:call-on-loop
           (lambda ()
             (balkort:http-request
              "GET" url :version :auto :verify nil :timeout 5
              :follow-redirects nil
              :on-response (lambda (s h b &optional tr)
                             (declare (ignore h tr))
                             (setf (aref results idx) (list s b)))
              :on-error (lambda (e)
                          (setf (aref results idx) (list :error e))))))))
      (is (wait-until (lambda () (every #'identity results)) 8))
      (is (equal '((200 "ok") (200 "ok")) (coerce results 'list)))
      (is (= 1 (length (getf (car state) :conns)))
          "opened ~D connections" (length (getf (car state) :conns)))
      (is (equal '(1 3) (sort (copy-list (getf (car state) :headers)) #'<))))))

(test auto-warm-concurrent-requests-share-one-connection
  "After :AUTO has negotiated h2, concurrent requests reuse the pooled
connection on streams 3 and 5 rather than opening another connection."
  (with-raw-loop
    (let* ((state (list (list :conns nil :headers nil :data nil
                              :resets nil :events nil :responses nil
                              :cancelled nil)))
           (port (h2-recording-scenario state :delay 0.05))
           (url (format nil "https://127.0.0.1:~A/" port))
           (results (make-array 2 :initial-element nil)))
      (let ((first nil) (error nil))
        (cl-pnet:call-on-loop
         (lambda ()
           (balkort:http-request
            "GET" url :version :auto :verify nil :timeout 5
            :follow-redirects nil
            :on-response (lambda (s h b &optional tr)
                           (declare (ignore s h tr))
                           (setf first b))
            :on-error (lambda (e) (setf error e)))))
        (is (wait-until (lambda () (or first error)) 6))
        (is (null error) "warmup error ~A" error)
        (is (equal "ok" first)))
      (dotimes (i 2)
        (let ((idx i))
          (cl-pnet:call-on-loop
           (lambda ()
             (balkort:http-request
              "GET" url :version :auto :verify nil :timeout 5
              :follow-redirects nil
              :on-response (lambda (s h b &optional tr)
                             (declare (ignore h tr))
                             (setf (aref results idx) (list s b)))
              :on-error (lambda (e)
                          (setf (aref results idx) (list :error e))))))))
      (is (wait-until (lambda () (every #'identity results)) 8))
      (is (equal '((200 "ok") (200 "ok")) (coerce results 'list)))
      (is (= 1 (length (getf (car state) :conns)))
          "opened ~D connections" (length (getf (car state) :conns)))
      (is (equal '(1 3 5)
                 (sort (copy-list (getf (car state) :headers)) #'<))))))

(test auto-cold-shared-connect-cancel-isolation
  "Cancelling a cold :AUTO request queued behind another request's shared
connection removes only the waiter; the first request completes alone."
  (with-raw-loop
    (let* ((state (list (list :conns nil :headers nil :data nil
                              :resets nil :events nil :responses nil
                              :cancelled nil)))
           (port (h2-recording-scenario state :delay 0.08))
           (url (format nil "https://127.0.0.1:~A/" port))
           (result1 nil)
           (calls2 nil)
           (handle2 nil))
      (cl-pnet:call-on-loop
       (lambda ()
         (balkort:http-request
          "GET" url :version :auto :verify nil :timeout 5
          :follow-redirects nil
          :on-response (lambda (s h b &optional tr)
                         (declare (ignore h tr))
                         (setf result1 (list s b)))
          :on-error (lambda (e) (setf result1 (list :error e))))))
      (cl-pnet:call-on-loop
       (lambda ()
         (setf handle2
               (balkort:http-request
                "GET" url :version :auto :verify nil :timeout 5
                :follow-redirects nil
                :on-response (lambda (&rest a)
                               (declare (ignore a))
                               (push :response calls2))
                :on-error (lambda (e) (push (list :error e) calls2))))))
      (cl-pnet:call-on-loop
       (lambda ()
         (when handle2
           (balkort:cancel-request handle2))))
      (is (wait-until (lambda () result1) 8))
      (is (not (null handle2)))
      (is (equal '(200 "ok") result1))
      (sleep 0.2)
      (is (null calls2) "cancelled waiter callbacks ran: ~S" calls2)
      (is (= 1 (length (getf (car state) :conns))))
      (is (equal '(1) (getf (car state) :headers))
          "a cancelled waiter sent a request: ~S"
          (getf (car state) :headers)))))

(test h2-concurrent-requests-respect-max-streams
  "On a shared connection, requests past SETTINGS_MAX_CONCURRENT_STREAMS are
queued and sent after an earlier stream finishes, still on the same
connection."
  (with-raw-loop
    (let* ((state (list (list :conns nil :headers nil :data nil
                              :resets nil :events nil :responses nil
                              :cancelled nil)))
           (port (h2-recording-scenario state :max-concurrent 1 :delay 0.15))
           (url (format nil "https://127.0.0.1:~A/" port))
           (results (make-array 2 :initial-element nil)))
      (dotimes (i 2)
        (let ((idx i))
          (cl-pnet:call-on-loop
           (lambda ()
             (balkort:http-request
              "GET" url :version :2 :verify nil :timeout 5
              :follow-redirects nil
              :on-response (lambda (s h b &optional tr)
                             (declare (ignore h tr))
                             (setf (aref results idx) (list s b)))
              :on-error (lambda (e)
                          (setf (aref results idx) (list :error e))))))))
      (is (wait-until (lambda () (every #'identity results)) 8))
      (is (equal '((200 "ok") (200 "ok")) (coerce results 'list)))
      (is (= 1 (length (getf (car state) :conns))))
      (is (equal '(1 3) (sort (copy-list (getf (car state) :headers)) #'<)))
      (is (equal '((:headers 1) (:respond 1) (:headers 3) (:respond 3))
                 (reverse (getf (car state) :events)))
          "stream 3 was not queued past max concurrent streams: ~S"
          (reverse (getf (car state) :events))))))

(test h2-shared-cancel-isolation
  "Cancelling one request on a shared HTTP/2 connection resets only its stream;
the other request finishes on the same connection."
  (with-raw-loop
    (let* ((state (list (list :conns nil :headers nil :data nil
                              :resets nil :events nil :responses nil
                              :cancelled nil)))
           (port (h2-recording-scenario state :delay 0.35))
           (url (format nil "https://127.0.0.1:~A/" port))
           (handle1 nil)
           (result2 nil)
           (calls1 nil))
      (cl-pnet:call-on-loop
       (lambda ()
         (setf handle1
               (balkort:http-request
                "GET" url :version :2 :verify nil :timeout 5
                :follow-redirects nil
                :on-response (lambda (&rest a)
                               (declare (ignore a))
                               (push :response calls1))
                :on-error (lambda (e) (push (list :error e) calls1))))))
      (cl-pnet:call-on-loop
       (lambda ()
         (balkort:http-request
          "GET" url :version :2 :verify nil :timeout 5
          :follow-redirects nil
          :on-response (lambda (s h b &optional tr)
                         (declare (ignore h tr))
                         (setf result2 (list s b)))
          :on-error (lambda (e) (setf result2 (list :error e))))))
      (is (wait-until
           (lambda ()
             (= 2 (length (getf (car state) :headers))))
           5))
      (cl-pnet:call-on-loop (lambda () (balkort:cancel-request handle1)))
      (is (wait-until (lambda () result2) 6))
      (is (equal '(200 "ok") result2))
      (is (null calls1) "cancelled callbacks ran: ~S" calls1)
      (is (= 1 (length (getf (car state) :conns))))
      (is (member '(1 8) (getf (car state) :resets) :test #'equal)
          "resets ~S" (getf (car state) :resets)))))

(test h2-shared-timeout-isolation
  "A per-request HTTP/2 timeout on a shared connection resets only that
request's stream; another request on the same connection completes."
  (with-raw-loop
    (let* ((state (list (list :conns nil :headers nil :data nil
                              :resets nil :events nil :responses nil
                              :cancelled nil)))
           (port (h2-recording-scenario state :delay 0.8))
           (url (format nil "https://127.0.0.1:~A/" port))
           (result1 nil)
           (result2 nil))
      (cl-pnet:call-on-loop
       (lambda ()
         (balkort:http-request
          "GET" url :version :2 :verify nil :timeout 0.4
          :follow-redirects nil
          :on-response (lambda (&rest a)
                         (declare (ignore a))
                         (setf result1 :response))
          :on-error (lambda (e)
                      (setf result1 (list :error (princ-to-string e)))))))
      (cl-pnet:call-on-loop
       (lambda ()
         (balkort:http-request
          "GET" url :version :2 :verify nil :timeout 3
          :follow-redirects nil
          :on-response (lambda (s h b &optional tr)
                         (declare (ignore h tr))
                         (setf result2 (list s b)))
          :on-error (lambda (e) (setf result2 (list :error e))))))
      (is (wait-until (lambda () (= 2 (length (getf (car state) :headers)))) 5))
      (is (wait-until (lambda () (and result1 result2)) 6))
      (is (consp result1))
      (is (eq :error (first result1)))
      (is (search "timeout" (string-downcase (second result1))))
      (is (equal '(200 "ok") result2))
      (is (= 1 (length (getf (car state) :conns))))
      (is (member '(1 8) (getf (car state) :resets) :test #'equal)
          "resets ~S" (getf (car state) :resets)))))

(test h2-shared-goaway-retries-and-next-connection-is-reused
  "GOAWAY(last=0) on a shared connection retries both in-flight streams on a
fresh connection; the retried connection is then reused by the next request."
  (with-raw-loop
    (let* ((state (list (list :conns nil :headers nil :events nil
                              :first-conn nil :goaway-sent nil)))
           (accs (make-hash-table :test 'eq))
           (on-frames
             (lambda (srv conn frames)
               (dolist (f frames)
                 (when (= (getf f :type) balkort.h2:+frame-headers+)
                   (let ((sid (getf f :stream-id)))
                     (push sid (getf (car state) :headers))
                     (cond
                       ((and (eq conn (getf (car state) :first-conn))
                             (not (getf (car state) :goaway-sent))
                             (= 2 (length (getf (car state) :headers))))
                        (setf (getf (car state) :goaway-sent) t)
                        (send-h2-frame
                         srv conn
                         (balkort.h2:make-frame
                          balkort.h2:+frame-goaway+ 0
                          (balkort.h2:encode-goaway 0 0))))
                       ((not (eq conn (getf (car state) :first-conn)))
                        (send-h2-response srv conn sid "ok"))))))))
           (port
             (raw-h2-server
              (lambda (srv conn plain)
                (let ((acc (gethash conn accs)))
                  (unless acc
                    (setf acc (make-h2-accumulator on-frames)
                          (gethash conn accs) acc)
                    (when (null (getf (car state) :first-conn))
                      (setf (getf (car state) :first-conn) conn))
                    (push conn (getf (car state) :conns))
                    (send-h2-frame
                     srv conn
                     (balkort.h2:make-frame
                      balkort.h2:+frame-settings+ 0 #() 0)))
                  (funcall acc srv conn plain)))))
           (url (format nil "https://127.0.0.1:~A/" port))
           (results (make-array 2 :initial-element nil)))
      (dotimes (i 2)
        (let ((idx i))
          (cl-pnet:call-on-loop
           (lambda ()
             (balkort:http-request
              "GET" url :version :2 :verify nil :timeout 5
              :follow-redirects nil
              :on-response (lambda (s h b &optional tr)
                             (declare (ignore s h tr))
                             (setf (aref results idx) b))
              :on-error (lambda (e)
                          (setf (aref results idx)
                                (list :error (princ-to-string e)))))))))
      (is (wait-until (lambda () (every #'identity results)) 5))
      (is (equal '("ok" "ok") (coerce results 'list))
          "results ~S" results)
      (is (= 2 (length (getf (car state) :conns)))
          "conns after retry ~D" (length (getf (car state) :conns)))
      (let ((body nil) (error nil))
        (cl-pnet:call-on-loop
         (lambda ()
           (balkort:http-request
            "GET" url :version :2 :verify nil :timeout 4
            :follow-redirects nil
            :on-response (lambda (s h b &optional tr)
                           (declare (ignore s h tr))
                           (setf body b))
            :on-error (lambda (e) (setf error e)))))
        (is (wait-until (lambda () (or body error)) 6))
        (is (null error) "post-GOAWAY error ~A" error)
        (is (equal "ok" body))
        (is (= 2 (length (getf (car state) :conns)))
            "conns after retry ~D" (length (getf (car state) :conns)))))))

(test h2-goaway-keeps-processed-streams-and-retries-higher
  "A GOAWAY naming last stream 11 while streams 1..19 are open lets streams
1..11 finish on the old connection and resends 13..19 on a new connection.
All ten requests are answered over two connections."
  (with-raw-loop
    (let* ((conns nil)
           (first-conn nil)
           (accs (make-hash-table :test 'eq))
           (headers-by-conn (make-hash-table :test 'eq))
           (goaway-sent nil)
           (results (make-array 10 :initial-element nil))
           (port nil))
      (setf port
            (raw-h2-server
             (lambda (srv conn plain)
               (let ((acc (gethash conn accs)))
                 (unless acc
                   (setf acc
                         (make-h2-accumulator
                          (lambda (srv conn frames)
                            (dolist (f frames)
                              (when (= (getf f :type) balkort.h2:+frame-headers+)
                                (let ((sid (getf f :stream-id)))
                                  (push sid (gethash conn headers-by-conn))
                                  (cond
                                    ((not (eq conn first-conn))
                                     (send-h2-response srv conn sid "ok"))
                                    ((and (not goaway-sent)
                                          (= 10 (length (gethash conn headers-by-conn))))
                                     ;; All ten streams are open.  The server
                                     ;; processed only up to 11; answer those
                                     ;; while the connection remains open for
                                     ;; them, and ignore the higher streams.
                                     (setf goaway-sent t)
                                     (send-h2-frame
                                      srv conn
                                      (balkort.h2:make-frame
                                       balkort.h2:+frame-goaway+ 0
                                       (balkort.h2:encode-goaway 11 0)))
                                     (dolist (answered
                                              (sort (copy-list
                                                     (gethash conn headers-by-conn))
                                                    #'<))
                                       (when (<= answered 11)
                                         (let ((s srv) (c conn) (id answered))
                                           (cl-pnet:timer-start
                                            0.05 0
                                            (lambda ()
                                              (send-h2-response s c id "ok")))))))
                                    (t nil)))))))
                         (gethash conn accs) acc)
                   (unless first-conn (setf first-conn conn))
                   (push conn conns)
                   (send-h2-frame srv conn
                                  (balkort.h2:make-frame
                                   balkort.h2:+frame-settings+ 0 #() 0)))
                 (funcall acc srv conn plain)))))
      (let ((url (format nil "https://127.0.0.1:~A/" port)))
        (dotimes (i 10)
          (let ((idx i))
            (cl-pnet:call-on-loop
             (lambda ()
               (balkort:http-request
                "GET" url :version :2 :verify nil :timeout 5
                :follow-redirects nil
                :on-response (lambda (s h b &optional tr)
                               (declare (ignore h tr))
                               (setf (aref results idx)
                                     (if (eql s 200) b (list :status s))))
                :on-error (lambda (e)
                            (setf (aref results idx)
                                  (list :error (princ-to-string e)))))))))
        (is (wait-until (lambda () (every #'identity results)) 7)
            "results ~S" results)
        (is (equal (make-list 10 :initial-element "ok")
                   (coerce results 'list)))
        (is (= 2 (length conns)) "conns ~S" (length conns))
        (is (equal '(1 3 5 7 9 11 13 15 17 19)
                   (sort (copy-list (gethash first-conn headers-by-conn)) #'<))
            "first connection headers")
        (is (equal '(1 3 5 7)
                   (sort (copy-list
                          (gethash (car (remove first-conn conns))
                                   headers-by-conn))
                         #'<))
            "retried headers ~S"
            (gethash (car (remove first-conn conns)) headers-by-conn))))))

(test h2-goaway-error-reports-only-unanswered-streams
  "GOAWAY with a non-NO_ERROR code keeps the same retry rule: an answered
processed stream completes, an unanswered processed stream gets the GOAWAY
error when the connection closes, and a higher stream is retried."
  (with-raw-loop
    (let* ((conns nil)
           (first-conn nil)
           (accs (make-hash-table :test 'eq))
           (headers-by-conn (make-hash-table :test 'eq))
           (goaway-sent nil)
           (results (make-array 3 :initial-element nil))
           (port nil))
      (setf port
            (raw-h2-server
             (lambda (srv conn plain)
               (let ((acc (gethash conn accs)))
                 (unless acc
                   (setf acc
                         (make-h2-accumulator
                          (lambda (srv conn frames)
                            (dolist (f frames)
                              (when (= (getf f :type) balkort.h2:+frame-headers+)
                                (let ((sid (getf f :stream-id)))
                                  (push sid (gethash conn headers-by-conn))
                                  (if (not (eq conn first-conn))
                                      (send-h2-response srv conn sid "ok")
                                      (when (and (not goaway-sent)
                                                 (= 3 (length
                                                       (gethash conn headers-by-conn))))
                                        (setf goaway-sent t)
                                        (send-h2-frame
                                         srv conn
                                         (balkort.h2:make-frame
                                          balkort.h2:+frame-goaway+ 0
                                          (balkort.h2:encode-goaway 3 1)))
                                        ;; Stream 1 is answered; stream 3
                                        ;; stays unanswered.  The connection
                                        ;; then drops.
                                        (send-h2-response srv conn 1 "ok")
                                        (let ((s srv) (c conn))
                                          (cl-pnet:timer-start
                                           0.1 0
                                           (lambda ()
                                             (cl-pnet-tls-server:tls-server-drop-connection
                                              s c "goaway test")))))))))))
                         (gethash conn accs) acc)
                   (unless first-conn (setf first-conn conn))
                   (push conn conns)
                   (send-h2-frame srv conn
                                  (balkort.h2:make-frame
                                   balkort.h2:+frame-settings+ 0 #() 0)))
                 (funcall acc srv conn plain)))))
      (let ((url (format nil "https://127.0.0.1:~A/" port)))
        (dotimes (i 3)
          (let ((idx i))
            (cl-pnet:call-on-loop
             (lambda ()
               (balkort:http-request
                "GET" url :version :2 :verify nil :timeout 5
                :follow-redirects nil
                :on-response (lambda (s h b &optional tr)
                               (declare (ignore h tr))
                               (setf (aref results idx)
                                     (list :response s b)))
                :on-error (lambda (e)
                            (setf (aref results idx)
                                  (list :error (princ-to-string e)))))))))
        (is (wait-until (lambda () (every #'identity results)) 7)
            "results ~S" results)
        (is (equal '(:response 200 "ok") (aref results 0)))
        (is (and (consp (aref results 1))
                 (eq :error (first (aref results 1)))
                 (search "GOAWAY" (second (aref results 1)))
                 (search "PROTOCOL_ERROR" (second (aref results 1))))
            "unanswered stream result ~S" (aref results 1))
        (is (equal '(:response 200 "ok") (aref results 2)))
        (is (= 2 (length conns)) "conns ~S" (length conns))
        (is (equal '(1 3 5)
                   (sort (copy-list (gethash first-conn headers-by-conn)) #'<)))
        (is (equal '(1)
                   (gethash (car (remove first-conn conns)) headers-by-conn))
            "retried stream on new connection")))))

(test h2-shared-upload-flushing-is-fair
  "Two large uploads sharing one HTTP/2 connection alternate DATA frames
once both are attached, so neither upload can starve the other."
  (with-raw-loop
    (let* ((state (list (list :conns nil :headers nil :data nil
                              :ended nil :responded nil)))
           (port (h2-upload-scenario state))
           (url (format nil "https://127.0.0.1:~A/upload" port))
           (body (make-string 100000 :initial-element #\a))
           (results (make-array 2 :initial-element nil)))
      (dotimes (i 2)
        (let ((idx i))
          (cl-pnet:call-on-loop
           (lambda ()
             (balkort:http-request
              "POST" url :version :2 :verify nil :timeout 5
              :follow-redirects nil :body body
              :on-response (lambda (s h b &optional tr)
                             (declare (ignore h tr))
                             (setf (aref results idx) (list s b)))
              :on-error (lambda (e)
                          (setf (aref results idx) (list :error e))))))))
      (is (wait-until (lambda () (every #'identity results)) 8))
      (is (equal '((200 "ok") (200 "ok")) (coerce results 'list)))
      (is (= 1 (length (getf (car state) :conns))))
      (let* ((frames (reverse (getf (car state) :data)))
             (sids (mapcar #'first frames))
             (sent (make-hash-table))
             (done-at nil))
        (is (>= (length frames) 10) "frames ~S" frames)
        ;; The first request alone used the connection's initial send window
        ;; before the second one attached. Afterwards neither upload may take
        ;; two DATA frames while the other still has bytes to send.
        (loop for (sid len) in frames
              for i from 0
              do (incf (gethash sid sent 0) len)
              when (>= (gethash sid sent 0) (length body))
                do (setf done-at i) (return))
        (is (not (null done-at)) "no upload completed in ~S" frames)
        (let* ((first1 (position 1 sids))
               (first3 (position 3 sids)))
          (is (not (null first1)))
          (is (not (null first3)))
          ;; Ignore the head start before both uploads shared the connection.
          (let ((prefix (subseq sids (max first1 first3) (1+ done-at))))
            (is (not (loop for (a b) on prefix while b thereis (= a b)))
                "DATA frames were not shared fairly: ~S" prefix)))
        (is (= (reduce #'+ (mapcar #'second frames) :initial-value 0)
               (* 2 (length body))))
        (is (= 2 (length (getf (car state) :ended))))))))

;;; ---- HTTP/3 connection sharing, capacity, isolation and upload fairness ----

(defmacro with-h3-pool-loop (&body body)
  "Run BODY with a fresh event loop and an empty HTTP/3 client pool."
  `(with-raw-loop
     ;; Previous tests leave QUIC client connections in the global maintenance
     ;; list; do not carry their hooks/timers into this loop.
     (cl-cht:cht-clrhash balkort.http3::*h3-pools*)
     (setf cl-pnet-quic::*quic-initial-max-streams-bidi* 100
           cl-pnet-quic::*quic-initial-max-streams-uni* 100
           cl-pnet-quic::*quic-extra-maintenance-conns* nil)
     (when cl-pnet-quic::*quic-maintenance-timer*
       (ignore-errors
         (cl-pnet:timer-stop cl-pnet-quic::*quic-maintenance-timer*))
       (setf cl-pnet-quic::*quic-maintenance-timer* nil))
     ,@body))

(defun h3-pool-conn-count (state)
  "Number of distinct QUIC connections seen by H3-POOL-RECORDING-APP."
  (let ((seen nil))
    (dolist (entry (getf (car state) :by-conn))
      (pushnew (car entry) seen :test #'eq))
    (length seen)))

(defun h3-send-async-response (h3 sid status headers body)
  "Send a complete H3 response from a timer or async application callback."
  (cl-pnet-http3:h3-send-headers h3 sid status headers)
  (cl-pnet-http3:h3-send-body-final h3 sid body))

(defun h3-pool-recording-app (state &key (delay 0.05))
  "Recording H3 app: notes (:headers SID PATH BODY-LEN) and (:respond SID)
in STATE, then answers on SID after DELAY seconds with \"h3-SID\"."
  (lambda (env)
    (let* ((h3 (getf env :h3-conn))
           (sid (getf env :h3-stream-id))
           (path (or (getf env :path-info) "/"))
           (body (or (getf env :body) "")))
      (push (list :headers sid path (length body))
            (getf (car state) :events))
      (push (cons (cl-pnet-http3:h3-connection-quic-conn h3) sid)
            (getf (car state) :by-conn))
      (let ((h3 h3) (sid sid))
        (cl-pnet:timer-start
         (or delay 0) 0
         (lambda ()
           (push (list :respond sid) (getf (car state) :events))
           (ignore-errors
             (h3-send-async-response
              h3 sid 200 '(("content-type" . "text/plain"))
              (format nil "h3-~A" sid))))))
      :async)))

(test h3-concurrent-requests-share-one-connection
  "Two concurrent :3 requests to one origin use one QUIC connection and
client bidi streams 0 and 4 instead of opening a connection each."
  (with-h3-pool-loop
    (let* ((state (list (list :events nil :by-conn nil)))
           (sock nil)
           (port nil))
      (multiple-value-setq (sock port)
        (start-quic-server :address "127.0.0.1" :port 0
                           :cert-path (cert "server-cert.pem")
                           :key-path (cert "server-key.pem")
                           :app (h3-pool-recording-app state :delay 0.08)))
      (unwind-protect
           (let ((url (format nil "https://127.0.0.1:~A/" port))
                 (results (make-array 2 :initial-element nil)))
             (dotimes (i 2)
               (let ((idx i))
                 (cl-pnet:call-on-loop
                  (lambda ()
                    (balkort:http-request
                     "GET" url :version :3 :verify nil :timeout 6
                     :follow-redirects nil
                     :on-response (lambda (s h b &optional tr)
                                    (declare (ignore h tr))
                                    (setf (aref results idx) (list s b)))
                     :on-error (lambda (e)
                                 (setf (aref results idx) (list :error e))))))))
             (is (wait-until (lambda () (every #'identity results)) 8)
                 "results ~S" results)
             (is (equal '((200 "h3-0") (200 "h3-4")) (coerce results 'list))
                 "results ~S" results)
             (is (= 1 (h3-pool-conn-count state))
                 "opened ~D connections" (h3-pool-conn-count state))
             (let ((ids nil))
               (dolist (e (getf (car state) :events))
                 (when (and (eq (first e) :headers) (second e))
                   (push (second e) ids)))
               (is (equal '(0 4) (sort ids #'<)))))
        (ignore-errors (stop-quic-server sock))))))

(test h3-concurrent-requests-respect-max-streams
  "With a server MAX_STREAMS of 1 the second request waits for the first
stream to finish, then goes out on stream 4 of the same connection without
consuming a stream ID early."
  (with-h3-pool-loop
    (let* ((state (list (list :events nil :by-conn nil)))
           (sock nil)
           (port nil))
      (multiple-value-setq (sock port)
        (start-quic-server :address "127.0.0.1" :port 0
                           :max-streams 1
                           :cert-path (cert "server-cert.pem")
                           :key-path (cert "server-key.pem")
                           :app (h3-pool-recording-app state :delay 0.15)))
      (unwind-protect
           (let ((url (format nil "https://127.0.0.1:~A/" port))
                 (results (make-array 2 :initial-element nil))
                 (sent nil))
             (dotimes (i 2)
               (let ((idx i))
                 (cl-pnet:call-on-loop
                  (lambda ()
                    (balkort.http3:http3-request
                     "GET" url :verify nil :timeout 6
                     :follow-redirects nil
                     :on-request-sent (lambda (sid) (push sid sent))
                     :on-response (lambda (s h b &optional tr)
                                    (declare (ignore h tr))
                                    (setf (aref results idx) (list s b)))
                     :on-error (lambda (e)
                                 (setf (aref results idx) (list :error e))))))))
             (is (wait-until (lambda () (every #'identity results)) 8)
                 "results ~S" results)
             (is (equal '((200 "h3-0") (200 "h3-4")) (coerce results 'list)))
             (is (= 1 (h3-pool-conn-count state)))
             (is (equal '(0 4) (reverse sent))
                 "sent stream IDs ~S" (reverse sent))
             (let ((events (mapcar (lambda (e) (subseq e 0 2))
                                   (reverse (getf (car state) :events)))))
               (is (equal '((:headers 0) (:respond 0)
                            (:headers 4) (:respond 4))
                          events)
                   "queue events ~S" events))))
        (ignore-errors (stop-quic-server sock)))))

(test h3-shared-cancel-isolation
  "Cancelling one request on a shared HTTP/3 connection stops only its stream;
the other request finishes on the same QUIC connection."
  (with-h3-pool-loop
    (let* ((state (list (list :events nil :by-conn nil)))
           (sock nil)
           (port nil))
      (multiple-value-setq (sock port)
        (start-quic-server :address "127.0.0.1" :port 0
                           :cert-path (cert "server-cert.pem")
                           :key-path (cert "server-key.pem")
                           :app (h3-pool-recording-app state :delay 2.0)))
      (unwind-protect
           (let ((url (format nil "https://127.0.0.1:~A/" port))
                 (handle1 nil)
                 (result2 nil)
                 (calls1 nil))
             (cl-pnet:call-on-loop
              (lambda ()
                (setf handle1
                      (balkort:http-request
                       "GET" url :version :3 :verify nil :timeout 6
                       :follow-redirects nil
                       :on-response (lambda (&rest a)
                                      (declare (ignore a))
                                      (push :response calls1))
                       :on-error (lambda (e) (push (list :error e) calls1))))))
             (cl-pnet:call-on-loop
              (lambda ()
                (balkort:http-request
                 "GET" url :version :3 :verify nil :timeout 6
                 :follow-redirects nil
                 :on-response (lambda (s h b &optional tr)
                                (declare (ignore h tr))
                                (setf result2 (list s b)))
                 :on-error (lambda (e) (setf result2 (list :error e))))))
             (is (wait-until (lambda () (= 2 (count :headers
                                                   (getf (car state) :events)
                                                   :key #'first)))
                             5))
             (cl-pnet:call-on-loop (lambda () (balkort:cancel-request handle1)))
             (is (wait-until (lambda () result2) 6))
             (is (equal '(200 "h3-4") result2))
             (is (null calls1) "cancelled callbacks ran: ~S" (reverse calls1))
             (is (= 1 (h3-pool-conn-count state))))
        (ignore-errors (stop-quic-server sock))))))

(test h3-shared-timeout-isolation
  "A short timeout on one shared HTTP/3 request fails only that request;
another request on the same QUIC connection completes."
  (with-h3-pool-loop
    (let* ((state (list (list :events nil :by-conn nil)))
           (sock nil)
           (port nil))
      (multiple-value-setq (sock port)
        (start-quic-server :address "127.0.0.1" :port 0
                           :cert-path (cert "server-cert.pem")
                           :key-path (cert "server-key.pem")
                           :app (h3-pool-recording-app state :delay 0.6)))
      (unwind-protect
           (let ((url (format nil "https://127.0.0.1:~A/" port))
                 (result1 nil)
                 (result2 nil))
             (cl-pnet:call-on-loop
              (lambda ()
                (balkort:http-request
                 "GET" url :version :3 :verify nil :timeout 0.2
                 :follow-redirects nil
                 :on-response (lambda (&rest a)
                                (declare (ignore a))
                                (setf result1 :response))
                 :on-error (lambda (e) (setf result1 (list :error e))))))
             (cl-pnet:call-on-loop
              (lambda ()
                (balkort:http-request
                 "GET" url :version :3 :verify nil :timeout 4
                 :follow-redirects nil
                 :on-response (lambda (s h b &optional tr)
                                (declare (ignore h tr))
                                (setf result2 (list s b)))
                 :on-error (lambda (e) (setf result2 (list :error e))))))
             (is (wait-until (lambda () (and result1 result2)) 6)
                 "results ~S / ~S" result1 result2)
             (is (eq :timeout (second result1)) "result1 ~S" result1)
             ;; The short timeout may fire before the first request reaches a
             ;; stream on a slow Lisp, so the surviving request's stream ID
             ;; depends on scheduling.  It must still answer 200 on a stream
             ;; the server actually saw on the one shared connection.
             (is (equal (first result2) 200) "result2 ~S" result2)
             (is (member (second result2)
                         (loop for ev in (getf (first state) :events)
                               when (eq (first ev) :headers)
                                 collect (format nil "h3-~A" (second ev)))
                         :test #'string=)
                 "result2 ~S not from an observed stream; events ~S"
                 result2 (getf (first state) :events))
             (is (= 1 (h3-pool-conn-count state))))
        (ignore-errors (stop-quic-server sock))))))

(test h3-stale-pooled-connection-retries-once
  "A GET on a pooled QUIC connection that dies before any response is retried
once on a fresh connection, while the second connection is then reused."
  (with-h3-pool-loop
    (let* ((conns nil)
           (sock nil)
           (port nil)
           (app (lambda (env)
                  (let* ((h3 (getf env :h3-conn))
                         (qc (cl-pnet-http3:h3-connection-quic-conn h3))
                         (sid (getf env :h3-stream-id)))
                    (unless (member qc conns :test #'eq)
                      (push qc conns))
                    (if (= 1 (length conns))
                        ;; First connection answers the warm-up request, then
                        ;; drops before answering the request that reuses it.
                        (if (zerop sid)
                            (list 200 nil "warm")
                            (progn
                              (cl-pnet:timer-start
                               0.15 0
                               (lambda ()
                                 (cl-pnet-quic:quic-client-close qc)))
                              :async))
                        (list 200 nil "fresh"))))))
      (multiple-value-setq (sock port)
        (start-quic-server :address "127.0.0.1" :port 0
                           :cert-path (cert "server-cert.pem")
                           :key-path (cert "server-key.pem")
                           :app app))
      (unwind-protect
           (let ((url (format nil "https://127.0.0.1:~A/" port))
                 (body nil)
                 (error nil))
             (cl-pnet:call-on-loop
              (lambda ()
                (balkort:http-request
                 "GET" url :version :3 :verify nil :timeout 5
                 :follow-redirects nil
                 :on-response (lambda (s h b &optional tr)
                                (declare (ignore s h tr))
                                (setf body b))
                 :on-error (lambda (e) (setf error e)))))
             (is (wait-until (lambda () (or body error)) 6))
             (is (null error) "warm error ~A" error)
             (is (equal "warm" body))
             (let ((body2 nil) (error2 nil))
               (cl-pnet:call-on-loop
                (lambda ()
                  (balkort:http-request
                   "GET" url :version :3 :verify nil :timeout 5
                   :follow-redirects nil
                   :on-response (lambda (s h b &optional tr)
                                  (declare (ignore s h tr))
                                  (setf body2 b))
                   :on-error (lambda (e) (setf error2 e)))))
               (is (wait-until (lambda () (or body2 error2)) 6))
               (is (null error2) "stale retry error ~A" error2)
               (is (equal "fresh" body2))
               (is (= 2 (length conns)) "conns ~D" (length conns))
               ;; The retried connection stays available for the next request.
               (let ((body3 nil) (error3 nil))
                 (cl-pnet:call-on-loop
                  (lambda ()
                    (balkort:http-request
                     "GET" url :version :3 :verify nil :timeout 5
                     :follow-redirects nil
                     :on-response (lambda (s h b &optional tr)
                                    (declare (ignore s h tr))
                                    (setf body3 b))
                     :on-error (lambda (e) (setf error3 e)))))
                 (is (wait-until (lambda () (or body3 error3)) 6))
                 (is (null error3) "third error ~A" error3)
                 (is (equal "fresh" body3))
                 (is (= 2 (length conns)) "conns after reuse ~D" (length conns))))))
        (ignore-errors (stop-quic-server sock)))))

(test h3-shared-upload-flushing-is-fair
  "Two large uploads sharing one QUIC connection alternate their chunked
STREAM frames, report monotonic upload progress ending at (TOTAL TOTAL),
and both complete."
  (with-h3-pool-loop
    (let* ((state (list (list :events nil :by-conn nil)))
           (sock nil)
           (port nil))
      (multiple-value-setq (sock port)
        (start-quic-server :address "127.0.0.1" :port 0
                           :cert-path (cert "server-cert.pem")
                           :key-path (cert "server-key.pem")
                           :app (h3-pool-recording-app state :delay 0.02)))
      (unwind-protect
           (let* ((url (format nil "https://127.0.0.1:~A/upload" port))
                  (body (make-string 60000 :initial-element #\a))
                  (results (make-array 2 :initial-element nil))
                  (progress (make-array 2 :initial-element nil))
                  (progress-log nil)
                  (request-log nil))
             ;; Queue both uploads before the handshake completes so fair
             ;; round-robin flushing starts with both streams attached.
             (cl-pnet:call-on-loop
              (lambda ()
                (dotimes (i 2)
                  (let ((idx i))
                    (balkort.http3:http3-request
                     "POST" url :verify nil :timeout 8
                     :body body :follow-redirects nil
                     :on-request-sent (lambda (sid) (push idx request-log))
                     :on-upload-progress
                     (lambda (sent total)
                       (push (list sent total) (aref progress idx))
                       (push (list idx sent total) progress-log))
                     :on-response (lambda (s h b &optional tr)
                                    (declare (ignore h tr))
                                    (setf (aref results idx) (list s b)))
                     :on-error (lambda (e)
                                 (setf (aref results idx) (list :error e))))))))
             (is (wait-until (lambda () (every #'identity results)) 10)
                 "results ~S" results)
             (is (equal '((200 "h3-0") (200 "h3-4")) (coerce results 'list))
                 "results ~S" results)
             (is (= 1 (h3-pool-conn-count state)))
             (is (= (* 2 (length body))
                    (reduce #'+ (remove nil
                                        (mapcar (lambda (e)
                                                  (and (eq (first e) :headers)
                                                       (fourth e)))
                                                (getf (car state) :events))))))
             (dotimes (i 2)
               (let ((seen (reverse (aref progress i)))
                     (total (length body)))
                 (is (plusp (length seen)) "upload ~D no progress" i)
                 (is (every (lambda (p)
                              (and (= (second p) total)
                                   (<= 0 (first p) total)))
                            seen)
                     "upload ~D progress ~S" i seen)
                 (is (equal (list total total) (car (last seen)))
                     "upload ~D final progress ~S" i seen)))
             ;; Once both uploads have started, their progress events must
             ;; alternate rather than one upload taking all the chunks.
             (let* ((events (mapcar #'first (reverse progress-log)))
                    (first0 (position 0 events))
                    (first1 (position 1 events)))
               (is (and (member 0 request-log) (member 1 request-log))
                   "both uploads sent ~S" request-log)
               (is (and first0 first1) "progress from both uploads ~S" events)
               (when (and first0 first1)
                 (let ((shared (subseq events (max first0 first1))))
                   (is (not (loop for (a b) on shared while b thereis (= a b)))
                       "uploads were not flushed fairly: ~S" shared)))))
        (ignore-errors (stop-quic-server sock))))))

(test h3-goaway-retries-higher-streams-and-keeps-processed
  "GOAWAY(last=4) on a shared HTTP/3 connection lets streams 0 and 4 finish
there, resends stream 8 on a fresh connection regardless of method, and
closes the old connection once its processed streams finish."
  (with-h3-pool-loop
    (let* ((conns nil)
           (first-conn nil)
           (seen (make-hash-table :test 'eq))
           (goaway-sent nil)
           (results (make-array 3 :initial-element nil))
           (sock nil)
           (port nil)
           (app
             (lambda (env)
               (let* ((h3 (getf env :h3-conn))
                      (qc (cl-pnet-http3:h3-connection-quic-conn h3))
                      (sid (getf env :h3-stream-id)))
                 (unless (member qc conns :test #'eq)
                   (push qc conns)
                   (unless first-conn (setf first-conn qc)))
                 (push sid (gethash qc seen))
                 (if (not (eq qc first-conn))
                     (list 200 nil "fresh")
                     (progn
                       (when (and (not goaway-sent)
                                  (= 3 (length (gethash qc seen))))
                         (setf goaway-sent t)
                         (cl-pnet-http3:h3-send-goaway h3 4)
                         (cl-pnet:timer-start
                          0.05 0
                          (lambda ()
                            (dolist (id (sort (copy-list (gethash qc seen)) #'<))
                              (when (<= id 4)
                                (ignore-errors
                                  (h3-send-async-response
                                   h3 id 200 nil "old"))))))
                         (cl-pnet:timer-start
                          0.2 0
                          (lambda ()
                            (ignore-errors
                              (cl-pnet-quic:quic-client-close qc)))))
                       :async))))))
      (multiple-value-setq (sock port)
        (start-quic-server :address "127.0.0.1" :port 0
                           :cert-path (cert "server-cert.pem")
                           :key-path (cert "server-key.pem")
                           :app app))
      (unwind-protect
           (let ((url (format nil "https://127.0.0.1:~A/" port)))
             (dotimes (i 3)
               (let ((idx i))
                 (cl-pnet:call-on-loop
                  (lambda ()
                    (balkort:http-request
                     "POST" url :version :3 :verify nil :timeout 6
                     :body "retry-safe-payload" :follow-redirects nil
                     :on-response (lambda (s h b &optional tr)
                                    (declare (ignore h tr))
                                    (setf (aref results idx) (list s b)))
                     :on-error (lambda (e)
                                 (setf (aref results idx)
                                       (list :error (princ-to-string e)))))))))
             (is (wait-until (lambda () (every #'identity results)) 8)
                 "results ~S" results)
             (is (equal '((200 "old") (200 "old") (200 "fresh"))
                        (coerce results 'list))
                 "results ~S" results)
             (is (= 2 (length conns)) "conns ~D" (length conns))
             (is (equal '(0 4 8)
                        (sort (copy-list (gethash first-conn seen)) #'<))
                 "first conn streams ~S" (gethash first-conn seen))
             (is (equal '(0)
                        (gethash (first (remove first-conn conns)) seen))
                 "retried stream ~S"
                 (gethash (first (remove first-conn conns)) seen))))
        (ignore-errors (stop-quic-server sock)))))

(test h3-streams-blocked-is-sparing
  "Sequential requests past a small MAX_STREAMS raise the peer limit with a
single STREAMS_BLOCKED report per exhausted limit, then reuse one connection."
  (with-h3-pool-loop
    (let* ((state (list (list :events nil :by-conn nil)))
           (sock nil)
           (port nil))
      (multiple-value-setq (sock port)
        (start-quic-server :address "127.0.0.1" :port 0
                           :max-streams 2
                           :cert-path (cert "server-cert.pem")
                           :key-path (cert "server-key.pem")
                           :app (h3-pool-recording-app state :delay 0.02)))
      (unwind-protect
           (let ((url (format nil "https://127.0.0.1:~A/" port))
                 (results nil))
             (dotimes (i 4)
               (let ((result (list nil)))
                 (cl-pnet:call-on-loop
                  (lambda ()
                    (balkort:http-request
                     "GET" url :version :3 :verify nil :timeout 6
                     :follow-redirects nil
                     :on-response (lambda (s h b &optional tr)
                                    (declare (ignore h tr))
                                    (setf (car result) (list s b)))
                     :on-error (lambda (e)
                                 (setf (car result) (list :error e))))))
                 (is (wait-until (lambda () (car result)) 6))
                 (push (car result) results)))
             (is (equal '((200 "h3-0") (200 "h3-4") (200 "h3-8") (200 "h3-12"))
                        (reverse results))
                 "results ~S" (reverse results))
             (is (= 1 (h3-pool-conn-count state)))
             ;; All four sequential requests past the initial limit of 2
             ;; went out on one connection in stream-ID order.
             (let ((ids nil))
               (dolist (entry (reverse (getf (car state) :events)))
                 (when (and (eq (first entry) :headers) (second entry))
                   (push (second entry) ids)))
               (is (equal '(0 4 8 12) (sort ids #'<))
                   "stream IDs ~S" ids))))
        (ignore-errors (stop-quic-server sock)))))

(test h3-pool-dispatch-drops-a-stream-that-settled-while-preparing
  "A request that settles between stream-ID allocation and registration must
not send its bytes or occupy a stream slot."
  (with-h3-pool-loop
    (let* ((qc (cl-pnet-quic:make-quic-connection :role :client))
           (h3 (cl-pnet-http3::h3-client-ensure-conn qc))
           (conn (balkort.http3::make-h3-pool-conn
                  :quic-conn qc :h3 h3
                  :ready t :connecting nil :closed nil))
           (delivered (list nil))
           (stream (balkort.http3::make-h3-pool-stream
                    :method "GET" :path "/" :authority "localhost"
                    :framed #(0 0) :delivered delivered)))
      (setf (balkort.http3::h3-pool-conn-pending conn) (list stream)
            (cl-pnet-http3::h3-connection-next-bidi h3) 0
            (cl-pnet-quic::quic-connection-local-max-streams-bidi qc) 100
            (cl-pnet-quic::quic-connection-state qc) :1rtt)
      (let ((orig (fdefinition 'cl-pnet-http3:h3-client-prepare-request)))
        (setf (fdefinition 'cl-pnet-http3:h3-client-prepare-request)
              (lambda (&rest args)
                (declare (ignore args))
                ;; The request's deadline fires while the ID is being allocated.
                (setf (car delivered) t)
                (values 0 #(0 0) 0 0)))
        (unwind-protect
             (balkort.http3::%h3-pool-dispatch conn)
          (setf (fdefinition 'cl-pnet-http3:h3-client-prepare-request) orig)))
      (is (not (gethash 0 (balkort.http3::h3-pool-conn-streams conn))))
      (is (null (balkort.http3::h3-pool-conn-pending conn)))
      (is (= 0 (cl-pnet-http3::h3-connection-next-bidi h3))))))

(test h3-request-from-another-thread-sends-on-the-loop
  "HTTP-REQUEST called off the loop's thread hands the request to the loop.
Sending from the caller raced the loop's own flush of the same connection:
the request went out twice and the server closed the connection with
FLOW_CONTROL_ERROR."
  (with-h3-pool-loop
    (let* ((state (list (list :events nil :by-conn nil)))
           (senders nil)
           (caller (bt:current-thread))
           (orig (fdefinition 'cl-pnet-http3:h3-client-send-request-chunk)))
      (multiple-value-bind (sock port)
          (start-quic-server :address "127.0.0.1" :port 0
                             :cert-path (cert "server-cert.pem")
                             :key-path (cert "server-key.pem")
                             :app (h3-pool-recording-app state :delay 0.02))
        (setf (fdefinition 'cl-pnet-http3:h3-client-send-request-chunk)
              (lambda (&rest args)
                (push (bt:current-thread) senders)
                ;; Hold the gap between handing the bytes to QUIC and
                ;; recording them open for several maintenance passes.
                (prog1 (apply orig args) (sleep 0.1))))
        (unwind-protect
             (dotimes (n 2)
               (let ((result nil))
                 (balkort:http-request
                  "GET" (format nil "https://127.0.0.1:~A/" port)
                  :version :3 :verify nil :timeout 6
                  :on-response (lambda (s h b &optional tr)
                                 (declare (ignore h b tr))
                                 (setf result s))
                  :on-error (lambda (e) (setf result (list :error e))))
                 (is (wait-until (lambda () result) 8)
                     "request ~D timed out" n)
                 (is (eql 200 result) "request ~D result ~A" n result)))
          (setf (fdefinition 'cl-pnet-http3:h3-client-send-request-chunk) orig)
          (ignore-errors (stop-quic-server sock)))
        (is (= 2 (length senders)) "~D sends for 2 requests" (length senders))
        (is (not (member caller senders))
            "a request was sent from the calling thread")
        (is (= 1 (h3-pool-conn-count state)))))))
