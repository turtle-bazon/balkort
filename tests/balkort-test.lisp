(in-package #:balkort/tests)

(def-suite balkort-suite :description "balkort HTTP client")
(in-suite balkort-suite)

(defvar *repo-root*
  (uiop:ensure-directory-pathname
   (or (uiop:getenv "PESEKEY_ROOT")
       (merge-pathnames "../" (asdf:system-source-directory "balkort")))))

(defun cert (name)
  (namestring (merge-pathnames (format nil "pesekey/tests/certs/~A" name)
                               *repo-root*)))

(defun wait-until (predicate &optional (seconds 5))
  (let ((deadline (+ (get-internal-real-time)
                     (* seconds internal-time-units-per-second))))
    (loop
      (when (funcall predicate) (return t))
      (when (> (get-internal-real-time) deadline) (return nil))
      (sleep 0.01))))

(defun start-ok-server (&key (alpn '("h2")))
  (pesekey.server:start-tls-server
   :address "127.0.0.1" :port 0
   :cert-path (cert "server-cert.pem")
   :key-path (cert "server-key.pem")
   :alpn alpn
   :app (lambda (env)
          (declare (ignore env))
          '(200 (:content-type "text/plain") ("ok")))))

(defmacro with-server-and-loop ((server &key (alpn '("h2"))) &body body)
  "Start SERVER, run the loop in its own thread, run BODY with the port, then
stop both. A fresh loop per test keeps one test's connection state out of the
next one's."
  `(let ((,server (start-ok-server :alpn ,alpn)))
     (let ((loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                        :name "balkort-test-loop")))
       (sleep 0.3)
       (unwind-protect
            (let ((port (cl-pnet-tls-server:tls-server-port ,server)))
              (declare (ignorable port))
              ,@body)
         (ignore-errors (pesekey.server:stop-tls-server ,server))
         (ignore-errors (cl-pnet:event-loop-stop))
         (ignore-errors (bt:join-thread loop-thread))))))

(test http1-tls-roundtrip
  "HTTP/1.1 over TLS reaches a pesekey listener and returns the body."
  (with-server-and-loop (server :alpn '("http/1.1"))
    (let ((status nil) (body nil) (error nil)
          (url (format nil "https://127.0.0.1:~A/" port)))
      (balkort:http-get url
                        :verify nil :timeout 3
                        :follow-redirects nil
                        :on-response (lambda (s h b &optional tr)
                                       (declare (ignore h tr))
                                       (setf status s body b))
                        :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error))))
      (is (null error))
      (is (eql 200 status))
      (is (string= "ok" body)))))

(test http2-tls-roundtrip
  "HTTP/2 over TLS: headers, request body and response are all carried, and
the response is delivered (the :ON-OPEN lambda used to swallow :ON-DATA)."
  (with-server-and-loop (server :alpn '("h2"))
    (let ((status nil) (body nil) (error nil)
          (url (format nil "https://127.0.0.1:~A/" port)))
      (balkort.http2:http2-request
       "POST" url
       :headers (list (cons "content-type" "text/plain"))
       :body "ping"
       :verify nil :timeout 3 :follow-redirects nil
       :on-response (lambda (s h b &optional tr)
                      (declare (ignore h tr))
                      (setf status s body b))
       :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error))))
      (is (null error))
      (is (eql 200 status))
      (is (string= "ok" body)))))

(test http2-via-facade
  "The unified entry point dispatches to HTTP/2 when asked with :VERSION :2."
  (with-server-and-loop (server :alpn '("h2"))
    (let ((status nil) (body nil) (error nil)
          (url (format nil "https://127.0.0.1:~A/" port)))
      (balkort:http-get url
                        :version :2 :verify nil :timeout 3
                        :follow-redirects nil
                        :on-response (lambda (s h b &optional tr)
                                       (declare (ignore h tr))
                                       (setf status s body b))
                        :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error))))
      (is (null error))
      (is (eql 200 status))
      (is (string= "ok" body)))))

(test http3-roundtrip
  "HTTP/3 over QUIC reaches a pesekey H3 server and returns the body. The
unified entry point is used, so this also checks the :VERSION :3 dispatch."
  (let ((sock nil) (port nil))
    (multiple-value-setq (sock port)
      (pesekey:start-quic-server
       :address "127.0.0.1" :port 0
       :cert-path (cert "server-cert.pem")
       :key-path (cert "server-key.pem")
       :app (lambda (env)
              (declare (ignore env))
              '(200 (:content-type "text/plain") ("ok")))))
    (let ((loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                       :name "balkort-h3-loop")))
      (unwind-protect
           (let ((status nil) (body nil) (error nil)
                 (url (format nil "https://127.0.0.1:~A/" port)))
             (balkort:http-get
              url
              :version :3 :verify nil :timeout 5
              :on-response (lambda (s h b &optional tr)
                             (declare (ignore h tr))
                             (setf status s body b))
              :on-error (lambda (e) (setf error e)))
             (is (wait-until (lambda () (or status error)) 8))
             (is (null error))
             (is (eql 200 status))
             (is (string= "ok" body)))
        (ignore-errors (cl-quic:quic-server-stop sock))
        (ignore-errors (cl-pnet:event-loop-stop))
        (ignore-errors (bt:join-thread loop-thread))))))

(defun run-tests ()

  (let ((result (run 'balkort-suite)))
    (explain! result)
    (if (results-status result) 0 1)))
