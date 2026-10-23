(in-package #:balkort.http2)

;;; ---- connection pool (H2 sequential reuse) ----

(defstruct h2-pooled
  (tcp-conn nil)
  (conn-state nil))

(defparameter *h2-pool* (make-hash-table :test 'equal))

(defun %h2-pool-key (host port) (format nil "~A:~A" host port))

(defun %h2-pool-get (host port)
  (let ((key (%h2-pool-key host port)))
    (let ((conn (pop (gethash key *h2-pool*))))
      (when (and conn (cl-pnet:connection-closed (h2-pooled-tcp-conn conn)))
        (setf conn nil))
      conn)))

(defun %h2-pool-put (host port tcp-conn conn-state)
  (let ((key (%h2-pool-key host port)))
    (push (make-h2-pooled :tcp-conn tcp-conn :conn-state conn-state)
          (gethash key *h2-pool*))))

(defun %h2-pool-remove (host port tcp-conn)
  (let ((key (%h2-pool-key host port)))
    (setf (gethash key *h2-pool*)
          (remove tcp-conn (gethash key *h2-pool*)
                  :test (lambda (a b) (eq a (h2-pooled-tcp-conn b)))))))

;;; ---- URL parsing ----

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

;;; ---- H2 preface ----

(defun %send-preface (method body conn-state sender target host path use-tls cookies)
  (funcall sender target (map '(vector (unsigned-byte 8)) #'char-code (concatenate 'string "PRI * HTTP/2.0" (string #\Return) (string #\Newline) (string #\Return) (string #\Newline) "SM" (string #\Return) (string #\Newline) (string #\Return) (string #\Newline))))
  (let ((sf (pesekey.http2:encode-settings (pesekey.h2stream:http2-connection-local-settings conn-state))))
    (funcall sender target (pesekey.http2:encode-frame (pesekey.http2:make-frame pesekey.http2:+frame-settings+ 0 sf))))
  (let* ((req-headers (append (list (list ":method" method)
                                    (list ":path" path)
                                    (list ":scheme" (if use-tls "https" "http"))
                                    (list ":authority" host))
                              (when cookies (list (list "cookie" cookies)))))
         (hpack-ctx (pesekey.h2stream:http2-connection-hpack-encode-context conn-state))
         (header-block (pesekey.hpack:encode-headers hpack-ctx req-headers)))
    (funcall sender target (pesekey.http2:encode-frame (pesekey.http2:make-frame pesekey.http2:+frame-headers+ 1 header-block
                                                         (if body pesekey.http2:+flag-end-headers+
                                                             (logior pesekey.http2:+flag-end-headers+ pesekey.http2:+flag-end-stream+)))))
    (when body
      (let ((body-bytes (if (stringp body) (map '(vector (unsigned-byte 8)) #'char-code body) body)))
        (funcall sender target (pesekey.http2:encode-frame (pesekey.http2:make-frame pesekey.http2:+frame-data+ 1 body-bytes
                                                             pesekey.http2:+flag-end-stream+)))))))

;;; ---- data handling ----

(defun %handle-data (buf data conn-state response-headers response-body status on-response on-data delivered pool-return-fn)
  (if (null data)
      (when (and on-response (car status) (not (car delivered)))
        (setf (car delivered) t)
        (funcall on-response (car status) (nreverse (copy-list response-headers)) (map 'string #'code-char response-body))
        (when pool-return-fn (funcall pool-return-fn)))
      (progn
        (loop for b across data do (vector-push-extend b buf))
        (let ((pos 0) (len (length buf)))
          (loop while (< pos len)
                do (let ((hdr (pesekey.http2:decode-frame-header buf pos)))
                     (when (null hdr) (return))
                     (let* ((flen (getf hdr :length))
                            (frame-end (+ pos 9 flen)))
                       (when (> frame-end len) (return))
                       (let ((payload (subseq buf (+ pos 9) frame-end)))
                         (case (getf hdr :type)
                           (1 (let* ((hpack-ctx (pesekey.h2stream:http2-connection-hpack-decode-context conn-state))
                                      (decoded (pesekey.hpack:decode-headers hpack-ctx payload)))
                                (dolist (h decoded)
                                  (if (string-equal (car h) ":status")
                                      (setf (car status) (parse-integer (second h)))
                                      (push (cons (first h) (second h)) response-headers)))))
                           (0 (loop for b across payload do (vector-push-extend b response-body))
                              (when (logtest (getf hdr :flags) pesekey.http2:+flag-end-stream+)
                                (when (and on-response (car status) (not (car delivered)))
                                  (setf (car delivered) t)
                                  (when on-data
                                    (funcall on-data (subseq response-body 0 (length response-body))))
                                  (funcall on-response (car status) (nreverse (copy-list response-headers)) (map 'string #'code-char response-body))
                                  (when pool-return-fn (funcall pool-return-fn))))))
                         (incf pos (+ 9 flen))))))))))

;;; ---- HTTP/2 request ----

(defun http2-request (method url &key headers body on-response on-error timeout cookie-jar verify on-data proxy (keep-alive t) (tls nil) (follow-redirects t) (max-redirects 5) (retries 0))
  (declare (ignore headers proxy))
  (multiple-value-bind (scheme host port path) (%parse-url url)
    (let ((use-tls (or tls (string= scheme "https")))
          (pooled (%h2-pool-get host port))
          (conn-state nil)
          (tcp-conn nil)
          (is-new nil)
          (buf (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
          (response-headers nil)
          (response-body (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
          (status (list nil))
          (delivered (list nil))
          (timer nil))
      (if pooled
          (progn
            (setf tcp-conn (h2-pooled-tcp-conn pooled)
                  conn-state (h2-pooled-conn-state pooled)
                  is-new nil))
          (progn
            (setf conn-state (pesekey.h2stream:make-http2-connection)
                  is-new t)))
      (let ((wrapped-on-response
             (lambda (st rh bd)
               (if (and follow-redirects (member st '(301 302 303 307 308)) (plusp max-redirects))
                   (let ((loc (cdr (assoc "location" rh :test #'string-equal))))
                     (if loc
                         (http2-request (if (= st 303) "GET" method)
                                       (if (and (> (length loc) 0) (char= (aref loc 0) #\/))
                                           (multiple-value-bind (sc h p pa) (%parse-url url)
                                             (declare (ignore sc pa))
                                             (format nil "http://~A:~A~A" h p loc))
                                           loc)
                                       :headers (if (= st 303) nil headers)
                                       :body (if (= st 303) nil body)
                                       :on-response on-response
                                       :on-error on-error
                                       :timeout timeout
                                       :cookie-jar cookie-jar
                                       :verify verify
                                       :on-data on-data
                                       :proxy proxy
                                       :keep-alive keep-alive
                                       :tls tls
                                       :follow-redirects follow-redirects
                                       :max-redirects (1- max-redirects))
                         (when on-response (funcall on-response st rh bd))))
                   (when on-response (funcall on-response st rh bd)))))
            (cookie-str (when cookie-jar
                          (let ((jc (gethash host cookie-jar)))
                            (when jc
                              (format nil "~{~A=~A~^; ~}" (mapcar (lambda (c) (list (first c) (second c))) jc)))))))
        (let ((pool-return-fn (lambda ()
                                (when (and tcp-conn (not (cl-pnet:connection-closed tcp-conn)))
                                  (%h2-pool-put host port tcp-conn conn-state)))))
          (if use-tls
              (if t  ; TLS always creates new connection
                  (progn
                    (cl-pnet-tls-client:make-tls-client host port
                      :verify-mode (if verify :peer :none)
                      :ca-certificates (when verify (or (probe-file "/etc/ssl/certs/ca-certificates.crt") (probe-file "/etc/pki/tls/certs/ca-bundle.crt")))
                      :alpn (list "h2")
                      :on-open (lambda (c alpn)
                                 (declare (ignore alpn))
                                 (setf tcp-conn c
                                       (h2-pooled-tcp-conn (make-h2-pooled :tcp-conn c :conn-state conn-state)) c)
                                 (setf timer (when timeout (cl-pnet:timer-start timeout 0 (lambda () (unless (car delivered) (setf (car delivered) t) (when (and on-response (car status)) (funcall on-response (car status) (nreverse (copy-list response-headers)) (map 'string #'code-char response-body))) (cl-pnet-tls-client:tls-client-close c) (when on-error (funcall on-error (make-condition 'error :format-control "request timeout"))))))))
                                 (%send-preface method body conn-state (lambda (target data) (cl-pnet-tls-client:tls-client-send c data)) c host path use-tls cookie-str))
                      :on-data (lambda (c data)
                                 (%handle-data buf data conn-state response-headers response-body status wrapped-on-response on-data delivered pool-return-fn)
                                 nil)
                      :on-error (lambda (c e) (declare (ignore c)) (when on-error (funcall on-error e)))
                      :on-close (lambda (c r) (declare (ignore c r)) (when timer (cl-pnet:timer-stop timer)))))
)
              (if is-new
                  (cl-pnet:tcp-connect host port
                    :on-connect (lambda (c)
                                  (setf tcp-conn c)
                                  (setf timer (when timeout (cl-pnet:timer-start timeout 0 (lambda () (unless (car delivered) (cl-pnet:close-connection c) (when on-error (funcall on-error (make-condition 'error :format-control "request timeout"))))))))
                                  (%send-preface method body conn-state (lambda (target data) (cl-pnet:send-data target data)) c host path use-tls cookie-str)
                                  (cl-pnet:tcp-read c (lambda (data)
                                                        (%handle-data buf data conn-state response-headers response-body status wrapped-on-response on-data delivered pool-return-fn))))
                    :on-error (lambda (e)
                                (when timer (cl-pnet:timer-stop timer))
                                (when on-error (funcall on-error e))))
                  (progn
                    ;; Reuse pooled connection - send only request (no preface/settings)
                    (setf timer (when timeout (cl-pnet:timer-start timeout 0 (lambda () (unless (car delivered) (setf (car delivered) t) (when (and on-response (car status)) (funcall on-response (car status) (nreverse (copy-list response-headers)) (map 'string #'code-char response-body))) (cl-pnet:close-connection tcp-conn) (when on-error (funcall on-error (make-condition 'error :format-control "request timeout"))))))))
                    (let* ((req-headers (append (list (list ":method" method)
                                                      (list ":path" path)
                                                      (list ":scheme" (if use-tls "https" "http"))
                                                      (list ":authority" host))
                                                (when cookie-str (list (list "cookie" cookie-str)))))
                           (hpack-ctx (pesekey.h2stream:http2-connection-hpack-encode-context conn-state))
                           (header-block (pesekey.hpack:encode-headers hpack-ctx req-headers))
                           (sender (lambda (target data) (cl-pnet:send-data target data))))
                      (funcall sender tcp-conn (pesekey.http2:encode-frame (pesekey.http2:make-frame pesekey.http2:+frame-headers+ 1 header-block
                                                           (if body pesekey.http2:+flag-end-headers+
                                                               (logior pesekey.http2:+flag-end-headers+ pesekey.http2:+flag-end-stream+)))))
                      (when body
                        (let ((body-bytes (if (stringp body) (map '(vector (unsigned-byte 8)) #'char-code body) body)))
                          (funcall sender tcp-conn (pesekey.http2:encode-frame (pesekey.http2:make-frame pesekey.http2:+frame-data+ 1 body-bytes
                                                               pesekey.http2:+flag-end-stream+))))))
                    (cl-pnet:tcp-read tcp-conn (lambda (data)
                                                (if (null data)
                                                    (progn
                                                      (%h2-pool-remove host port tcp-conn)
                                                      (if (and retries (plusp retries))
                                                          (http2-request method url :headers headers :body body :on-response on-response :on-error on-error :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :tls tls :follow-redirects follow-redirects :max-redirects max-redirects :retries (1- retries))
                                                          (when on-error (funcall on-error (make-condition 'error :format-control "connection closed")))))
                                                    (%handle-data buf data conn-state response-headers response-body status wrapped-on-response on-data delivered pool-return-fn))))))))))))

(defun http2-get (url &key headers on-response on-error timeout cookie-jar verify on-data proxy (follow-redirects t) (max-redirects 5) (retries 0))
  (http2-request "GET" url :headers headers :on-response on-response :on-error on-error :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :follow-redirects follow-redirects :max-redirects max-redirects :retries retries))

(defun http2-post (url &key headers body on-response on-error timeout cookie-jar verify on-data proxy (follow-redirects t) (max-redirects 5) (retries 0))
  (http2-request "POST" url :headers headers :body body :on-response on-response :on-error on-error :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :follow-redirects follow-redirects :max-redirects max-redirects :retries retries))

(defun http2-head (url &key headers on-response on-error timeout cookie-jar verify on-data proxy (follow-redirects t) (max-redirects 5) (retries 0))
  (http2-request "HEAD" url :headers headers :on-response on-response :on-error on-error :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :follow-redirects follow-redirects :max-redirects max-redirects :retries retries))

(defun http2-put (url &key headers body on-response on-error timeout cookie-jar verify on-data proxy (follow-redirects t) (max-redirects 5) (retries 0))
  (http2-request "PUT" url :headers headers :body body :on-response on-response :on-error on-error :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :follow-redirects follow-redirects :max-redirects max-redirects :retries retries))

(defun http2-delete (url &key headers body on-response on-error timeout cookie-jar verify on-data proxy (follow-redirects t) (max-redirects 5) (retries 0))
  (http2-request "DELETE" url :headers headers :body body :on-response on-response :on-error on-error :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :follow-redirects follow-redirects :max-redirects max-redirects :retries retries))
