(in-package #:balkort.http1)

;;; ---- connection pool (keep-alive) ----

(defparameter *http1-connection-pool* (make-hash-table :test 'equal)
  "Pool of idle TCP connections keyed by \"host:port\".")

(defun %pool-key (host port)
  (format nil "~A:~A" host port))

(defun %pool-get (host port)
  "Get an idle connection from the pool, or NIL."
  (let ((key (%pool-key host port)))
    (let ((conn (pop (gethash key *http1-connection-pool*))))
      (when conn
        (if (cl-pnet:connection-closed conn)
            (progn (remhash key *http1-connection-pool*) nil)
            conn)))))

(defun %pool-put (host port conn)
  "Return CONN to the pool."
  (let ((key (%pool-key host port)))
    (push conn (gethash key *http1-connection-pool*))))

(defun %pool-remove (host port conn)
  "Remove CONN from the pool."
  (let ((key (%pool-key host port)))
    (setf (gethash key *http1-connection-pool*)
          (remove conn (gethash key *http1-connection-pool*) :test #'eq))))

(defun %keep-alive-p (resp-headers keep-alive)
  "Determine if connection should be kept alive based on response headers."
  (and keep-alive
       (let ((ka (cdr (assoc "connection" resp-headers :test #'string-equal))))
         (cond
           ((null ka) t)
           ((string-equal ka "keep-alive") t)
           ((string-equal ka "close") nil)
           (t nil)))))


(defun %process-response-headers (resp-headers cookie-jar host)
  "Update cookie jar from response headers."
  (when (and cookie-jar resp-headers)
    (dolist (h resp-headers)
      (when (string-equal (car h) "set-cookie")
        (let* ((val (cdr h))
               (eq (position #\= val))
               (semi (position #\; val)))
          (when eq
            (let ((name (subseq val 0 eq))
                  (value (subseq val (1+ eq) (or semi (length val)))))
              (let ((existing (gethash host cookie-jar)))
                (setf (gethash host cookie-jar)
                      (cons (list name (string-trim " " value))
                            (remove name existing :key #'first :test #'string=)))))))))))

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
           (port (if colon (parse-integer (subseq hostport (1+ colon))) (if (string= scheme "https") 443 80))))
      (values scheme host port (if (string= path "") "/" path)))))

(defun %split (delim seq)
  (let ((result nil) (start 0))
    (loop for i from 0 to (length seq)
          do (when (or (= i (length seq)) (char= (char seq i) delim))
               (push (subseq seq start i) result)
               (setf start (1+ i))))
    (nreverse result)))

(defun %parse-http1-response (str)
  "Parse an HTTP/1 response string. Returns (values status headers body-str)."
  (let* ((sep (search (format nil "~C~C~C~C" #\Return #\Newline #\Return #\Newline) str))
         (header-block (if sep (subseq str 0 sep) ""))
         (body-str (if sep (subseq str (+ sep 4)) ""))
         (lines (%split #\Newline header-block))
         (status-line (first lines))
         (parts (%split #\Space status-line))
         (status (handler-case (parse-integer (second parts)) (error () 0)))
         (resp-headers nil))
    (dolist (l (rest lines))
      (let ((colon (position #\: l)))
        (when colon
          (push (cons (string-trim " " (subseq l 0 colon))
                      (string-trim " " (subseq l (1+ colon))))
                resp-headers))))
    (values status (nreverse resp-headers) body-str)))

(defun %build-request (method path headers host body &key keep-alive)
  (let ((lines (list (format nil "~A ~A HTTP/1.1" method path)
                     (format nil "Host: ~A" host)
                     (if keep-alive "Connection: keep-alive" "Connection: close"))))
    (dolist (h headers)
      (setf lines (append lines (list (format nil "~A: ~A" (car h) (cdr h))))))
    (when body
      (setf lines (append lines (list (format nil "Content-Length: ~A" (length body))))))
    (with-output-to-string (out)
      (dolist (l lines)
        (write-string l out)
        (write-char #\Return out)
        (write-char #\Newline out))
      (write-char #\Return out)
      (write-char #\Newline out)
      (when body
        (write-string (if (stringp body) body (map 'string #'code-char body)) out)))))

(defun %http1-do-request (conn host port method path headers body on-response on-error timeout cookie-jar verify on-data keep-alive)
  "Send request on CONN and register read callback. Returns nothing (async)."
  (declare (ignore verify port))
  (let* ((jar-cookies (when cookie-jar (gethash host cookie-jar)))
         (cookie-header (when jar-cookies
                          (cons "Cookie" (format nil "~{~A=~A~^; ~}"
                                                (loop for (n v) in jar-cookies collect (list n v))))))
         (all-headers (if cookie-header (append headers (list cookie-header)) headers))
         (req (%build-request method path all-headers host body :keep-alive keep-alive))
         (buf (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
         (delivered nil)
         (headers-done nil)
         (body-start 0)
         (delivered-body 0)
         (timer (when timeout (cl-pnet:timer-start timeout 0
                               (lambda ()
                                 (unless delivered
                                   (setf delivered t)
                                   (%pool-remove host port conn)
                                   (cl-pnet:close-connection conn)
                                   ;; Deliver partial response if headers received
                                   (let* ((str (map 'string #'code-char buf))
                                          (sep (search (format nil "~C~C~C~C" #\Return #\Newline #\Return #\Newline) str)))
                                     (when (and sep on-response)
                                       (let* ((header-block (subseq str 0 sep))
                                              (lines (%split #\Newline header-block))
                                              (status-line (first lines))
                                              (parts (%split #\Space status-line))
                                              (status (handler-case (parse-integer (second parts)) (error () 0)))
                                              (resp-headers nil)
                                              (body-str (subseq str (+ sep 4))))
                                         (dolist (l (rest lines))
                                           (let ((colon (position #\: l)))
                                             (when colon
                                               (push (cons (string-trim " " (subseq l 0 colon))
                                                           (string-trim " " (subseq l (1+ colon))))
                                                     resp-headers))))
                                         (setf resp-headers (nreverse resp-headers))
                                         (funcall on-response status resp-headers body-str))))
                                   (when on-error (funcall on-error (make-condition 'error :format-control "request timeout")))))))))
    (declare (ignore timer))
    (cl-pnet:send-data conn (map '(vector (unsigned-byte 8)) #'char-code req)
                       :on-error (lambda (e)
                                   (%pool-remove host port conn)
                                   (cl-pnet:close-connection conn)
                                   (when on-error (funcall on-error e))))
    (cl-pnet:tcp-read conn
      (lambda (data)
        (cond
          ((null data)
           (cl-pnet:close-connection conn)
           (unless delivered
             (setf delivered t)
             (let* ((str (map 'string #'code-char buf))
                    (sep (search (format nil "~C~C~C~C" #\Return #\Newline #\Return #\Newline) str))
                    (header-block (if sep (subseq str 0 sep) ""))
                    (body-str (if sep (subseq str (+ sep 4)) ""))
                    (lines (%split #\Newline header-block))
                    (status-line (first lines))
                    (parts (%split #\Space status-line))
                    (status (handler-case (parse-integer (second parts)) (error () 0)))
                    (resp-headers nil))
               (dolist (l (rest lines))
                 (let ((colon (position #\: l)))
                   (when colon
                     (push (cons (string-trim " " (subseq l 0 colon))
                                 (string-trim " " (subseq l (1+ colon))))
                           resp-headers))))
               (setf resp-headers (nreverse resp-headers))
               (%process-response-headers resp-headers cookie-jar host)
               (when on-response
                 (funcall on-response status resp-headers body-str)))))
          (t
           (loop for b across data do (vector-push-extend b buf))
           (when on-data
             (let* ((str (map 'string #'code-char buf))
                    (sep (search (format nil "~C~C~C~C" #\Return #\Newline #\Return #\Newline) str)))
               (when sep
                 (unless headers-done
                   (setf headers-done t
                         body-start (+ sep 4)
                         delivered-body body-start))
                 (when (and headers-done (> (length buf) delivered-body))
                   (let ((chunk (subseq buf delivered-body (length buf))))
                     (funcall on-data chunk))
                   (setf delivered-body (length buf))))))
           (let* ((str (map 'string #'code-char buf))
                  (sep (search (format nil "~C~C~C~C" #\Return #\Newline #\Return #\Newline) str)))
             (when (and sep (not delivered))
               (let* ((header-block (subseq str 0 sep))
                      (lines (%split #\Newline header-block))
                      (cl (find "content-length" lines :test (lambda (a b) (search a b :test #'char-equal))))
                      (content-length (when cl
                                       (let ((colon (position #\: cl)))
                                         (when colon (parse-integer (string-trim " " (subseq cl (1+ colon))) :junk-allowed t)))))
                      (body-received (- (length str) sep 4)))
                 (when (and content-length (>= body-received content-length))
                   (setf delivered t)
                   (let* ((body-str (subseq str (+ sep 4) (+ sep 4 content-length)))
                          (status-line (first lines))
                          (parts (%split #\Space status-line))
                          (status (handler-case (parse-integer (second parts)) (error () 0)))
                          (resp-headers nil))
                     (dolist (l (rest lines))
                       (let ((colon (position #\: l)))
                         (when colon
                           (push (cons (string-trim " " (subseq l 0 colon))
                                       (string-trim " " (subseq l (1+ colon))))
                                 resp-headers))))
                     (setf resp-headers (nreverse resp-headers))
                     (%process-response-headers resp-headers cookie-jar host)
                     (if (%keep-alive-p resp-headers keep-alive)
                         (%pool-put host port conn)
                         (cl-pnet:close-connection conn))
                     (when on-response
                       (funcall on-response status resp-headers body-str)))))))))))))



(defun %http1-request-raw (method url &key headers body on-response on-error timeout cookie-jar verify on-data proxy (keep-alive t))
  (multiple-value-bind (scheme host0 port0 path0) (%parse-url url)
    (let* ((px (or proxy (uiop:getenv "HTTP_PROXY") (uiop:getenv "http_proxy")))
           (use-px (and px (string= scheme "http")))
           (phost (if use-px (nth-value 1 (%parse-url px)) host0))
           (pport (if use-px (nth-value 2 (%parse-url px)) port0))
           (host (if use-px phost host0))
           (port (if use-px pport port0))
           (path (if use-px url path0)))
      (declare (ignore scheme))
      (when (string= scheme "https")
        (return-from %http1-request-raw
          (%http1-request-https method url :headers headers :body body :on-response on-response :on-error on-error :timeout timeout :cookie-jar cookie-jar :verify verify :proxy proxy)))
      (let ((pooled (when keep-alive (%pool-get host port))))
        (if pooled
            (%http1-do-request pooled host port method path headers body on-response on-error timeout cookie-jar verify on-data keep-alive)
            (cl-pnet:tcp-connect host port
              :on-connect (lambda (conn)
                            (%http1-do-request conn host port method path headers body on-response on-error timeout cookie-jar verify on-data keep-alive))
              :on-error (lambda (e)
                          (when on-error (funcall on-error e)))))))
))
(defun http1-request (method url &key headers body on-response on-error
                      (follow-redirects t) (max-redirects 5) timeout cookie-jar verify on-data proxy (keep-alive t) (retries 0))
  "Async HTTP/1.1 request, following redirects when FOLLOW-REDIRECTS."
  (labels ((do-req (m u hdrs bd depth attempt)
             (%http1-request-raw m u
               :headers hdrs :body bd :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :keep-alive keep-alive
               :on-response (lambda (status resp-headers body)
                              (if (and follow-redirects
                                       (member status '(301 302 303 307 308))
                                       (plusp depth))
                                  (let ((loc (cdr (assoc "location" resp-headers :test #'string-equal))))
                                    (if loc
                                        (do-req (if (= status 303) "GET" m)
                                                (if (and (> (length loc) 0) (char= (aref loc 0) #\/))
                                                    (multiple-value-bind (sc h p pa) (%parse-url u)
                                                      (declare (ignore sc pa))
                                                      (format nil "http://~A:~A~A" h p loc))
                                                    loc)
                                                (if (= status 303) nil hdrs)
                                                (if (= status 303) nil bd)
                                                (1- depth)
                                                attempt)
                                        (when on-response (funcall on-response status resp-headers body))))
                                  (when on-response (funcall on-response status resp-headers body))))
               :on-error (lambda (e)
                           (if (< attempt retries)
                               (cl-pnet:timer-start 1 0 (lambda ()
                                 (do-req m u hdrs bd depth (1+ attempt))))
                               (when on-error (funcall on-error e)))))))
    (do-req method url headers body max-redirects 0)))

(defun http1-request-on-client (client method host port path
                                &key headers body on-response on-error on-data
                                     timeout cookie-jar verify keep-alive)
  "Send METHOD PATH to HOST:PORT over the already-open TLS CLIENT whose ALPN
negotiated http/1.1, and return a handler (EVENT ARGUMENT) for :DATA, :ERROR
and :CLOSE. The caller owns the connection's callbacks; redirects and pooling
are its business."
  (declare (ignore verify keep-alive))
  (let* ((jar-cookies (when cookie-jar (gethash host cookie-jar)))
         (cookie-header (when jar-cookies
                          (cons "Cookie"
                                (format nil "~{~A=~A~^; ~}"
                                        (loop for (n v) in jar-cookies
                                              collect (list n v))))))
         (all-headers (if cookie-header (append headers (list cookie-header)) headers))
         (req (map '(vector (unsigned-byte 8)) #'char-code
                   (%build-request method path all-headers host body)))
         (buf (make-array 0 :element-type '(unsigned-byte 8)
                            :adjustable t :fill-pointer 0))
         (delivered nil)
         (headers-done nil)
         (body-start 0)
         (delivered-body 0)
         (timer (when timeout
                  (cl-pnet:timer-start
                   timeout 0
                   (lambda ()
                     (unless delivered
                       (setf delivered t)
                       (ignore-errors (cl-pnet-tls-client:tls-client-close client))
                       (when on-error
                         (funcall on-error
                                  (make-condition 'error
                                                  :format-control "request timeout")))))))))
    (labels ((deliver (status resp-headers body-str)
               (unless delivered
                 (setf delivered t)
                 (when timer (ignore-errors (cl-pnet:timer-stop timer)))
                 (%process-response-headers resp-headers cookie-jar host)
                 (when on-response
                   (funcall on-response status resp-headers body-str))))
             (try-buffer ()
               (let* ((str (map 'string #'code-char buf))
                      (sep (search (format nil "~C~C~C~C"
                                           #\Return #\Newline #\Return #\Newline)
                                   str)))
                 (when sep
                   (let* ((header-block (subseq str 0 sep))
                          (lines (%split #\Newline header-block))
                          (cl (find "content-length" lines
                                    :test (lambda (a b)
                                            (search a b :test #'char-equal))))
                          (content-length
                            (when cl
                              (let ((colon (position #\: cl)))
                                (when colon
                                  (parse-integer (string-trim " " (subseq cl (1+ colon)))
                                                 :junk-allowed t))))))
                     (when (and content-length
                                (>= (- (length str) sep 4) content-length))
                       (multiple-value-bind (status resp-headers ignored-body)
                           (%parse-http1-response str)
                         (declare (ignore ignored-body))
                         (deliver status resp-headers
                                  (subseq str (+ sep 4)
                                          (+ sep 4 content-length)))))))))
             (handler (event argument)
               (case event
                 (:data
                  (when argument
                    (loop for b across argument do (vector-push-extend b buf))
                    (when on-data
                      (let* ((str (map 'string #'code-char buf))
                             (sep (search (format nil "~C~C~C~C"
                                                  #\Return #\Newline #\Return #\Newline)
                                          str)))
                        (when sep
                          (unless headers-done
                            (setf headers-done t
                                  body-start (+ sep 4)
                                  delivered-body body-start))
                          (when (> (length buf) delivered-body)
                            (funcall on-data
                                     (subseq buf delivered-body (length buf)))
                            (setf delivered-body (length buf))))))
                    (try-buffer)))
                 (:error
                  (setf delivered t)
                  (when timer (ignore-errors (cl-pnet:timer-stop timer)))
                  (when on-error (funcall on-error argument)))
                 (:close
                  (unless delivered
                    (multiple-value-bind (status resp-headers body-str)
                        (%parse-http1-response (map 'string #'code-char buf))
                      (deliver status resp-headers body-str)))))))
      (cl-pnet-tls-client:tls-client-send client req)
      #'handler)))

(defun %http1-request-https (method url &key headers body on-response on-error timeout cookie-jar verify proxy)
  "HTTPS/1.1 variant of %http1-request-raw: negotiate http/1.1 explicitly."
  (declare (ignore proxy))
  (multiple-value-bind (scheme host port path) (%parse-url url)
    (declare (ignore scheme))
    (let ((handler nil))
      (cl-pnet-tls-client:make-tls-client
       host port
       :verify-mode (if verify :peer :none)
       :ca-certificates (when verify (or (probe-file "/etc/ssl/certs/ca-certificates.crt")
                                         (probe-file "/etc/pki/tls/certs/ca-bundle.crt")))
       :alpn '("http/1.1")
       :on-open (lambda (c alpn)
                  (declare (ignore alpn))
                  (setf handler
                        (http1-request-on-client
                         c method host port path
                         :headers headers :body body
                         :on-response on-response :on-error on-error
                         :timeout timeout :cookie-jar cookie-jar :verify verify)))
       :on-data (lambda (c data)
                  (declare (ignore c))
                  (when handler (funcall handler :data data)))
       :on-error (lambda (c e)
                   (declare (ignore c))
                   (if handler
                       (funcall handler :error e)
                       (when on-error (funcall on-error e))))
       :on-close (lambda (c reason)
                   (declare (ignore c reason))
                   (when handler (funcall handler :close nil)))))))
