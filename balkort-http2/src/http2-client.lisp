(in-package #:balkort.http2)

;;; ---- connection pool ----

(defstruct h2-stream
  (stream-id 0)
  (status (list nil))
  (response-headers nil)
  (response-trailers nil)
  (response-body (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
  (delivered (list nil))
  (on-response nil)
  (on-data nil)
  (on-error nil)
  (timer nil)
  (method "GET")
  (path "/")
  (host nil)
  (use-tls nil)
  (cookie-str nil)
  (body nil)
  (conn nil)
  (follow-redirects t)
  (max-redirects 5)
  (retries 0)
  (headers nil)
  (timeout nil)
  (verify t)
  (proxy nil)
  (tls nil))

(defstruct h2-conn
  (host nil)
  (port nil)
  (tcp-conn nil)
  (conn-state nil)
  (buf (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
  (streams (make-hash-table))
  (next-stream-id 1)
  (use-tls nil)
  (closed nil))

(defparameter *h2-pool* (make-hash-table :test 'equal))

(defun %h2-pool-key (host port) (format nil "~A:~A" host port))

(defun %h2-pool-get (host port)
  (let ((key (%h2-pool-key host port)))
    (let ((conn (pop (gethash key *h2-pool*))))
      (when (and conn (h2-conn-closed conn))
        (setf conn nil))
      conn)))

(defun %h2-pool-put (host port conn)
  (when (not (h2-conn-closed conn))
    (let ((key (%h2-pool-key host port)))
      (push conn (gethash key *h2-pool*)))))

(defun %h2-pool-remove (host port conn)
  (let ((key (%h2-pool-key host port)))
    (setf (gethash key *h2-pool*)
          (remove conn (gethash key *h2-pool*) :test #'eq))))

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

(defun %alloc-stream-id (conn)
  (let ((id (h2-conn-next-stream-id conn)))
    (setf (h2-conn-next-stream-id conn) (+ id 2))
    id))

;;; ---- frame processing ----

(defun %process-frames (conn)
  (let ((buf (h2-conn-buf conn))
        (conn-state (h2-conn-conn-state conn)))
    (let ((pos 0)
          (len (length buf)))
      (loop while (< pos len)
            do (let ((hdr (balkort.h2:decode-frame-header buf pos)))
                 (when (null hdr)
                   (return))
                 (let* ((flen (getf hdr :length))
                        (frame-end (+ pos 9 flen)))
                   (when (> frame-end len)
                     (return))
                   (let ((payload (subseq buf (+ pos 9) frame-end))
                         (stream-id (getf hdr :stream-id))
                         (ftype (getf hdr :type))
                         (flags (getf hdr :flags)))
                     (cond
                       ((= ftype 4) nil)
                       ((= ftype 8) nil)
                       ((= ftype 6) nil)
                       ((= ftype 7) (setf (h2-conn-closed conn) t))
                       ((= ftype 3)
                        (let ((stream (gethash stream-id (h2-conn-streams conn))))
                          (when stream
                            (unless (car (h2-stream-delivered stream))
                              (setf (car (h2-stream-delivered stream)) t)
                              (let ((oe (h2-stream-on-error stream)))
                                (when oe
                                  (funcall oe (make-condition 'error
                                                              :format-control "stream reset")))))
                            (remhash stream-id (h2-conn-streams conn)))))
                       ((= ftype 1)
                        (let ((stream (gethash stream-id (h2-conn-streams conn))))
                          (when stream
                            (let* ((hpack-ctx
                                     (balkort.h2stream:http2-connection-hpack-decode-context
                                      conn-state))
                                   (decoded (balkort.hpack:decode-headers hpack-ctx payload)))
                              (dolist (h decoded)
                                (if (string-equal (car h) ":status")
                                    (setf (car (h2-stream-status stream))
                                          (parse-integer (second h)))
                                    (push (cons (first h) (second h))
                                          (h2-stream-response-headers stream))))))))
                       ((= ftype 0)
                        (let ((stream (gethash stream-id (h2-conn-streams conn))))
                          (when stream
                            (loop for b across payload
                                  do (vector-push-extend b (h2-stream-response-body stream)))
                            (when (logtest flags balkort.h2:+flag-end-stream+)
                              (unless (car (h2-stream-delivered stream))
                                (setf (car (h2-stream-delivered stream)) t)
                                (let ((on-data-cb (h2-stream-on-data stream)))
                                  (when on-data-cb
                                    (funcall on-data-cb
                                             (subseq (h2-stream-response-body stream)
                                                     0
                                                     (length (h2-stream-response-body stream))))))
                                (%stream-complete stream conn))))))
                       (t nil))
                     (incf pos (+ 9 flen)))))
      ;; Drop what was consumed. Without this the next read re-parses every
      ;; earlier frame: HPACK blocks are decoded again against a table they
      ;; already updated, and DATA is appended twice.
      (let ((remaining (- (length buf) pos)))
        (if (zerop remaining)
            (setf (fill-pointer buf) 0)
            (let ((tail (subseq buf pos)))
              (setf (fill-pointer buf) 0)
              (loop for b across tail do (vector-push-extend b buf)))))))))

(defun %stream-complete (stream conn)
  (let ((on-resp (h2-stream-on-response stream)))
    (when on-resp
      (funcall on-resp
               (car (h2-stream-status stream))
               (nreverse (copy-list (h2-stream-response-headers stream)))
               (map 'string #'code-char (h2-stream-response-body stream))
               nil)))
  (let ((status (car (h2-stream-status stream))))
    (when (and (h2-stream-follow-redirects stream)
               (member status '(301 302 303 307 308))
               (plusp (h2-stream-max-redirects stream)))
      (let ((loc (cdr (assoc "location" (h2-stream-response-headers stream) :test #'string-equal))))
        (when loc
          (let ((new-url (if (and (> (length loc) 0) (char= (aref loc 0) #\/))
                             (format nil "http://~A:~A~A" (h2-stream-host stream) (h2-conn-port conn) loc)
                             loc)))
            (http2-request (if (= status 303) "GET" (h2-stream-method stream))
                           new-url
                           :headers (if (= status 303) nil (h2-stream-headers stream))
                           :body (if (= status 303) nil (h2-stream-body stream))
                           :on-response (h2-stream-on-response stream)
                           :on-error (h2-stream-on-error stream)
                           :timeout (h2-stream-timeout stream)
                           :cookie-jar nil
                           :verify (h2-stream-verify stream)
                           :on-data (h2-stream-on-data stream)
                           :proxy (h2-stream-proxy stream)
                           :follow-redirects (h2-stream-follow-redirects stream)
                           :max-redirects (1- (h2-stream-max-redirects stream))
                           :retries (h2-stream-retries stream)))))))
  (remhash (h2-stream-stream-id stream) (h2-conn-streams conn))
  (when (zerop (hash-table-count (h2-conn-streams conn)))
    (%h2-pool-put (h2-conn-host conn) (h2-conn-port conn) conn)))

(defun %conn-read-data (conn data)
  (when (h2-conn-closed conn)
    (return-from %conn-read-data nil))
  (if (null data)
      (progn
        (setf (h2-conn-closed conn) t)
        (maphash (lambda (sid stream)
                   (declare (ignore sid))
                   (unless (car (h2-stream-delivered stream))
                     (setf (car (h2-stream-delivered stream)) t)
                     (let ((oe (h2-stream-on-error stream)))
                       (when oe (funcall oe (make-condition 'error :format-control "connection closed"))))))
                 (h2-conn-streams conn))
        (clrhash (h2-conn-streams conn))
        (%h2-pool-remove (h2-conn-host conn) (h2-conn-port conn) conn))
      (progn
        (loop for b across data do (vector-push-extend b (h2-conn-buf conn)))
        (%process-frames conn))))

(defun %send-request (conn stream)
  (let* ((conn-state (h2-conn-conn-state conn))
         (method (h2-stream-method stream))
         (path (h2-stream-path stream))
         (host (h2-stream-host stream))
         (use-tls (h2-stream-use-tls stream))
         (cookie-str (h2-stream-cookie-str stream))
         (body (h2-stream-body stream))
         (stream-id (h2-stream-stream-id stream))
         (sender (if use-tls
                     (lambda (target data) (cl-pnet-tls-client:tls-client-send (h2-conn-tcp-conn conn) data))
                     (lambda (target data) (cl-pnet:send-data (h2-conn-tcp-conn conn) data))))
         (target (h2-conn-tcp-conn conn)))
    (let* ((req-headers
             (append (list (list ":method" method)
                           (list ":path" path)
                           (list ":scheme" (if use-tls "https" "http"))
                           (list ":authority" host))
                     ;; Caller headers were accepted by HTTP2-REQUEST and then
                     ;; ignored, so a request that needed Content-Type (DoH, for
                     ;; one) went out without it. Normalise both shapes: a cons
                     ;; (name . value) and a two-element list (name value).
                     (mapcar (lambda (h)
                               (if (consp (cdr h))
                                   (list (car h) (second h))
                                   (list (car h) (cdr h))))
                             (h2-stream-headers stream))
                     (when cookie-str (list (list "cookie" cookie-str)))))
           (hpack-ctx (balkort.h2stream:http2-connection-hpack-encode-context conn-state))
           (header-block (balkort.hpack:encode-headers hpack-ctx req-headers)))
      (funcall sender target (balkort.h2:encode-frame
                              (balkort.h2:make-frame balkort.h2:+frame-headers+ stream-id header-block
                                                       (if body balkort.h2:+flag-end-headers+
                                                           (logior balkort.h2:+flag-end-headers+ balkort.h2:+flag-end-stream+))))))
    (when body
      (let ((body-bytes (if (stringp body) (map '(vector (unsigned-byte 8)) #'char-code body) body)))
        (funcall sender target (balkort.h2:encode-frame
                                (balkort.h2:make-frame balkort.h2:+frame-data+ stream-id body-bytes
                                                         balkort.h2:+flag-end-stream+)))))))

(defun %h2-send-preface (conn)
  "Send the client connection preface and our SETTINGS on CONN's TLS client."
  (let ((client (h2-conn-tcp-conn conn)))
    (flet ((send (bytes)
             (cl-pnet-tls-client:tls-client-send client bytes)))
      (send (map '(vector (unsigned-byte 8)) #'char-code
                 (concatenate 'string
                              "PRI * HTTP/2.0" (string #\Return) (string #\Newline)
                              (string #\Return) (string #\Newline) "SM"
                              (string #\Return) (string #\Newline)
                              (string #\Return) (string #\Newline))))
      (send (balkort.h2:encode-frame
             (balkort.h2:make-frame
              balkort.h2:+frame-settings+ 0
              (balkort.h2:encode-settings
               (balkort.h2stream:http2-connection-local-settings
                (h2-conn-conn-state conn)))))))))

(defun http2-request-on-client (client method host port path
                                &key headers body on-response on-error on-data
                                     timeout cookie-jar verify
                                     (follow-redirects nil) (max-redirects 0)
                                     (retries 0))
  "Send METHOD PATH to HOST:PORT over the already-open TLS CLIENT whose ALPN
negotiated h2, and return a handler (EVENT ARGUMENT) for :DATA, :ERROR and
:CLOSE. The connection is fresh; the caller owns redirects and pooling."
  (declare (ignore verify retries))
  (let* ((conn (make-h2-conn :host host :port port :use-tls t
                             :tcp-conn client
                             :conn-state (balkort.h2stream:make-http2-connection)))
         (cookie-str (when cookie-jar
                       (let ((jc (gethash host cookie-jar)))
                         (when jc
                           (format nil "~{~A=~A~^; ~}"
                                   (mapcar (lambda (c) (list (first c) (second c)))
                                           jc))))))
         (stream (make-h2-stream
                  :stream-id 1
                  :status (list nil)
                  :response-headers nil
                  :response-body (make-array 0 :element-type '(unsigned-byte 8)
                                               :adjustable t :fill-pointer 0)
                  :delivered (list nil)
                  :on-response on-response
                  :on-data on-data
                  :on-error on-error
                  :method method
                  :path path
                  :host host
                  :use-tls t
                  :cookie-str cookie-str
                  :body body
                  :conn conn
                  :follow-redirects follow-redirects
                  :max-redirects max-redirects
                  :retries retries
                  :headers headers
                  :timeout timeout
                  :verify t)))
    (setf (gethash 1 (h2-conn-streams conn)) stream)
    (when timeout
      (setf (h2-stream-timer stream)
            (cl-pnet:timer-start
             timeout 0
             (lambda ()
               (unless (car (h2-stream-delivered stream))
                 (setf (car (h2-stream-delivered stream)) t)
                 (setf (h2-conn-closed conn) t)
                 (remhash 1 (h2-conn-streams conn))
                 (ignore-errors (cl-pnet-tls-client:tls-client-close client))
                 (when on-error
                   (funcall on-error
                            (make-condition 'error
                                            :format-control "request timeout"))))))))
    (%h2-send-preface conn)
    (%send-request conn stream)
    (lambda (event argument)
      (case event
        (:data (%conn-read-data conn argument))
        (:error
         (setf (h2-conn-closed conn) t)
         (maphash (lambda (sid s)
                    (declare (ignore sid))
                    (unless (car (h2-stream-delivered s))
                      (setf (car (h2-stream-delivered s)) t)
                      (let ((oe (h2-stream-on-error s)))
                        (when oe (funcall oe argument)))))
                  (h2-conn-streams conn))
         (clrhash (h2-conn-streams conn)))
        (:close
         (setf (h2-conn-closed conn) t)
         (when (h2-stream-timer stream)
           (cl-pnet:timer-stop (h2-stream-timer stream))))))))

(defun http2-request (method url &key headers body on-response on-error timeout cookie-jar verify on-data proxy (keep-alive t) (tls nil) (follow-redirects t) (max-redirects 5) (retries 0))
  (declare (ignore keep-alive))
  (multiple-value-bind (scheme host port path) (%parse-url url)
    (let ((use-tls (or tls (string= scheme "https")))
          (cookie-str (when cookie-jar
                        (let ((jc (gethash host cookie-jar)))
                          (when jc
                            (format nil "~{~A=~A~^; ~}" (mapcar (lambda (c) (list (first c) (second c))) jc))))))
          (conn nil)
          (pooled (%h2-pool-get host port))
          (is-new (null pooled)))
      (setf conn (or pooled (make-h2-conn :host host :port port :use-tls use-tls
                                          :conn-state (balkort.h2stream:make-http2-connection))))
      (let ((stream (make-h2-stream
                     :stream-id (%alloc-stream-id conn)
                     :status (list nil)
                     :response-headers nil
                     :response-body (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0)
                     :delivered (list nil)
                     :on-response on-response
                     :on-data on-data
                     :on-error on-error
                     :method method
                     :path path
                     :host host
                     :use-tls use-tls
                     :cookie-str cookie-str
                     :body body
                     :conn conn
                     :follow-redirects follow-redirects
                     :max-redirects max-redirects
                     :retries retries
                     :headers headers
                     :timeout timeout
                     :verify (if verify t nil)
                     :proxy proxy
                     :tls tls)))
        (setf (h2-stream-conn stream) conn)
        (setf (gethash (h2-stream-stream-id stream) (h2-conn-streams conn)) stream)
        (setf (h2-conn-use-tls conn) use-tls)
        (setf (h2-stream-timer stream)
              (when timeout
                (cl-pnet:timer-start timeout 0
                  (lambda ()
                    (unless (car (h2-stream-delivered stream))
                      (setf (car (h2-stream-delivered stream)) t)
                      (when (and on-response (car (h2-stream-status stream)))
                        (funcall on-response (car (h2-stream-status stream))
                                 (nreverse (copy-list (h2-stream-response-headers stream)))
                                 (map 'string #'code-char (h2-stream-response-body stream))))
                      (if (and retries (plusp retries))
                          (http2-request method url :headers headers :body body :on-response on-response :on-error on-error :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :tls tls :follow-redirects follow-redirects :max-redirects max-redirects :retries (1- retries))
                          (progn
                            (when (h2-conn-tcp-conn conn)
                              (if use-tls
                                  (cl-pnet-tls-client:tls-client-close (h2-conn-tcp-conn conn))
                                  (cl-pnet:close-connection (h2-conn-tcp-conn conn))))
                            (when on-error (funcall on-error (make-condition 'error :format-control "request timeout"))))))))))
        (cond
          ((h2-conn-tcp-conn conn)
           ;; Reuse existing connection
           (%send-request conn stream))
          (t
            ;; New connection
           (if use-tls
               (cl-pnet-tls-client:make-tls-client host port
                 :verify-mode (if verify :peer :none)
                 :ca-certificates (when verify (or (probe-file "/etc/ssl/certs/ca-certificates.crt") (probe-file "/etc/pki/tls/certs/ca-bundle.crt")))
                 :alpn (list "h2")
                 :on-open (lambda (c alpn)
                            (declare (ignore alpn))
                            (setf (h2-conn-tcp-conn conn) c)
                            (%h2-send-preface conn)
                            (%send-request conn stream))
                 :on-data (lambda (c data)
                            (%conn-read-data conn data)
                            nil)
                 :on-error (lambda (c e)
                             (declare (ignore c))
                             (setf (h2-conn-closed conn) t)
                             (maphash (lambda (sid s)
                                        (declare (ignore sid))
                                        (unless (car (h2-stream-delivered s))
                                          (setf (car (h2-stream-delivered s)) t)
                                          (let ((oe (h2-stream-on-error s)))
                                            (when oe (funcall oe e)))))
                                      (h2-conn-streams conn))
                             (clrhash (h2-conn-streams conn))
                             (when on-error (funcall on-error e)))
                 :on-close (lambda (c r)
                             (declare (ignore c r))
                             (setf (h2-conn-closed conn) t)
                             (when (h2-stream-timer stream) (cl-pnet:timer-stop (h2-stream-timer stream)))))
               (cl-pnet:tcp-connect host port
                 :on-connect (lambda (c)
                               (setf (h2-conn-tcp-conn conn) c)
                               (let ((sender (lambda (target data) (cl-pnet:send-data target data))))
                                 (funcall sender c (map '(vector (unsigned-byte 8)) #'char-code (concatenate 'string "PRI * HTTP/2.0" (string #\Return) (string #\Newline) (string #\Return) (string #\Newline) "SM" (string #\Return) (string #\Newline) (string #\Return) (string #\Newline))))
                                 (let ((sf (balkort.h2:encode-settings (balkort.h2stream:http2-connection-local-settings (h2-conn-conn-state conn)))))
                                   (funcall sender c (balkort.h2:encode-frame (balkort.h2:make-frame balkort.h2:+frame-settings+ 0 sf))))
                                 (%send-request conn stream)
                                 (cl-pnet:tcp-read c (lambda (data) (%conn-read-data conn data))))
                 :on-error (lambda (e)
                             (setf (h2-conn-closed conn) t)
                             (when (h2-stream-timer stream) (cl-pnet:timer-stop (h2-stream-timer stream)))
                             (maphash (lambda (sid s)
                                        (declare (ignore sid))
                                        (unless (car (h2-stream-delivered s))
                                          (setf (car (h2-stream-delivered s)) t)
                                          (let ((oe (h2-stream-on-error s)))
                                            (when oe (funcall oe e)))))
                                      (h2-conn-streams conn))
                             (clrhash (h2-conn-streams conn))
                             (if (and retries (plusp retries))
                                 (cl-pnet:timer-start 1 0 (lambda ()
                                   (http2-request method url :headers headers :body body :on-response on-response :on-error on-error :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :tls tls :follow-redirects follow-redirects :max-redirects max-redirects :retries (1- retries))))
                                 (when on-error (funcall on-error e)))))))))))))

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

