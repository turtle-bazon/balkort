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
  (tls nil)
  (url nil)
  (cookie-jar nil)
  (ca-certificates nil)
  (server-name nil))

(defstruct h2-conn
  (host nil)
  (port nil)
  (tcp-conn nil)
  (conn-state nil)
  (buf (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
  (streams (make-hash-table))
  (next-stream-id 1)
  (use-tls nil)
  (closed nil)
  ;; HEADERS + CONTINUATION reassembly
  (header-block (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
  (header-stream-id nil)
  (header-end-stream nil))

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

(defun %h2-send-bytes (conn bytes)
  "Write BYTES on CONN, over TLS or cleartext."
  (let ((target (h2-conn-tcp-conn conn)))
    (if (h2-conn-use-tls conn)
        (cl-pnet-tls-client:tls-client-send target bytes)
        (cl-pnet:send-data target bytes))))

(defun %send-frame (conn frame)
  (%h2-send-bytes conn (balkort.h2:encode-frame frame)))

(defun %h2-fail-connection (conn reason)
  "Fail every in-flight stream on CONN and take it out of service."
  (unless (h2-conn-closed conn)
    (setf (h2-conn-closed conn) t)
    (maphash (lambda (sid stream)
               (declare (ignore sid))
               (unless (car (h2-stream-delivered stream))
                 (setf (car (h2-stream-delivered stream)) t)
                 (when (h2-stream-timer stream)
                   (ignore-errors (cl-pnet:timer-stop (h2-stream-timer stream))))
                 (let ((oe (h2-stream-on-error stream)))
                   (when oe (funcall oe reason)))))
             (h2-conn-streams conn))
    (clrhash (h2-conn-streams conn))
    (%h2-pool-remove (h2-conn-host conn) (h2-conn-port conn) conn)
    (let ((target (h2-conn-tcp-conn conn)))
      (when target
        (if (h2-conn-use-tls conn)
            (ignore-errors (cl-pnet-tls-client:tls-client-close target))
            (ignore-errors (cl-pnet:close-connection target)))))))

(defun %h2-abandon-connection (conn)
  "Drop CONN without reporting errors, for a caller that will retry."
  (setf (h2-conn-closed conn) t)
  (maphash (lambda (sid stream)
             (declare (ignore sid))
             (unless (car (h2-stream-delivered stream))
               (setf (car (h2-stream-delivered stream)) t)
               (when (h2-stream-timer stream)
                 (ignore-errors (cl-pnet:timer-stop (h2-stream-timer stream))))))
           (h2-conn-streams conn))
  (clrhash (h2-conn-streams conn))
  (%h2-pool-remove (h2-conn-host conn) (h2-conn-port conn) conn)
  (let ((target (h2-conn-tcp-conn conn)))
    (when target
      (if (h2-conn-use-tls conn)
          (ignore-errors (cl-pnet-tls-client:tls-client-close target))
          (ignore-errors (cl-pnet:close-connection target))))))

(defun %h2-note-window (conn stream-id payload-length)
  "Replenish both receive windows after PAYLOAD-LENGTH octets arrived."
  (when (plusp payload-length)
    (handler-case
        (progn
          (%send-frame conn (balkort.h2:make-frame
                             balkort.h2:+frame-window-update+ 0
                             (balkort.h2:encode-window-update payload-length)))
          (%send-frame conn (balkort.h2:make-frame
                             balkort.h2:+frame-window-update+ stream-id
                             (balkort.h2:encode-window-update payload-length))))
      (error () nil))))

(defun %h2-store-cookies (stream)
  (let ((jar (h2-stream-cookie-jar stream))
        (host (h2-stream-host stream)))
    (when jar
      (dolist (h (h2-stream-response-headers stream))
        (when (string-equal (car h) "set-cookie")
          (let* ((val (cdr h))
                 (eq (position #\= val))
                 (semi (position #\; val)))
            (when eq
              (let ((name (subseq val 0 eq))
                    (value (subseq val (1+ eq) (or semi (length val)))))
                (let ((existing (gethash host jar)))
                  (setf (gethash host jar)
                        (cons (list name (string-trim " " value))
                              (remove name existing :key #'first :test #'string=))))))))))))

(defun %h2-absolute-url (stream)
  (format nil "~A://~A:~A~A"
          (if (h2-stream-use-tls stream) "https" "http")
          (h2-stream-host stream) (h2-conn-port (h2-stream-conn stream))
          (h2-stream-path stream)))

(defun %resolve-location (base location)
  "LOCATION from a redirect, absolute, or resolved against BASE."
  (cond
    ((search "://" location) location)
    (t
     (multiple-value-bind (scheme host port path) (%parse-url base)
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

(defun %retryable-method-p (method)
  (member (string-upcase method) '("GET" "HEAD" "OPTIONS" "TRACE")
          :test #'string=))

(defun %stream-complete (stream conn)
  (let* ((status (car (h2-stream-status stream)))
         (location (and (h2-stream-follow-redirects stream)
                        (member status '(301 302 303 307 308))
                        (plusp (h2-stream-max-redirects stream))
                        (cdr (assoc "location" (h2-stream-response-headers stream)
                                    :test #'string-equal)))))
    (if location
        ;; Follow it without handing the intermediate response to the caller.
        (let ((next-url (%resolve-location (%h2-absolute-url stream) location)))
          (http2-request (if (= status 303) "GET" (h2-stream-method stream))
                         next-url
                         :headers (if (= status 303) nil (h2-stream-headers stream))
                         :body (if (= status 303) nil (h2-stream-body stream))
                         :on-response (h2-stream-on-response stream)
                         :on-error (h2-stream-on-error stream)
                         :timeout (h2-stream-timeout stream)
                         :cookie-jar (h2-stream-cookie-jar stream)
                         :verify (h2-stream-verify stream)
                         :on-data (h2-stream-on-data stream)
                         :proxy (h2-stream-proxy stream)
                         :ca-certificates (h2-stream-ca-certificates stream)
                         :server-name (h2-stream-server-name stream)
                         :follow-redirects (h2-stream-follow-redirects stream)
                         :max-redirects (1- (h2-stream-max-redirects stream))
                         :retries (h2-stream-retries stream)))
        (progn
          (%h2-store-cookies stream)
          (let ((on-resp (h2-stream-on-response stream)))
            (when on-resp
              (funcall on-resp
                       status
                       (nreverse (copy-list (h2-stream-response-headers stream)))
                       (map 'string #'code-char (h2-stream-response-body stream))
                       (nreverse (copy-list (h2-stream-response-trailers stream))))))))
    (remhash (h2-stream-stream-id stream) (h2-conn-streams conn))
    (when (zerop (hash-table-count (h2-conn-streams conn)))
      (%h2-pool-put (h2-conn-host conn) (h2-conn-port conn) conn))))

(defun %process-header-block (conn stream end-stream-p)
  (let* ((conn-state (h2-conn-conn-state conn))
         (hpack-ctx (balkort.h2stream:http2-connection-hpack-decode-context conn-state))
         (decoded (balkort.hpack:decode-headers hpack-ctx (h2-conn-header-block conn))))
    (if (car (h2-stream-status stream))
        ;; A second field section on the same stream is trailers.
        (dolist (h decoded)
          (push (cons (first h) (second h))
                (h2-stream-response-trailers stream)))
        (dolist (h decoded)
          (if (string-equal (car h) ":status")
              (setf (car (h2-stream-status stream))
                    (parse-integer (second h)))
              (push (cons (first h) (second h))
                    (h2-stream-response-headers stream)))))
    (when end-stream-p
      (unless (car (h2-stream-delivered stream))
        (setf (car (h2-stream-delivered stream)) t)
        (when (h2-stream-timer stream)
          (ignore-errors (cl-pnet:timer-stop (h2-stream-timer stream))))
        (%stream-complete stream conn)))))

(defun %reset-header-block (conn payload)
  (let ((block (h2-conn-header-block conn)))
    (setf (fill-pointer block) 0)
    (loop for b across payload do (vector-push-extend b block))
    block))

(defun %process-frames (conn)
  (let ((buf (h2-conn-buf conn)))
    (let ((pos 0) (len (length buf)))
      (loop while (< pos len)
            do (let ((hdr (balkort.h2:decode-frame-header buf pos)))
                 (when (null hdr) (return))
                 (let* ((flen (getf hdr :length))
                        (frame-end (+ pos 9 flen)))
                   (when (> frame-end len) (return))
                   (let ((payload (subseq buf (+ pos 9) frame-end))
                         (stream-id (getf hdr :stream-id))
                         (ftype (getf hdr :type))
                         (flags (getf hdr :flags)))
                     (cond
                       ;; SETTINGS: nothing here depends on the peer's values,
                       ;; but the ACK is required.
                       ((= ftype 4)
                        (unless (logtest flags 1)
                          (handler-case
                              (%send-frame
                               conn (balkort.h2:make-frame
                                     balkort.h2:+frame-settings+ 0 #() 1))
                            (error () nil))))
                       ;; PING: answer with an ACK carrying the same bytes.
                       ((= ftype 6)
                        (unless (logtest flags 1)
                          (handler-case
                              (%send-frame
                               conn (balkort.h2:make-frame
                                     balkort.h2:+frame-ping+ 0 payload 1))
                            (error () nil))))
                       ((= ftype 8) nil)
                       ;; GOAWAY: open streams will not finish, and waiting
                       ;; for their timers is not an answer.
                       ((= ftype 7)
                        (%h2-fail-connection
                         conn (make-condition
                               'error
                               :format-control "connection closed by GOAWAY")))
                       ((= ftype 3)
                        (let ((stream (gethash stream-id (h2-conn-streams conn))))
                          (when stream
                            (unless (car (h2-stream-delivered stream))
                              (setf (car (h2-stream-delivered stream)) t)
                              (let ((oe (h2-stream-on-error stream)))
                                (when oe
                                  (funcall oe
                                           (make-condition
                                            'error
                                            :format-control "stream reset")))))
                            (remhash stream-id (h2-conn-streams conn)))))
                       ((= ftype 1)
                        (let ((stream (gethash stream-id (h2-conn-streams conn))))
                          (when stream
                            (%reset-header-block conn payload)
                            (setf (h2-conn-header-stream-id conn) stream-id
                                  (h2-conn-header-end-stream conn)
                                  (logtest flags balkort.h2:+flag-end-stream+))
                            (when (logtest flags balkort.h2:+flag-end-headers+)
                              (%process-header-block
                               conn stream (h2-conn-header-end-stream conn))
                              (setf (fill-pointer (h2-conn-header-block conn)) 0)))))
                       ((= ftype 9)
                        (when (eql (h2-conn-header-stream-id conn) stream-id)
                          (let ((block (h2-conn-header-block conn)))
                            (loop for b across payload do (vector-push-extend b block))
                            (when (logtest flags balkort.h2:+flag-end-headers+)
                              (let ((stream (gethash stream-id
                                                     (h2-conn-streams conn))))
                                (when stream
                                  (%process-header-block
                                   conn stream (h2-conn-header-end-stream conn))))
                              (setf (fill-pointer block) 0)))))
                       ((= ftype 0)
                        (let ((stream (gethash stream-id (h2-conn-streams conn))))
                          (when stream
                            (when (plusp (length payload))
                              (let ((on-data-cb (h2-stream-on-data stream)))
                                (when on-data-cb
                                  (funcall on-data-cb payload)))
                              (loop for b across payload
                                    do (vector-push-extend
                                        b (h2-stream-response-body stream)))
                              (%h2-note-window conn stream-id (length payload)))
                            (when (logtest flags balkort.h2:+flag-end-stream+)
                              (unless (car (h2-stream-delivered stream))
                                (setf (car (h2-stream-delivered stream)) t)
                                (when (h2-stream-timer stream)
                                  (ignore-errors
                                    (cl-pnet:timer-stop (h2-stream-timer stream))))
                                (%stream-complete stream conn))))))
                       (t nil))
                     (incf pos (+ 9 flen)))))
      ;; Drop what was consumed, or the next read decodes HPACK blocks twice.
      (let ((remaining (- (length buf) pos)))
        (if (zerop remaining)
            (setf (fill-pointer buf) 0)
            (let ((tail (subseq buf pos)))
              (setf (fill-pointer buf) 0)
              (loop for b across tail do (vector-push-extend b buf)))))))))

(defun %conn-read-data (conn data)
  (if (null data)
      (%h2-fail-connection
       conn (make-condition 'error :format-control "connection closed"))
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
  "Send the client connection preface and our SETTINGS on CONN."
  (%h2-send-bytes
   conn
   (map '(vector (unsigned-byte 8)) #'char-code
        (concatenate 'string
                     "PRI * HTTP/2.0" (string #\Return) (string #\Newline)
                     (string #\Return) (string #\Newline) "SM"
                     (string #\Return) (string #\Newline)
                     (string #\Return) (string #\Newline))))
  (%h2-send-bytes
   conn
   (balkort.h2:encode-frame
    (balkort.h2:make-frame
     balkort.h2:+frame-settings+ 0
     (balkort.h2:encode-settings
      (balkort.h2stream:http2-connection-local-settings
       (h2-conn-conn-state conn)))))))

(defun %cookie-str (cookie-jar host)
  (when cookie-jar
    (let ((jc (gethash host cookie-jar)))
      (when jc
        (format nil "~:{~A=~A~^; ~}"
                (mapcar (lambda (c) (list (first c) (second c))) jc))))))

(defun http2-request-on-client (client method host port path
                                &key headers body on-response on-error on-data
                                     timeout cookie-jar verify
                                     (follow-redirects nil) (max-redirects 0)
                                     (retries 0))
  "Send METHOD PATH to HOST:PORT over the already-open TLS CLIENT whose ALPN
negotiated h2, and return a handler (EVENT ARGUMENT) for :DATA, :ERROR and
:CLOSE. The connection is fresh; the caller owns redirects and pooling."
  (declare (ignore verify))
  (let* ((conn (make-h2-conn :host host :port port :use-tls t
                             :tcp-conn client
                             :conn-state (balkort.h2stream:make-http2-connection)))
         (stream (make-h2-stream
                  :stream-id 1
                  :status (list nil)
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
                  :cookie-str (%cookie-str cookie-jar host)
                  :cookie-jar cookie-jar
                  :url (format nil "https://~A:~A~A" host port path)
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
                 (%h2-abandon-connection conn)
                 (when on-error
                   (funcall on-error
                            (make-condition 'error
                                            :format-control "request timeout"))))))))
    (%h2-send-preface conn)
    (%send-request conn stream)
    (lambda (event argument)
      (case event
        (:data (%conn-read-data conn argument))
        (:error (%h2-fail-connection conn argument))
        (:close (unless (h2-conn-closed conn)
                  (%h2-fail-connection
                   conn (make-condition 'error
                                        :format-control "connection closed"))))))))

(defun http2-request (method url &key headers body on-response on-error
                                   timeout cookie-jar verify on-data proxy
                                   (keep-alive t) (tls nil)
                                   (follow-redirects t) (max-redirects 5)
                                   (retries 0) ca-certificates server-name
                                   connect-address)
  (declare (ignore keep-alive))
  (multiple-value-bind (scheme host port path) (%parse-url url)
    (when (and (null connect-address)
               (not (balkort.resolve:numeric-address-p host)))
      (return-from http2-request
        (balkort.resolve:resolve-host
         host
         (lambda (address)
           (http2-request method url
                          :headers headers :body body
                          :on-response on-response :on-error on-error
                          :timeout timeout :cookie-jar cookie-jar
                          :verify verify :on-data on-data :proxy proxy
                          :keep-alive keep-alive :tls tls
                          :follow-redirects follow-redirects
                          :max-redirects max-redirects :retries retries
                          :ca-certificates ca-certificates
                          :server-name server-name
                          :connect-address address))
         (lambda (e) (when on-error (funcall on-error e))))))
    (let* ((use-tls (or tls (string= scheme "https")))
           (conn (or (%h2-pool-get host port)
                     (make-h2-conn
                      :host host :port port :use-tls use-tls
                      :conn-state (balkort.h2stream:make-http2-connection))))
           (new-connection (null (h2-conn-tcp-conn conn)))
           (stream (make-h2-stream
                    :stream-id (%alloc-stream-id conn)
                    :status (list nil)
                    :response-body (make-array 0 :element-type '(unsigned-byte 8)
                                                 :adjustable t :fill-pointer 0)
                    :delivered (list nil)
                    :on-response on-response
                    :on-data on-data
                    :on-error on-error
                    :method method
                    :path path
                    :host host
                    :use-tls use-tls
                    :cookie-str (%cookie-str cookie-jar host)
                    :cookie-jar cookie-jar
                    :url url
                    :body body
                    :conn conn
                    :follow-redirects follow-redirects
                    :max-redirects max-redirects
                    :retries retries
                    :headers headers
                    :timeout timeout
                    :verify (if verify t nil)
                    :proxy proxy
                    :tls tls
                    :ca-certificates ca-certificates
                    :server-name server-name)))
      (setf (gethash (h2-stream-stream-id stream) (h2-conn-streams conn)) stream)
      (setf (h2-conn-use-tls conn) use-tls)
      (labels ((retry-or-fail (reason)
                 (if (and (plusp retries)
                          (%retryable-method-p method)
                          (<= (hash-table-count (h2-conn-streams conn)) 1))
                     (progn
                       (%h2-abandon-connection conn)
                       (cl-pnet:timer-start
                        1 0
                        (lambda ()
                          (http2-request
                           method url
                           :headers headers :body body
                           :on-response on-response :on-error on-error
                           :timeout timeout :cookie-jar cookie-jar
                           :verify verify :on-data on-data :proxy proxy
                           :tls tls :follow-redirects follow-redirects
                           :max-redirects max-redirects
                           :retries (1- retries)
                           :ca-certificates ca-certificates
                           :server-name server-name))))
                     (%h2-fail-connection conn reason))))
        (setf (h2-stream-timer stream)
              (when timeout
                (cl-pnet:timer-start
                 timeout 0
                 (lambda ()
                   (unless (car (h2-stream-delivered stream))
                     (let ((reason (make-condition 'error
                                                   :format-control "request timeout")))
                       (if (and (plusp retries)
                                (%retryable-method-p method)
                                (<= (hash-table-count (h2-conn-streams conn)) 1))
                           (progn
                             (%h2-abandon-connection conn)
                             (cl-pnet:timer-start
                              1 0
                              (lambda ()
                                (http2-request
                                 method url
                                 :headers headers :body body
                                 :on-response on-response :on-error on-error
                                 :timeout timeout :cookie-jar cookie-jar
                                 :verify verify :on-data on-data :proxy proxy
                                 :tls tls :follow-redirects follow-redirects
                                 :max-redirects max-redirects
                                 :retries (1- retries)
                                 :ca-certificates ca-certificates
                                 :server-name server-name))))
                           (%h2-fail-connection conn reason))))))))
        (cond
          ((not new-connection)
           (%send-request conn stream))
          (use-tls
           (cl-pnet-tls-client:make-tls-client
            (or connect-address host) port
            :verify-mode (if verify :peer :none)
            :ca-certificates
            (when verify
              (or ca-certificates
                  (probe-file "/etc/ssl/certs/ca-certificates.crt")
                  (probe-file "/etc/pki/tls/certs/ca-bundle.crt")))
            :hostname (or server-name host)
            :alpn (list "h2")
            :on-open (lambda (c alpn)
                       (declare (ignore alpn))
                       (setf (h2-conn-tcp-conn conn) c)
                       (%h2-send-preface conn)
                       (%send-request conn stream))
            :on-data (lambda (c data)
                       (declare (ignore c))
                       (%conn-read-data conn data)
                       nil)
            :on-error (lambda (c e)
                        (declare (ignore c))
                        (retry-or-fail e))
            :on-close (lambda (c r)
                        (declare (ignore c r))
                        (unless (h2-conn-closed conn)
                          (%h2-fail-connection
                           conn (make-condition
                                 'error
                                 :format-control "connection closed"))))))
          (t
           (cl-pnet:tcp-connect
            (or connect-address host) port
            :on-connect (lambda (c)
                          (setf (h2-conn-tcp-conn conn) c)
                          (%h2-send-preface conn)
                          (%send-request conn stream)
                          (cl-pnet:tcp-read
                           c (lambda (data) (%conn-read-data conn data))))
            :on-error (lambda (e) (retry-or-fail e)))))))))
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

