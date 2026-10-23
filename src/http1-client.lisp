(in-package #:balkort.http1)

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

(defun %build-request (method path headers host body)
  (let ((lines (list (format nil "~A ~A HTTP/1.1" method path)
                     (format nil "Host: ~A" host)
                     "Connection: close")))
    (dolist (h headers)
      (push (format nil "~A: ~A" (car h) (cdr h)) lines))
    (when body
      (push (format nil "Content-Length: ~A" (length body)) lines))
    (setf lines (nreverse lines))
    (concatenate 'string (format nil "~{~A~%~}~%" lines)
                 (if body (if (stringp body) body (map 'string #'code-char body)) ""))))

(defun %http1-request-raw (method url &key headers body on-response on-error timeout)
  (multiple-value-bind (scheme host port path) (%parse-url url)
    (declare (ignore scheme))
    (cl-pnet:tcp-connect host port
      :on-connect (lambda (conn)
                    (let ((req (%build-request method path headers host body)))
                      (cl-pnet:send-data conn (map '(vector (unsigned-byte 8)) #'char-code req))
                      (let ((buf (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
                            (delivered nil)
                            (timer (when timeout (cl-pnet:timer-start timeout 0
                                                  (lambda ()
                                                    (unless delivered
                                                      (setf delivered t)
                                                      (cl-pnet:close-connection conn)
                                                      (when on-error (funcall on-error (make-condition 'error :format-control "request timeout")))))))))
                        (declare (ignore timer))
                        (cl-pnet:tcp-read conn
                          (lambda (data)
                            (cond
                              ((null data)
                               (cl-pnet:tcp-close conn)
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
                                   (when on-response
                                     (funcall on-response status (nreverse resp-headers) body-str)))))
                              (t
                               (loop for b across data do (vector-push-extend b buf))
                               ;; try to deliver when headers complete and body fully received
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
                                       (cl-pnet:tcp-close conn)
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
                                         (when on-response
                                           (funcall on-response status (nreverse resp-headers) body-str)))))))))))))
      :on-error (lambda (e)
                  (when on-error (funcall on-error e)))))))


(defun http1-request (method url &key headers body on-response on-error
                      (follow-redirects t) (max-redirects 5) timeout)
  "Async HTTP/1.1 request, following redirects when FOLLOW-REDIRECTS."
  (labels ((do-req (m u hdrs bd depth)
             (%http1-request-raw m u
               :headers hdrs :body bd :timeout timeout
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
                                                (1- depth))
                                        (when on-response (funcall on-response status resp-headers body))))
                                  (when on-response (funcall on-response status resp-headers body))))
               :on-error on-error)))
    (do-req method url headers body max-redirects)))
