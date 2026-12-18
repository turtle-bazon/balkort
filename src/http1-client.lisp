(in-package #:balkort.http1)

;;; ---- connection pool (keep-alive) ----

(defparameter *http1-pools*
  (cl-cht:make-cht :test 'eq :size 16 :mode :auto)
  "Caller thread -> that thread's idle-connection table.

A connection belongs to the event loop that created it. Pooling across psps
worker loops would hand a connection to a thread whose loop does not own its
read callback, so each caller keeps its own pool.")

;;; Cancelling a request (BALKORT:CANCEL-REQUEST)
;;;
;;; HTTP-REQUEST returns a REQUEST-HANDLE and binds *REQUEST-HANDLE* while it
;;; starts the exchange. Each stage that owns a transport records how to abort
;;; it (NOTE-REQUEST-ABORT), and each stage that continues later in a callback
;;; captured the handle and binds it again there. A cancel runs the newest
;;; abort and stops every callback the caller gave.

(defstruct request-handle
  (cancelled nil)
  (abort nil))

(defvar *request-handle* nil
  "The handle of the request being started, or NIL.")

(defun note-request-abort (fn)
  "FN closes the transport of the request being started; a cancel calls it.
A request cancelled already is aborted at once."
  (let ((h *request-handle*))
    (when h
      (if (request-handle-cancelled h)
          (ignore-errors (funcall fn))
          (setf (request-handle-abort h) fn)))))

(defun %request-cancelled-p (h)
  (and h (request-handle-cancelled h)))

(defun %current-thread ()
  (bt:current-thread))

(defun %pool-for (owner)
  (or (cl-cht:cht-gethash owner *http1-pools*)
      (setf (cl-cht:cht-gethash owner *http1-pools*)
            (make-hash-table :test 'equal))))

(defun %pool-key (host port)
  (format nil "~A:~A" host port))

(defun %pool-get (host port owner)
  "Get an idle connection from OWNER's pool, or NIL."
  (let* ((key (%pool-key host port))
         (pool (%pool-for owner))
         (conn (pop (gethash key pool))))
    (when conn
      ;; A closed head is dropped; the rest of the list stays usable.
      (unless (cl-pnet:connection-closed conn)
        conn))))

(defun %pool-put (host port conn owner)
  (let ((pool (%pool-for owner)))
    (push conn (gethash (%pool-key host port) pool))))

(defun %pool-remove (host port conn owner)
  (let ((pool (%pool-for owner)))
    (setf (gethash (%pool-key host port) pool)
          (remove conn (gethash (%pool-key host port) pool) :test #'eq))))

(defun %connection-token-p (value token)
  "True when the comma-separated Connection header VALUE lists TOKEN."
  (and value
       (some (lambda (part) (string-equal (string-trim " " part) token))
             (%split #\, value))))

(defun %keep-alive-p (resp-headers keep-alive &optional version)
  "True when the connection may carry another request. HTTP/1.1 persists
unless the response says Connection: close; HTTP/1.0 (and an unknown
version) closes unless it says Connection: keep-alive (RFC 9112 9.3)."
  (and keep-alive
       (let ((ka (cdr (assoc "connection" resp-headers :test #'string-equal))))
         (if (and version (string-equal version "HTTP/1.1"))
             (not (%connection-token-p ka "close"))
             (%connection-token-p ka "keep-alive")))))

(defun %process-response-headers (resp-headers cookie-jar host)
  "Update the cookie jar from response headers."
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
  (let ((scheme "http")
        (rest url))
    (when (search "://" url)
      (setf scheme (string-downcase (subseq url 0 (search "://" url)))
            rest (subseq url (+ (search "://" url) 3))))
    (let* ((slash (position #\/ rest))
           (hostport (if slash (subseq rest 0 slash) rest))
           (path (if slash (subseq rest slash) "/"))
           (colon (position #\: hostport))
           (host (if colon (subseq hostport 0 colon) hostport))
           (port (if colon (parse-integer (subseq hostport (1+ colon)))
                     (if (string= scheme "https") 443 80))))
      (values scheme host port (if (string= path "") "/" path)))))

(defun %resolve-location (base location)
  "LOCATION from a redirect, as an absolute URL, using BASE for the origin
and for the directory of a path-relative target."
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

(defun %split (delim seq)
  (let ((result nil) (start 0))
    (loop for i from 0 to (length seq)
          do (when (or (= i (length seq)) (char= (char seq i) delim))
               (push (subseq seq start i) result)
               (setf start (1+ i))))
    (nreverse result)))

(defun %build-request (method path headers host body &key keep-alive)
  "Serialize an HTTP/1.1 request via cl-http1-codec. Returns octets."
  (let* ((body-octets (cond
                        ((null body) nil)
                        ;; UTF-8: CHAR-CODE failed on any character above
                        ;; 255 and sent 128-255 as Latin-1
                        ((stringp body) (flexi-streams:string-to-octets body :external-format :utf-8))
                        (t body)))
         (all-headers (append (list (cons "Host" host)
                                    (cons "Connection" (if keep-alive "keep-alive" "close")))
                              headers))
         (req (cl-http1-codec:%make-http-request
               :method (string method)
               :uri path
               :version-major 1 :version-minor 1
               :headers all-headers
               :body body-octets)))
    (cl-http1-codec:serialize-http-request req)))

;;; ---- response framing ----

(defparameter +crlf+ (vector 13 10))
(defparameter +crlfcrlf+ (vector 13 10 13 10))

(defun %octets-string (octets)
  (map 'string #'code-char octets))

(defun %copy-body-octets (body)
  "BODY as a fresh simple octet vector, without a string round trip."
  (let ((out (make-array (length body) :element-type '(unsigned-byte 8))))
    (replace out body)
    out))

(defun make-http1-response-parser (method &key on-head on-body on-complete on-error
                                            raw-body)
  "Return (lambda (octets eof-p)) that parses one HTTP/1.1 response.

ON-BODY gets decoded entity octets as they arrive. ON-COMPLETE gets (status
headers body version) once the framing says the message is whole, without
waiting for the peer to close; VERSION is the status line's protocol, e.g.
\"HTTP/1.1\". BODY is a latin-1 string unless RAW-BODY is true, in which
case it is the exact wire octets as an octet vector. ON-ERROR gets a reason
for a malformed message or for a peer that closed before the message was
whole. HEAD, 1xx, 204 and 304 carry no body regardless of Content-Length;
chunked and close-delimited bodies are handled."
  (let ((state :head)
        (buf (make-array 0 :element-type '(unsigned-byte 8)
                           :adjustable t :fill-pointer 0))
        (status nil)
        (version nil)
        (headers nil)
        (remaining 0)
        (body (make-array 0 :element-type '(unsigned-byte 8)
                            :adjustable t :fill-pointer 0))
        (done nil))
    (labels ((fail (reason)
               (unless done
                 (setf done t)
                 (when on-error (funcall on-error reason))))
             (append-body (octets)
               (loop for b across octets do (vector-push-extend b body))
               (when (and on-body (plusp (length octets)))
                 (funcall on-body octets)))
             (complete ()
               (unless done
                 (setf done t)
                 (when on-complete
                   (funcall on-complete status headers
                            (if raw-body
                                (%copy-body-octets body)
                                (%octets-string body))
                            version))))
             (consume (n)
               (let ((rest (subseq buf n)))
                 (setf (fill-pointer buf) 0)
                 (loop for b across rest do (vector-push-extend b buf))))
             (feed-length ()
               (when (and (not done) (plusp remaining) (plusp (length buf)))
                 (let ((n (min remaining (length buf))))
                   (append-body (subseq buf 0 n))
                   (consume n)
                   (decf remaining n)
                   (when (zerop remaining) (complete)))))
             (feed-close ()
               (when (and (not done) (plusp (length buf)))
                 (let ((n (length buf)))
                   (append-body (subseq buf 0 n))
                   (consume n))))
             (feed-chunks ()
               (loop while (not done)
                     do (case state
                          (:chunk-size
                           (let ((line-end (search +crlf+ buf)))
                             (unless line-end (return))
                             (let* ((line (%octets-string (subseq buf 0 line-end)))
                                    (semi (position #\; line))
                                    (size (parse-integer line :end semi :radix 16
                                                              :junk-allowed t)))
                               (unless size (fail "bad chunk size") (return))
                               (consume (+ line-end 2))
                               (if (zerop size)
                                   (setf state :trailer)
                                   (setf state :chunk-data remaining size)))))
                          (:chunk-data
                           (unless (plusp (length buf)) (return))
                           (let ((n (min remaining (length buf))))
                             (append-body (subseq buf 0 n))
                             (consume n)
                             (decf remaining n)
                             (when (zerop remaining) (setf state :chunk-crlf))))
                          (:chunk-crlf
                           (when (< (length buf) 2) (return))
                           (consume 2)
                           (setf state :chunk-size))
                          (:trailer
                           (cond
                             ((and (>= (length buf) 2)
                                   (= (aref buf 0) 13) (= (aref buf 1) 10))
                              (consume 2) (complete))
                             (t
                              (let ((end (search +crlfcrlf+ buf)))
                                (if end
                                    (progn (consume (+ end 4)) (complete))
                                    (return))))))
                          (t (return)))))
             (feed-head ()
               (let ((sep (search +crlfcrlf+ buf)))
                 (when sep
                   (let* ((head (%octets-string (subseq buf 0 sep)))
                          (lines (mapcar (lambda (line)
                                           (string-right-trim '(#\Return) line))
                                         (%split #\Newline head)))
                          (parts (%split #\Space (first lines)))
                          (code (handler-case (parse-integer (second parts))
                                  (error () nil))))
                     (unless code
                       (fail "bad status line")
                       (return-from feed-head))
                     ;; 1xx is an interim response: it has no body and the
                     ;; final response follows. Discard it and read the next
                     ;; head, which may already be in the buffer. 101 is a
                     ;; protocol switch, not an interim response.
                     (when (and (>= code 100) (< code 200) (/= code 101))
                       (consume (+ sep 4))
                       (feed-head)
                       (return-from feed-head))
                     (setf status code
                           version (first parts)
                           headers (loop for line in (rest lines)
                                         for colon = (position #\: line)
                                         when colon
                                           collect (cons (string-trim " " (subseq line 0 colon))
                                                         (string-trim " " (subseq line (1+ colon))))))
                     (consume (+ sep 4))
                     (let* ((content-length (cdr (assoc "content-length" headers
                                                        :test #'string-equal)))
                            (transfer-encoding (cdr (assoc "transfer-encoding" headers
                                                           :test #'string-equal)))
                            (no-body (or (string-equal method "HEAD")
                                         (and (>= code 100) (< code 200))
                                         (= code 204)
                                         (= code 304))))
                       (cond
                         (no-body (setf state :none))
                         ((and transfer-encoding
                               (search "chunked" transfer-encoding :test #'char-equal))
                          (setf state :chunk-size))
                         (content-length
                          (setf state :length
                                remaining (or (parse-integer content-length
                                                             :junk-allowed t)
                                              0)))
                         (t (setf state :close)))
                       (when on-head (funcall on-head status headers))
                       (case state
                         (:none (complete))
                         (:length (when (zerop remaining) (complete))
                                  (feed-length))
                         (:chunk-size (feed-chunks))
                         (:close (feed-close))))))))
             (feed (octets eof)
               (unless done
                 (when octets
                   (loop for b across octets do (vector-push-extend b buf)))
                 (case state
                   (:head (feed-head)
                          (when (and eof (not done))
                            (fail "connection closed before the response head")))
                   (:length (feed-length)
                            (when (and eof (not done))
                              (fail "connection closed before the response body was complete")))
                   (:none nil)
                   (:close (feed-close)
                           (when (and eof (not done)) (complete)))
                   ((:chunk-size :chunk-data :chunk-crlf :trailer)
                    (feed-chunks)
                    (when (and eof (not done)) (fail "truncated chunked body")))))))
      #'feed)))

;;; ---- request paths ----

(defun %request-cookie-header (cookie-jar host)
  (let ((jar-cookies (when cookie-jar (gethash host cookie-jar))))
    (when jar-cookies
      (cons "Cookie" (format nil "~:{~A=~A~^; ~}"
                             (loop for (n v) in jar-cookies
                                   collect (list n v)))))))

(defun %http1-do-request (conn host port method path headers body
                          on-response on-error timeout cookie-jar verify
                          on-data keep-alive owner &key on-stale raw-response-body)
  "Send a request on CONN and feed the response through the framing parser.

ON-STALE, given for a connection taken from the pool, is called instead of
ON-ERROR when the connection fails before any response byte arrives: the
peer closed it while it sat idle, so the request never reached a live
server and is resent on a fresh connection."
  (declare (ignore verify))
  (let* ((cookie-header (%request-cookie-header cookie-jar host))
         (all-headers (if cookie-header (append headers (list cookie-header)) headers))
         (req (%build-request method path all-headers host body :keep-alive keep-alive))
         (delivered nil)
         (received nil)
         (timer nil)
         (parser nil))
    (labels ((fail-request (reason)
               (unless delivered
                 (setf delivered t)
                 (when timer (ignore-errors (cl-pnet:timer-stop timer)))
                 (%pool-remove host port conn owner)
                 (cl-pnet:close-connection conn)
                 (if (and on-stale (not received))
                     (funcall on-stale)
                     (when on-error (funcall on-error reason))))))
    (setf parser
          (make-http1-response-parser
                  method
                  :raw-body raw-response-body
                  :on-body (lambda (octets)
                             (when on-data (funcall on-data octets)))
                  :on-complete
                  (lambda (status resp-headers body-str &optional version)
                    (unless delivered
                      (setf delivered t)
                      (when timer (ignore-errors (cl-pnet:timer-stop timer)))
                      (%process-response-headers resp-headers cookie-jar host)
                      (if (%keep-alive-p resp-headers keep-alive version)
                          (%pool-put host port conn owner)
                          (cl-pnet:close-connection conn))
                      (when on-response
                        (funcall on-response status resp-headers body-str))))
                  :on-error
                  (lambda (reason)
                    (fail-request reason))))
    (setf timer
          (when timeout
            (cl-pnet:timer-start
             timeout 0
             (lambda ()
               (unless delivered
                 (setf delivered t)
                 (%pool-remove host port conn owner)
                 (cl-pnet:close-connection conn)
                 (when on-error
                   (funcall on-error
                            (make-condition 'simple-error
                                            :format-control "request timeout"))))))))
    (note-request-abort (lambda ()
                          (unless delivered
                            (setf delivered t)
                            (when timer (ignore-errors (cl-pnet:timer-stop timer)))
                            (%pool-remove host port conn owner)
                            (cl-pnet:close-connection conn))))
    ;; Install the reader before sending. On a kept-alive connection the
    ;; previous request's reader is still attached until this replaces it, and
    ;; a response that arrives first would be consumed by the finished parser
    ;; and lost.
    (cl-pnet:tcp-read conn
                      (lambda (data)
                        (if (null data)
                            (progn (funcall parser nil t)
                                   (cl-pnet:close-connection conn))
                            (progn (setf received t)
                                   (funcall parser data nil)))))
    (cl-pnet:send-data conn req
                       :on-error (lambda (e) (fail-request e))))))

(defun %http1-request-raw (method url &key headers body on-response on-error
                                      timeout cookie-jar verify on-data proxy
                                      (keep-alive t) ca-certificates server-name
                                      connect-address connect-addresses resolver
                                      raw-response-body)
  (multiple-value-bind (scheme host0 port0 path0) (%parse-url url)
    (let* ((px (or proxy (uiop:getenv "HTTP_PROXY") (uiop:getenv "http_proxy")))
           (use-px (and px (string= scheme "http")))
           (phost (if use-px (nth-value 1 (%parse-url px)) host0))
           (pport (if use-px (nth-value 2 (%parse-url px)) port0))
           (host (if use-px phost host0))
           (port (if use-px pport port0))
           (path (if use-px url path0)))
      ;; A name goes to the resolver; the answer comes back on the loop and
      ;; this function re-enters with CONNECT-ADDRESS set.  The resolver
      ;; hands over every address it found: a name that has both an IPv6
      ;; and an IPv4 record may point at a peer listening on only one, so
      ;; CONNECT-ADDRESSES keeps the rest for the connection to try when
      ;; the first is refused.
      (when (and (null connect-address)
                 (not (burzay:numeric-address-p host)))
        (return-from %http1-request-raw
          (burzay:resolve-host-addresses
           host
           (let ((h *request-handle*))
             (lambda (addresses)
               (unless (%request-cancelled-p h)
                 (let ((*request-handle* h))
                   (%http1-request-raw method url
                                       :headers headers :body body
                                       :on-response on-response :on-error on-error
                                       :timeout timeout :cookie-jar cookie-jar
                                       :verify verify :on-data on-data :proxy proxy
                                       :keep-alive keep-alive
                                       :ca-certificates ca-certificates
                                       :server-name server-name
                                       :connect-address (first addresses)
                                       :connect-addresses (rest addresses)
                                       :resolver resolver
                                       :raw-response-body raw-response-body)))))
           (lambda (e) (when on-error (funcall on-error e)))
           :resolver resolver)))
      (let ((connect-host (or connect-address host))
            (owner (%current-thread)))
        (when (string= scheme "https")
          (return-from %http1-request-raw
            (%http1-request-https method url
                                  :headers headers :body body
                                  :on-response on-response :on-error on-error
                                  :timeout timeout :cookie-jar cookie-jar
                                  :verify verify :proxy proxy :on-data on-data
                                  :ca-certificates ca-certificates
                                  :server-name server-name
                                  :connect-address connect-address
                                  :connect-addresses connect-addresses
                                  :resolver resolver
                                  :raw-response-body raw-response-body)))
        (let ((pooled (when keep-alive (%pool-get host port owner)))
              (h *request-handle*))
          (labels ((try-next-address ()
                     (when (and connect-addresses
                                (not (%request-cancelled-p h)))
                       (let ((*request-handle* h))
                         (%http1-request-raw method url
                                             :headers headers :body body
                                             :on-response on-response :on-error on-error
                                             :timeout timeout :cookie-jar cookie-jar
                                             :verify verify :on-data on-data :proxy proxy
                                             :keep-alive keep-alive
                                             :ca-certificates ca-certificates
                                             :server-name server-name
                                             :connect-address (first connect-addresses)
                                             :connect-addresses (rest connect-addresses)
                                             :resolver resolver
                                             :raw-response-body raw-response-body))))
                   (connect-fresh ()
                   (cl-pnet:tcp-connect connect-host port
                    :on-connect (lambda (conn)
                                  (if (%request-cancelled-p h)
                                      (cl-pnet:close-connection conn)
                                      (let ((*request-handle* h))
                                        (%http1-do-request conn host port method path headers body
                                                           on-response on-error timeout cookie-jar
                                                           verify on-data keep-alive owner
                                                           :raw-response-body raw-response-body))))
                    :on-error (lambda (e)
                                (if connect-addresses
                                    (try-next-address)
                                    (when on-error (funcall on-error e)))))))
            (if pooled
                (%http1-do-request pooled host port method path headers body
                                   on-response on-error timeout cookie-jar verify
                                   on-data keep-alive owner
                                   :raw-response-body raw-response-body
                                   :on-stale (lambda ()
                                               (unless (%request-cancelled-p h)
                                                 (let ((*request-handle* h))
                                                   (connect-fresh)))))
                (connect-fresh))))))))

(defun %retryable-method-p (method)
  "Requests safe to resend after a failure: methods with no side effects."
  (member (string-upcase method) '("GET" "HEAD" "OPTIONS" "TRACE")
          :test #'string=))

(defun http1-request (method url &key headers body on-response on-error
                                 (follow-redirects t) (max-redirects 5)
                                 timeout cookie-jar (verify t) on-data proxy
                                 (keep-alive t) (retries 0) ca-certificates
                                 server-name resolver raw-response-body)
  "Async HTTP/1.1 request, following redirects when FOLLOW-REDIRECTS."
  (let ((h *request-handle*))
  (labels ((do-req (m u hdrs bd depth attempt)
            (unless (%request-cancelled-p h)
             (let ((*request-handle* h))
             (%http1-request-raw m u
               :headers hdrs :body bd :timeout timeout :cookie-jar cookie-jar
               :verify verify :on-data on-data :proxy proxy
               :keep-alive keep-alive
               :ca-certificates ca-certificates :server-name server-name
               :resolver resolver
               :raw-response-body raw-response-body
               :on-response
               (lambda (status resp-headers body)
                 (if (and follow-redirects
                          (member status '(301 302 303 307 308))
                          (plusp depth))
                     (let ((loc (cdr (assoc "location" resp-headers
                                            :test #'string-equal))))
                       (if loc
                           (do-req (if (= status 303) "GET" m)
                                   (%resolve-location u loc)
                                   (if (= status 303) nil hdrs)
                                   (if (= status 303) nil bd)
                                   (1- depth)
                                   attempt)
                           (when on-response
                             (funcall on-response status resp-headers body))))
                     (when on-response
                       (funcall on-response status resp-headers body))))
               :on-error
               (lambda (e)
                 (if (and (< attempt retries) (%retryable-method-p m))
                     (cl-pnet:timer-start 1 0 (lambda ()
                                                (do-req m u hdrs bd depth (1+ attempt))))
                     (when on-error (funcall on-error e)))))))))
    (do-req method url headers body max-redirects 0))))

(defun http1-request-on-client (client method host port path
                                &key headers body on-response on-error on-data
                                     timeout cookie-jar verify keep-alive
                                     raw-response-body)
  "Send METHOD PATH over the already-open TLS CLIENT (ALPN http/1.1) and
return a handler (EVENT ARGUMENT) for :DATA, :ERROR and :CLOSE. The caller
owns redirects and pooling."
  (declare (ignore verify keep-alive))
  ;; Host carries the port when it is not the scheme default: this is the
  ;; TLS path, so the default is 443 (RFC 9110 4.3.4, 7.2). The cookie jar
  ;; keys on the origin host name, so it keeps HOST alone.
  (let* ((host-hdr (if (or (null port) (eql port 443))
                       host
                       (format nil "~A:~A" host port)))
         (cookie-header (%request-cookie-header cookie-jar host))
         (all-headers (if cookie-header (append headers (list cookie-header)) headers))
         (req (%build-request method path all-headers host-hdr body))
         (delivered nil)
         (timer nil)
         (parser (make-http1-response-parser
                  method
                  :raw-body raw-response-body
                  :on-body (lambda (octets)
                             (when on-data (funcall on-data octets)))
                  :on-complete
                  (lambda (status resp-headers body-str &optional version)
                    (declare (ignore version))
                    (unless delivered
                      (setf delivered t)
                      (when timer (ignore-errors (cl-pnet:timer-stop timer)))
                      (%process-response-headers resp-headers cookie-jar host)
                      (when on-response
                        (funcall on-response status resp-headers body-str))))
                  :on-error
                  (lambda (reason)
                    (unless delivered
                      (setf delivered t)
                      (when timer (ignore-errors (cl-pnet:timer-stop timer)))
                      (when on-error (funcall on-error reason)))))))
    (setf timer
          (when timeout
            (cl-pnet:timer-start
             timeout 0
             (lambda ()
               (unless delivered
                 (setf delivered t)
                 (ignore-errors (cl-pnet-tls-client:tls-client-close client))
                 (when on-error
                   (funcall on-error
                            (make-condition 'simple-error
                                            :format-control "request timeout"))))))))
    (cl-pnet-tls-client:tls-client-send client req)
    (lambda (event argument)
      (case event
        (:data (funcall parser argument nil))
        (:error
         (unless delivered
           (setf delivered t)
           (when timer (ignore-errors (cl-pnet:timer-stop timer)))
           (when on-error (funcall on-error argument))))
        (:close (funcall parser nil t))))))

(defun %http1-request-https (method url &key headers body on-response on-error
                                        timeout cookie-jar verify proxy on-data
                                        ca-certificates server-name
                                        connect-address connect-addresses resolver
                                        raw-response-body)
  "HTTPS/1.1 variant of %http1-request-raw: negotiate http/1.1 explicitly."
  (declare (ignore proxy))
  ;; RESOLVER is not used here: %http1-request-raw already ran the
  ;; resolution before calling in, passing the answer as CONNECT-ADDRESS.
  (declare (ignore resolver))
  (multiple-value-bind (scheme host port path) (%parse-url url)
    (declare (ignore scheme))
    (let ((handler nil)
          (h *request-handle*))
     (let ((client
      (cl-pnet-tls-client:make-tls-client
       (or connect-address host) port
       :verify-mode (if verify :peer :none)
       :ca-certificates
       (when verify
         (or ca-certificates
             (probe-file "/etc/ssl/certs/ca-certificates.crt")
             (probe-file "/etc/pki/tls/certs/ca-bundle.crt")))
       :hostname (or server-name host)
       :alpn '("http/1.1")
       :on-open (lambda (c alpn)
                  (declare (ignore alpn))
                  (if (%request-cancelled-p h)
                      (ignore-errors (cl-pnet-tls-client:tls-client-close c))
                  (setf handler
                        (http1-request-on-client
                         c method host port path
                         :headers headers :body body
                         :on-response on-response :on-error on-error
                         :on-data on-data :timeout timeout
                         :cookie-jar cookie-jar :verify verify
                         :raw-response-body raw-response-body))))
       :on-data (lambda (c data)
                  (declare (ignore c))
                  (when handler (funcall handler :data data)))
       :on-error (lambda (c e)
                   (declare (ignore c))
                   (cond
                     (handler (funcall handler :error e))
                     ((and connect-addresses
                           (not (%request-cancelled-p h)))
                      (let ((*request-handle* h))
                        (%http1-request-raw method url
                                            :headers headers :body body
                                            :on-response on-response :on-error on-error
                                            :timeout timeout :cookie-jar cookie-jar
                                            :verify verify :proxy proxy :on-data on-data
                                            :ca-certificates ca-certificates
                                            :server-name server-name
                                            :connect-address (first connect-addresses)
                                            :connect-addresses (rest connect-addresses)
                                            :resolver resolver
                                            :raw-response-body raw-response-body)))
                     (t (when on-error (funcall on-error e)))))
       :on-close (lambda (c reason)
                   (declare (ignore c reason))
                   (when handler (funcall handler :close nil))))))
       (when client
         (let ((*request-handle* h))
           (note-request-abort
            (lambda () (ignore-errors (cl-pnet-tls-client:tls-client-close client))))))
       client))))
