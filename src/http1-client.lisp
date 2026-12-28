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

(defvar *pool-owner* nil
  "The connection-pool owner of the request being started, captured so a
redirect, retry or callback that runs later on another thread keeps using
the pool it started in.")

(defun %current-thread ()
  (or *pool-owner* (bt:current-thread)))

(defparameter *pool-init-lock* (bordeaux-threads:make-lock "balkort-pool-init"))

(defun %pool-table-for (table owner)
  "Return OWNER's idle-connection table, creating it at most once."
  (bordeaux-threads:with-lock-held (*pool-init-lock*)
    (or (cl-cht:cht-gethash owner table)
        (setf (cl-cht:cht-gethash owner table)
              (make-hash-table :test 'equal)))))

(defun %pool-for (owner)
  (%pool-table-for *http1-pools* owner))

(defun %pool-key (host port)
  (format nil "~A:~A" host port))

(defun %pool-get-key (key owner)
  "Get an idle connection for KEY from OWNER's pool, or NIL."
  (let* ((pool (%pool-for owner))
         (conn (pop (gethash key pool))))
    (when conn
      ;; A closed head is dropped; the rest of the list stays usable.
      (unless (cl-pnet:connection-closed conn)
        conn))))

(defun %pool-put-key (key conn owner)
  (let ((pool (%pool-for owner)))
    (push conn (gethash key pool))))

(defun %pool-remove-key (key conn owner)
  (let ((pool (%pool-for owner)))
    (setf (gethash key pool)
          (remove conn (gethash key pool) :test #'eq))))

(defun %pool-get (host port owner)
  (%pool-get-key (%pool-key host port) owner))

(defun %pool-put (host port conn owner)
  (%pool-put-key (%pool-key host port) conn owner))

(defun %pool-remove (host port conn owner)
  (%pool-remove-key (%pool-key host port) conn owner))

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
    (values (cl-http1-codec:serialize-http-request req)
            (length body-octets))))

;;; ---- response framing ----

(defun %octets-string (octets)
  (map 'string #'code-char octets))

(defun %copy-body-octets (body)
  "BODY as a fresh simple octet vector, without a string round trip."
  (let ((out (make-array (length body) :element-type '(unsigned-byte 8))))
    (replace out body)
    out))

(defun %octets-append (buffer octets &key (start 0) (end (length octets)))
  "Append OCTETS[START:END] to adjustable BODY BUFFER without per-byte calls."
  (let* ((old (fill-pointer buffer))
         (count (- end start))
         (new (+ old count))
         (capacity (array-total-size buffer)))
    (when (> new capacity)
      (let ((grown (make-array (max new (* 2 (max capacity 256)))
                               :element-type '(unsigned-byte 8)
                               :adjustable t
                               :fill-pointer old)))
        (replace grown buffer :end2 old)
        (setf buffer grown)))
    (setf (fill-pointer buffer) new)
    (replace buffer octets :start1 old :end1 new :start2 start :end2 end)
    buffer))

(defun make-http1-response-parser (method &key on-head on-body on-complete on-error
                                            raw-body
                                            (collect-body t)
                                            (line-limit 8192)
                                            (header-limit 65536)
                                            (header-count-limit 128)
                                            (body-limit cl-http1-codec:+default-body-limit+))
  "Return (lambda (octets eof-p)) that parses one HTTP/1.1 response.

ON-BODY gets decoded entity octets as they arrive. ON-COMPLETE gets (status
headers body version) once the framing says the message is whole, without
waiting for the peer to close; VERSION is the status line's protocol, e.g.
\"HTTP/1.1\". BODY is a latin-1 string unless RAW-BODY is true, in which
case it is the exact wire octets as an octet vector. ON-ERROR gets a reason
for a malformed message or for a peer that closed before the message was
whole. HEAD, 1xx, 204 and 304 carry no body regardless of Content-Length;
chunked and close-delimited bodies are handled.

When COLLECT-BODY is NIL the response body is not accumulated and BODY-LIMIT
does not apply, because the caller is consuming the body through ON-BODY.

The incremental parser is CL-HTTP1-CODEC:HTTP1-PARSER: it bounds the head,
line and trailer sizes and does not rescan buffered bytes after every read."
  (let ((body-limit (and collect-body body-limit))
        (done nil)
        (version nil)
        (status nil)
        (headers nil)
        (skip-response nil)
        (body (make-array 0 :element-type '(unsigned-byte 8)
                            :adjustable t :fill-pointer 0)))
    (labels ((fail (reason)
               (unless done
                 (setf done t)
                 (when on-error (funcall on-error reason))))
             (reset-response ()
               (setf version nil status nil headers nil skip-response nil
                     body (make-array 0 :element-type '(unsigned-byte 8)
                                        :adjustable t :fill-pointer 0)))
             (complete (trailers)
               (declare (ignore trailers))
               (unless done
                 (setf done t)
                 (when on-complete
                   (funcall on-complete
                            status headers
                            (if collect-body
                                (if raw-body
                                    (%copy-body-octets body)
                                    (%octets-string body))
                                nil)
                            version)))))
      (let ((parser
              (cl-http1-codec:make-http1-parser
               :kind :response
               :request-method method
               :line-limit line-limit
               :header-limit header-limit
               :header-count-limit header-count-limit
               :body-limit body-limit
               :on-status-line
               (lambda (major minor code reason)
                 (declare (ignore reason))
                 (reset-response)
                 ;; 1xx other than 101 is interim; discard it and read the
                 ;; final response. 101 is a protocol switch and is final
                 ;; for this parser.
                 (if (and (>= code 100) (< code 200) (/= code 101))
                     (setf skip-response t)
                     (setf status code
                           version (format nil "HTTP/~D.~D" major minor))))
               :on-header
               (lambda (name value)
                 (unless skip-response
                   (push (cons name value) headers)))
               :on-headers-complete
               (lambda (content-length chunked)
                 (declare (ignore content-length chunked))
                 (unless skip-response
                   (setf headers (nreverse headers))
                   (when on-head (funcall on-head status headers))))
               :on-body
               (lambda (buffer start end)
                 (unless skip-response
                   (when (plusp (- end start))
                     (let* ((chunk (make-array (- end start)
                                               :element-type '(unsigned-byte 8))))
                       (replace chunk buffer :start2 start :end2 end)
                       (when collect-body
                         (setf body (%octets-append body chunk)))
                       (when on-body (funcall on-body chunk))))))
               :on-message-end
               (lambda (trailers)
                 (if skip-response
                     (setf skip-response nil)
                     (complete trailers)))
               :on-error
               (lambda (condition)
                 (fail condition)))))
        (lambda (octets eof)
          (unless done
            (if eof
                (progn
                  ;; Feed any final octets first, then signal EOF.
                  (when (and octets (plusp (length octets)))
                    (cl-http1-codec:http1-parser-feed parser octets))
                  (unless done
                    (cl-http1-codec:http1-parser-eof parser)
                    ;; A close-delimited body completes on EOF through
                    ;; ON-MESSAGE-END; anything still open was closed
                    ;; before the response was whole (or before any
                    ;; response head arrived at all).
                    (unless done
                      (fail "connection closed before the response was complete"))))
                (when octets
                  (cl-http1-codec:http1-parser-feed parser octets)))))))))

;;; ---- request paths ----

(defun %request-cookie-header (cookie-jar host)
  (let ((jar-cookies (when cookie-jar (gethash host cookie-jar))))
    (when jar-cookies
      (cons "Cookie" (format nil "~:{~A=~A~^; ~}"
                             (loop for (n v) in jar-cookies
                                   collect (list n v)))))))

(defun %http1-do-request (conn pool-key host-header target-host method path headers
                          body on-response on-error timeout cookie-jar verify
                          on-data keep-alive owner
                          &key on-stale raw-response-body
                            on-headers on-upload-progress (collect-body t)
                            (body-limit cl-http1-codec:+default-body-limit+))
  "Send a request on CONN and feed the response through the framing parser.

POOL-KEY identifies the connection in OWNER's pool (the connection host and
port, not the request's target authority). HOST-HEADER is the target Host
field value. TARGET-HOST keys the cookie jar.

ON-STALE, given for a connection taken from the pool, is called instead of
ON-ERROR when the connection fails before any response byte arrives and the
method is safe to resend; the peer closed it while it sat idle, so the
request never reached a live server and is resent on a fresh connection."
  (declare (ignore verify))
  (let* ((handle *request-handle*)
         (cookie-header (%request-cookie-header cookie-jar target-host))
         (all-headers (if cookie-header (append headers (list cookie-header)) headers))
         (req-info (handler-case
                       (multiple-value-list
                        (%build-request method path all-headers host-header body
                                        :keep-alive keep-alive))
                     (error (e)
                       (%pool-remove-key pool-key conn owner)
                       (ignore-errors (cl-pnet:close-connection conn))
                       (when on-error (funcall on-error e))
                       (return-from %http1-do-request nil))))
         (req (first req-info))
         (body-total (second req-info))
         (delivered nil)
         (received nil)
         (headers-seen nil)
         (timer nil)
         (parser nil))
    (labels ((stopped-p ()
               (or delivered
                   (and handle
                        (balkort.http1:request-handle-cancelled handle))))
             (fail-request (reason)
               (unless (stopped-p)
                 (setf delivered t)
                 (when timer (ignore-errors (cl-pnet:timer-stop timer)))
                 (%pool-remove-key pool-key conn owner)
                 (ignore-errors (cl-pnet:close-connection conn))
                 (if (and on-stale (not received) (not headers-seen)
                          (%retryable-method-p method))
                     (funcall on-stale)
                     (when on-error (funcall on-error reason))))))
      (setf parser
            (make-http1-response-parser
             method
             :raw-body raw-response-body
             :collect-body collect-body
             :body-limit body-limit
             :on-head (lambda (status resp-headers)
                        (unless (stopped-p)
                          (setf headers-seen t received t)
                          (when on-headers
                            (funcall on-headers status resp-headers))))
             :on-body (lambda (octets)
                        (when (and on-data (not (stopped-p)))
                          (setf headers-seen t received t)
                          (funcall on-data octets)))
             :on-complete
             (lambda (status resp-headers body-str &optional version)
               (unless (stopped-p)
                 (setf delivered t)
                 (when timer (ignore-errors (cl-pnet:timer-stop timer)))
                 (%process-response-headers resp-headers cookie-jar target-host)
                 (if (%keep-alive-p resp-headers keep-alive version)
                     (%pool-put-key pool-key conn owner)
                     (ignore-errors (cl-pnet:close-connection conn)))
                 (when on-response
                   (funcall on-response status resp-headers body-str))))
             :on-error
             (lambda (reason)
               (fail-request reason))))
      (setf timer
            (when (and timeout (plusp timeout))
              (cl-pnet:timer-start
               timeout 0
               (lambda ()
                 (unless (stopped-p)
                   (setf delivered t)
                   (%pool-remove-key pool-key conn owner)
                   (ignore-errors (cl-pnet:close-connection conn))
                   (when on-error
                     (funcall on-error
                              (make-condition 'simple-error
                                              :format-control "request timeout"))))))))
      (note-request-abort (lambda ()
                            (unless delivered
                              (setf delivered t)
                              (when timer (ignore-errors (cl-pnet:timer-stop timer)))
                              (%pool-remove-key pool-key conn owner)
                              (ignore-errors (cl-pnet:close-connection conn)))))
      ;; Install the reader before sending. On a kept-alive connection the
      ;; previous request's reader is still attached until this replaces it,
      ;; and a response that arrives first would be consumed by the finished
      ;; parser and lost.
      (cl-pnet:tcp-read conn
                        (lambda (data)
                          (if (null data)
                              (progn (funcall parser nil t)
                                     (ignore-errors (cl-pnet:close-connection conn)))
                              (progn (when (plusp (length data))
                                       (setf received t))
                                     (funcall parser data nil)))))
      (cl-pnet:send-data conn req
                         :on-error (lambda (e) (fail-request e)))
      (when (and on-upload-progress
                 body-total
                 (plusp body-total)
                 (not (stopped-p)))
        (funcall on-upload-progress body-total body-total)))))

(defun %absolute-request-target (scheme host port path)
  "ABSOLUTE-FORM request target for an HTTP proxy, without userinfo."
  (format nil "~A://~A~A"
          (string-downcase scheme)
          (balkort.url:host-header-value host port scheme)
          (if (or (null path) (zerop (length path))) "/" path)))

(defun %http1-request-raw (method url &key headers body on-response on-error
                                      timeout cookie-jar verify on-data proxy
                                      (keep-alive t) ca-certificates server-name
                                      connect-address connect-addresses resolver
                                      on-headers on-upload-progress (collect-body t)
                                      raw-response-body (body-limit cl-http1-codec:+default-body-limit+))
  (let ((owner (%current-thread))
        (h *request-handle*))
    (handler-case
      (multiple-value-bind (scheme host0 port0 path0) (balkort.url:parse-url url)
        (let* ((proxy-url (balkort.url:proxy-for-url url proxy))
               (proxy-parts (when proxy-url
                              (multiple-value-list
                               (balkort.url:parse-url proxy-url))))
               (conn-host (if proxy-parts (nth 1 proxy-parts) host0))
               (conn-port (if proxy-parts (nth 2 proxy-parts) port0))
               (use-tls (string-equal scheme "https")))
          ;; A name goes to the resolver; the answer comes back on the loop
          ;; and this function re-enters with CONNECT-ADDRESS set.  Resolve
          ;; the CONNECTION endpoint (the proxy when one is used), never the
          ;; target of an HTTPS tunnel or of an HTTP proxy request.
          (when (and (null connect-address)
                     (not (burzay:numeric-address-p conn-host)))
            (return-from %http1-request-raw
              (burzay:resolve-host-addresses
               conn-host
               (lambda (addresses)
                 (unless (%request-cancelled-p h)
                   (let ((*request-handle* h)
                         (*pool-owner* owner))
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
                                         :on-headers on-headers
                                         :on-upload-progress on-upload-progress
                                         :collect-body collect-body
                                         :raw-response-body raw-response-body
                                         :body-limit body-limit))))
               (lambda (e)
                 (unless (%request-cancelled-p h)
                   (when on-error (funcall on-error e))))
               :resolver resolver)))
          (if use-tls
              ;; TLS connections (including CONNECT tunnels) carry their own
              ;; pool and TLS lifecycle.
              (let ((*pool-owner* owner))
                (funcall #'%http1-request-https method url
                         :headers headers :body body
                         :on-response on-response :on-error on-error
                         :timeout timeout :cookie-jar cookie-jar
                         :verify verify :proxy proxy :proxy-url proxy-url
                         :on-data on-data :keep-alive keep-alive
                         :ca-certificates ca-certificates
                         :server-name server-name
                         :connect-address (or connect-address conn-host)
                         :connect-addresses connect-addresses
                         :resolver resolver
                         :on-headers on-headers
                         :on-upload-progress on-upload-progress
                         :collect-body collect-body
                         :raw-response-body raw-response-body
                         :body-limit body-limit))
              (let* ((connect-host (or connect-address conn-host))
                     (pool-key (format nil "http|~A:~A|~A"
                                       conn-host conn-port
                                       (or proxy-url "")))
                     (host-header (balkort.url:host-header-value
                                   host0 port0 "http"))
                     (request-target
                       (if proxy-url
                           (%absolute-request-target scheme host0 port0 path0)
                           path0))
                     (request-headers
                       (if proxy-url
                           (append headers (proxy-header-list proxy-url))
                           headers))
                     (pooled (when keep-alive (%pool-get-key pool-key owner))))
                (labels ((try-next-address ()
                           (when (and connect-addresses
                                      (not (%request-cancelled-p h)))
                             (let ((*request-handle* h)
                                   (*pool-owner* owner))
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
                                                   :on-headers on-headers
                                                   :on-upload-progress on-upload-progress
                                                   :collect-body collect-body
                                                   :raw-response-body raw-response-body
                                                   :body-limit body-limit))))
                         (send-on (conn &optional from-pool)
                           (%http1-do-request conn pool-key host-header host0
                                              method request-target request-headers body
                                              on-response on-error timeout cookie-jar
                                              verify on-data keep-alive owner
                                              :raw-response-body raw-response-body
                                              :on-headers on-headers
                                              :on-upload-progress on-upload-progress
                                              :collect-body collect-body
                                              :body-limit body-limit
                                              :on-stale
                                              (when (and from-pool pooled)
                                                (lambda ()
                                                  (unless (%request-cancelled-p h)
                                                    (let ((*request-handle* h)
                                                          (*pool-owner* owner))
                                                      (connect-fresh)))))))
                         (connect-fresh ()
                           (let ((connecting t)
                                 (conn nil))
                             (flet ((abort-connect ()
                                      (when connecting
                                        (setf connecting nil)
                                        (when conn
                                          (ignore-errors
                                            (cl-pnet:close-connection conn))))))
                               (setf conn
                                     (cl-pnet:tcp-connect connect-host conn-port
                                      :on-connect
                                      (lambda (c)
                                        (setf connecting nil)
                                        (if (%request-cancelled-p h)
                                            (ignore-errors (cl-pnet:close-connection c))
                                            (let ((*request-handle* h)
                                                  (*pool-owner* owner))
                                              (send-on c))))
                                      :on-error
                                      (lambda (e)
                                        (setf connecting nil)
                                        (unless (%request-cancelled-p h)
                                          (if connect-addresses
                                              (let ((*request-handle* h)
                                                    (*pool-owner* owner))
                                                (try-next-address))
                                              (when on-error (funcall on-error e)))))))
                               (when connecting
                                 (if (%request-cancelled-p h)
                                     (abort-connect)
                                     (note-request-abort #'abort-connect)))))))
                  (if pooled
                      (send-on pooled t)
                      (connect-fresh)))))))
    (error (e)
      (unless (%request-cancelled-p h)
        (when on-error (funcall on-error e)))
      nil))))

(defun %retryable-method-p (method)
  "Requests safe to resend after a failure: methods with no side effects."
  (member (string-upcase method) '("GET" "HEAD" "OPTIONS" "TRACE")
          :test #'string=))

(defun http1-request (method url &key headers body on-response on-error
                                 (follow-redirects t) (max-redirects 5)
                                 timeout cookie-jar (verify t) on-data proxy
                                 (keep-alive t) (retries 0) ca-certificates
                                 server-name resolver on-headers on-upload-progress
                                 (collect-body t)
                                 raw-response-body
                                 (body-limit cl-http1-codec:+default-body-limit+))
  "Async HTTP/1.1 request, following redirects when FOLLOW-REDIRECTS.

One timeout bounds the whole exchange: name resolution, connect, TLS
handshake, redirects and the final response.  URL and request-building
errors are delivered to ON-ERROR instead of signalled synchronously.
ON-UPLOAD-PROGRESS, when given, gets (SENT TOTAL) when the request body is
handed to the connection."
  (let* ((*pool-owner* (or *pool-owner* (bt:current-thread)))
         (owner *pool-owner*)
         (own-handle (null *request-handle*))
         (h (or *request-handle* (make-request-handle)))
         (finished nil)
         (headers-delivered nil)
         (deadline nil)
         (handled-error (lambda (e)
                          (unless finished
                            (setf finished t
                                  (request-handle-abort h) nil)
                            (when deadline
                              (ignore-errors (cl-pnet:timer-stop deadline))
                              (setf deadline nil))
                            (when on-error (funcall on-error e))))))
    (labels ((timeout-expired ()
               (unless finished
                 (setf finished t
                       deadline nil)
                 (let ((abort (request-handle-abort h)))
                   (setf (request-handle-abort h) nil)
                   (when abort (ignore-errors (funcall abort))))
                 ;; Deliver the error before marking the shared handle
                 ;; cancelled: callers such as HTTP-REQUEST wrap ON-ERROR
                 ;; with a cancellation check.
                 (when on-error
                   (funcall on-error
                            (make-condition 'simple-error
                                            :format-control "request timeout")))
                 (setf (request-handle-cancelled h) t)))
             (do-req (m u hdrs bd depth attempt)
               (unless (%request-cancelled-p h)
                 (let ((*request-handle* h)
                       (*pool-owner* owner)
                       ;; Set when this response is a redirect being followed;
                       ;; its body is not the caller's response body.
                       (redirect-response-p nil))
                   (handler-case
                       (%http1-request-raw
                        m u
                        :headers hdrs :body bd :timeout timeout
                        :cookie-jar cookie-jar :verify verify
                        :on-data (when on-data
                                   (lambda (octets)
                                     (unless (or redirect-response-p
                                                 (%request-cancelled-p h))
                                       (funcall on-data octets))))
                        :proxy proxy
                        :keep-alive keep-alive
                        :ca-certificates ca-certificates
                        :server-name server-name :resolver resolver
                        :collect-body collect-body
                        :raw-response-body raw-response-body
                        :body-limit body-limit
                        :on-upload-progress on-upload-progress
                        :on-headers
                        (lambda (status resp-headers)
                          (setf redirect-response-p
                                (and follow-redirects
                                     (plusp depth)
                                     (member status '(301 302 303 307 308))
                                     (cdr (assoc "location" resp-headers
                                                 :test #'string-equal))))
                          (unless (or finished
                                      (%request-cancelled-p h)
                                      redirect-response-p)
                            (setf headers-delivered t)
                            (when on-headers
                              (funcall on-headers status resp-headers))))
                        :on-response
                        (lambda (status resp-headers resp-body)
                          (unless finished
                            (let ((loc (and follow-redirects
                                            (member status '(301 302 303 307 308))
                                            (plusp depth)
                                            (cdr (assoc "location" resp-headers
                                                        :test #'string-equal)))))
                              (if loc
                                  (handler-case
                                      (multiple-value-bind
                                            (next-method next-url next-headers next-body)
                                          (balkort.url:next-redirect-request
                                           status m u hdrs bd loc)
                                        (do-req next-method next-url next-headers
                                                next-body (1- depth) attempt))
                                    (error (e) (funcall handled-error e)))
                                  (progn
                                    (setf finished t
                                          (request-handle-abort h) nil)
                                    (when deadline
                                      (ignore-errors (cl-pnet:timer-stop deadline))
                                      (setf deadline nil))
                                    (when on-response
                                      (funcall on-response status resp-headers
                                               resp-body)))))))
                        :on-error
                        (lambda (e)
                          (unless finished
                            (if (and (< attempt retries)
                                     (not headers-delivered)
                                     (%retryable-method-p m))
                                (cl-pnet:timer-start
                                 1 0
                                 (lambda ()
                                   (unless finished
                                     (do-req m u hdrs bd depth (1+ attempt)))))
                                (funcall handled-error e)))))
                     (error (e) (funcall handled-error e)))))))
      (handler-case
          (progn
            (when (and timeout (plusp timeout))
              (setf deadline
                    (cl-pnet:timer-start timeout 0 #'timeout-expired)))
            (do-req method url headers body max-redirects 0)
            (when own-handle h))
        (error (e)
          (funcall handled-error e)
          nil)))))

(defun http1-request-on-client (client method host port path
                                &key headers body on-response on-error on-data
                                     timeout cookie-jar verify keep-alive
                                     on-headers on-upload-progress (collect-body t) handle
                                     raw-response-body (body-limit cl-http1-codec:+default-body-limit+)
                                     on-stale on-settled)
  "Send METHOD PATH over the already-open TLS CLIENT (ALPN http/1.1) and
return a handler (EVENT ARGUMENT) for :DATA, :ERROR and :CLOSE. The caller
owns redirects and pooling.

ON-SETTLED is called once with T (connection reusable) or NIL (failed or
not reusable) before the final response/error callback.  ON-STALE, when
given, is called instead of ON-ERROR when a reused connection fails before
any response octet arrives and the method is safe to retry."
  (declare (ignore verify))
  (let* ((handle (or handle balkort.http1:*request-handle*))
         (host-hdr (balkort.url:host-header-value host port "https"))
         (cookie-header (%request-cookie-header cookie-jar host))
         (all-headers (if cookie-header (append headers (list cookie-header)) headers))
         (req-info (handler-case
                       (multiple-value-list
                        (%build-request method path all-headers host-hdr body
                                        :keep-alive keep-alive))
                     (error (e)
                       (when on-settled (funcall on-settled nil))
                       (when on-error (funcall on-error e))
                       nil)))
         (req (first req-info))
         (body-total (second req-info))
         (delivered nil)
         (received nil)
         (headers-seen nil)
         (timer nil)
         (parser nil))
    (labels ((stopped-p ()
               (or delivered
                   (and handle (balkort.http1:request-handle-cancelled handle))))
             (settle (reusable)
               (when on-settled
                 (let ((cb on-settled))
                   (setf on-settled nil)
                   (funcall cb reusable))))
             (fail (reason)
               (unless (stopped-p)
                 (setf delivered t)
                 (when timer (ignore-errors (cl-pnet:timer-stop timer)))
                 (settle nil)
                 (if (and on-stale (not received) (not headers-seen)
                          (%retryable-method-p method))
                     (funcall on-stale)
                     (when on-error (funcall on-error reason))))))
      (unless req
        (return-from http1-request-on-client
          (lambda (event argument) (declare (ignore event argument)) nil)))
      (setf parser
            (make-http1-response-parser
             method
             :raw-body raw-response-body
             :collect-body collect-body
             :body-limit body-limit
             :on-head (lambda (status resp-headers)
                        (unless (stopped-p)
                          (setf headers-seen t received t)
                          (when on-headers
                            (funcall on-headers status resp-headers))))
             :on-body (lambda (octets)
                        (when (and on-data (not (stopped-p)))
                          (setf headers-seen t received t)
                          (funcall on-data octets)))
             :on-complete
             (lambda (status resp-headers body-str &optional version)
               (unless (stopped-p)
                 (setf delivered t)
                 (when timer (ignore-errors (cl-pnet:timer-stop timer)))
                 (%process-response-headers resp-headers cookie-jar host)
                 (let ((reusable (%keep-alive-p resp-headers keep-alive version)))
                   (settle reusable)
                   (when on-response
                     (funcall on-response status resp-headers body-str)))))
             :on-error (lambda (reason) (fail reason))))
      (setf timer
            (when (and timeout (plusp timeout))
              (cl-pnet:timer-start
               timeout 0
               (lambda ()
                 (fail (make-condition 'simple-error
                                       :format-control "request timeout"))))))
      (cl-pnet-tls-client:tls-client-send client req)
      (when (and on-upload-progress
                 body-total
                 (plusp body-total)
                 (not (stopped-p)))
        (funcall on-upload-progress body-total body-total))
      (lambda (event argument)
        (unless (stopped-p)
          (case event
            (:data
             (when (and argument (plusp (length argument)))
               (setf received t))
             (funcall parser argument nil))
            (:error (fail argument))
            (:close (funcall parser nil t))))))))

;;; ---- HTTPS/1.1 TLS connection pool ----

(defstruct (h1-tls-entry (:constructor %make-h1-tls-entry (&key key owner)))
  key
  owner
  client
  handler
  (closed nil))

(defparameter *http1-tls-pools*
  (cl-cht:make-cht :test 'eq :size 16 :mode :auto)
  "Caller thread -> HTTPS/1.1 idle TLS connection entries.")

(defun %tls-pool-for (owner)
  (%pool-table-for *http1-tls-pools* owner))

(defun %https-pool-key (server-name target-host target-port verify
                        ca-certificates proxy-url)
  "Pool key for an HTTPS/1.1 connection; the same connection target,
trust policy and proxy share a pool."
  (format nil "https|~A|~A:~A|~A|~A|~A"
          (or server-name "")
          target-host target-port
          (if verify "verify" "insecure")
          (or ca-certificates "")
          (or proxy-url "")))

(defun %tls-pool-get (key owner)
  (let* ((pool (%tls-pool-for owner))
         (entry (pop (gethash key pool))))
    (when (and entry
               (not (h1-tls-entry-closed entry))
               (h1-tls-entry-client entry))
      entry)))

(defun %tls-pool-put (entry)
  (let ((key (h1-tls-entry-key entry))
        (owner (h1-tls-entry-owner entry)))
    (when (and key owner (not (h1-tls-entry-closed entry)))
      (let ((pool (%tls-pool-for owner)))
        (setf (gethash key pool)
              (cons entry (remove entry (gethash key pool) :test #'eq)))))))

(defun %tls-pool-remove (entry)
  (let ((key (h1-tls-entry-key entry))
        (owner (h1-tls-entry-owner entry)))
    (when (and key owner)
      (let ((pool (%tls-pool-for owner)))
        (setf (gethash key pool)
              (remove entry (gethash key pool) :test #'eq))))))

(defun %h1-tls-retire (entry &key close)
  (%tls-pool-remove entry)
  (let ((client (h1-tls-entry-client entry)))
    (setf (h1-tls-entry-handler entry) nil)
    (unless (h1-tls-entry-closed entry)
      (setf (h1-tls-entry-closed entry) t)
      (when (and close client)
        (ignore-errors
          (cl-pnet-tls-client:tls-client-close client))))))

(defun %h1-tls-on-data (entry data)
  (let ((handler (h1-tls-entry-handler entry)))
    (if handler
        (funcall handler :data data)
        ;; A connection sitting idle in the pool is not receiving a new
        ;; response; unexpected data means it is unusable.
        (%h1-tls-retire entry :close t))))

(defun %h1-tls-on-error (entry reason)
  (let ((handler (h1-tls-entry-handler entry)))
    (%tls-pool-remove entry)
    (setf (h1-tls-entry-closed entry) t
          (h1-tls-entry-handler entry) nil)
    (when handler
      (funcall handler :error reason))))

(defun %h1-tls-on-close (entry reason)
  (let ((handler (h1-tls-entry-handler entry)))
    (%tls-pool-remove entry)
    (setf (h1-tls-entry-closed entry) t
          (h1-tls-entry-handler entry) nil)
    (when handler
      (funcall handler :close reason))))

(defun %http1-request-https (method url &key headers body on-response on-error
                                        timeout cookie-jar verify proxy proxy-url
                                        on-data keep-alive ca-certificates
                                        server-name connect-address
                                        connect-addresses resolver
                                        on-headers on-upload-progress (collect-body t)
                                        raw-response-body (body-limit cl-http1-codec:+default-body-limit+))
  "HTTPS/1.1 variant of %http1-request-raw: negotiate http/1.1 explicitly,
optional HTTP CONNECT proxy, and pool idle TLS connections."
  (declare (ignore resolver))
  (handler-case
      (multiple-value-bind (scheme target-host target-port target-path) (balkort.url:parse-url url)
        (declare (ignore scheme))
        (let* ((proxy-url (or proxy-url
                              (balkort.url:proxy-for-url url proxy)))
               (proxy-parts (when proxy-url
                              (multiple-value-list
                               (balkort.url:parse-url proxy-url))))
               (proxy-host (nth 1 proxy-parts))
               (proxy-port (nth 2 proxy-parts))
               (pool-key (%https-pool-key server-name target-host target-port
                                          verify ca-certificates proxy-url))
               (owner (%current-thread))
               (h *request-handle*)
               (active nil))
          (labels ((start-on-entry (entry client from-pool)
                     (let ((*request-handle* h)
                           (*pool-owner* owner))
                       (setf active t)
                       (let* ((handler
                                (http1-request-on-client
                                 client method target-host target-port target-path
                                 :headers headers :body body
                                 :on-response on-response
                                 :on-error on-error
                                 :on-data on-data :timeout timeout
                                 :cookie-jar cookie-jar :verify verify
                                 :keep-alive keep-alive
                                 :on-headers on-headers
                                 :on-upload-progress on-upload-progress
                                 :collect-body collect-body
                                 :handle h
                                 :raw-response-body raw-response-body
                                 :body-limit body-limit
                                 :on-stale
                                 (when from-pool
                                   (lambda ()
                                     (unless (%request-cancelled-p h)
                                       (let ((*request-handle* h)
                                             (*pool-owner* owner))
                                         (connect-fresh)))))
                                 :on-settled
                                 (lambda (reusable)
                                   (setf active nil)
                                   (if (and keep-alive reusable
                                            (not (h1-tls-entry-closed entry))
                                            (not (%request-cancelled-p h)))
                                       (progn
                                         (setf (h1-tls-entry-handler entry) nil)
                                         (%tls-pool-put entry))
                                       (%h1-tls-retire entry :close t))))))
                         (setf (h1-tls-entry-handler entry) handler)
                         (note-request-abort
                          (lambda ()
                            (when active
                              (setf active nil)
                              (%h1-tls-retire entry :close t)))))))
                   (try-next-address ()
                     (when (and connect-addresses
                                (not (%request-cancelled-p h)))
                       (let ((*request-handle* h)
                             (*pool-owner* owner))
                         (%http1-request-raw
                          method url
                          :headers headers :body body
                          :on-response on-response :on-error on-error
                          :timeout timeout :cookie-jar cookie-jar
                          :verify verify :proxy proxy :on-data on-data
                          :keep-alive keep-alive
                          :ca-certificates ca-certificates
                          :server-name server-name
                          :connect-address (first connect-addresses)
                          :connect-addresses (rest connect-addresses)
                          :on-headers on-headers
                          :on-upload-progress on-upload-progress
                          :collect-body collect-body
                          :raw-response-body raw-response-body
                          :body-limit body-limit))))
                   (tls-failed (entry reason)
                     (let ((handler (h1-tls-entry-handler entry)))
                       (%h1-tls-retire entry :close t)
                       (unless (%request-cancelled-p h)
                         (cond
                           (handler
                            ;; The request was already running; let its
                            ;; stale/error path report it.
                            (funcall handler :error reason))
                           ((and connect-addresses
                                 (not (%request-cancelled-p h)))
                            (try-next-address))
                           (t
                            (when on-error (funcall on-error reason)))))))
                   (make-tls-over (entry conn)
                     (let ((client
                             (cl-pnet-tls-client:make-tls-client-on-connection
                              conn
                              :verify-mode (if verify :peer :none)
                              :ca-certificates
                              (when verify
                                (or ca-certificates
                                    (probe-file "/etc/ssl/certs/ca-certificates.crt")
                                    (probe-file "/etc/pki/tls/certs/ca-bundle.crt")))
                              :hostname (or server-name target-host)
                              :alpn '("http/1.1")
                              :timeout timeout
                              :on-open
                              (lambda (c alpn)
                                (declare (ignore alpn))
                                (setf (h1-tls-entry-client entry) c)
                                (cond
                                  ((%request-cancelled-p h)
                                   (%h1-tls-retire entry :close t))
                                  ((h1-tls-entry-closed entry) nil)
                                  (t (start-on-entry entry c nil))))
                              :on-data
                              (lambda (c data)
                                (declare (ignore c))
                                (%h1-tls-on-data entry data))
                              :on-error
                              (lambda (c e)
                                (declare (ignore c))
                                (if (h1-tls-entry-handler entry)
                                    (%h1-tls-on-error entry e)
                                    (tls-failed entry e)))
                              :on-close
                              (lambda (c reason)
                                (declare (ignore c))
                                (%h1-tls-on-close entry reason)))))
                       (setf (h1-tls-entry-client entry) client)
                       ;; If ON-OPEN ran synchronously, START-ON-ENTRY
                       ;; already installed the abort that retires the
                       ;; active request; do not overwrite it.
                       (unless (h1-tls-entry-handler entry)
                         (note-request-abort
                          (lambda ()
                            (%h1-tls-retire entry :close t))))
                       client))
                   (connect-fresh ()
                     (let ((entry (%make-h1-tls-entry :key pool-key :owner owner)))
                       (setf (h1-tls-entry-client entry) nil)
                       (if proxy-url
                           (let ((connecting t)
                                 (conn nil))
                             (labels ((abort-connect ()
                                        (when conn
                                          (ignore-errors
                                            (cl-pnet:close-connection conn)))))
                               (setf conn
                                     (cl-pnet:tcp-connect
                                      (or connect-address proxy-host) proxy-port
                                      :on-connect
                                      (lambda (c)
                                        (setf connecting nil
                                              conn c)
                                        (if (%request-cancelled-p h)
                                            (ignore-errors (cl-pnet:close-connection c))
                                            (let ((*request-handle* h)
                                                  (*pool-owner* owner))
                                              ;; Abort closes the raw socket while
                                              ;; the CONNECT response is pending.
                                              (note-request-abort #'abort-connect)
                                              (proxy-connect-on-connection
                                               c proxy-url target-host target-port
                                               (lambda (connection)
                                                 (declare (ignore connection))
                                                 (unless (%request-cancelled-p h)
                                                   (handler-case
                                                       (let ((*request-handle* h)
                                                             (*pool-owner* owner))
                                                         (make-tls-over entry c))
                                                     (error (e)
                                                       (tls-failed entry e)))))
                                               (lambda (reason)
                                                 (unless (%request-cancelled-p h)
                                                   (if connect-addresses
                                                       (let ((*request-handle* h)
                                                             (*pool-owner* owner))
                                                         (try-next-address))
                                                       (when on-error
                                                         (funcall on-error reason)))))))))
                                      :on-error
                                      (lambda (e)
                                        (setf connecting nil
                                              conn nil)
                                        (unless (%request-cancelled-p h)
                                          (if connect-addresses
                                              (let ((*request-handle* h)
                                                    (*pool-owner* owner))
                                                (try-next-address))
                                              (when on-error (funcall on-error e)))))))
                               (when connecting
                                 (if (%request-cancelled-p h)
                                     (abort-connect)
                                     (note-request-abort #'abort-connect)))))
                           (let ((client
                                   (cl-pnet-tls-client:make-tls-client
                                    (or connect-address target-host) target-port
                                    :verify-mode (if verify :peer :none)
                                    :ca-certificates
                                    (when verify
                                      (or ca-certificates
                                          (probe-file "/etc/ssl/certs/ca-certificates.crt")
                                          (probe-file "/etc/pki/tls/certs/ca-bundle.crt")))
                                    :hostname (or server-name target-host)
                                    :alpn '("http/1.1")
                                    :timeout timeout
                                    :on-open
                                    (lambda (c alpn)
                                      (declare (ignore alpn))
                                      (setf (h1-tls-entry-client entry) c)
                                      (cond
                                        ((%request-cancelled-p h)
                                         (%h1-tls-retire entry :close t))
                                        ((h1-tls-entry-closed entry) nil)
                                        (t (start-on-entry entry c nil))))
                                    :on-data
                                    (lambda (c data)
                                      (declare (ignore c))
                                      (%h1-tls-on-data entry data))
                                    :on-error
                                    (lambda (c e)
                                      (declare (ignore c))
                                      (if (h1-tls-entry-handler entry)
                                          (%h1-tls-on-error entry e)
                                          (tls-failed entry e)))
                                    :on-close
                                    (lambda (c reason)
                                      (declare (ignore c))
                                      (%h1-tls-on-close entry reason)))))
                             (setf (h1-tls-entry-client entry) client)
                             (unless (h1-tls-entry-handler entry)
                               (note-request-abort
                                (lambda ()
                                  (when (and (not (h1-tls-entry-handler entry))
                                             (not (h1-tls-entry-closed entry)))
                                    (%h1-tls-retire entry :close t)))))
                             client)))))
            (let ((pooled (when keep-alive (%tls-pool-get pool-key owner))))
              (if pooled
                  (progn
                    (setf (h1-tls-entry-handler pooled) nil)
                    (start-on-entry pooled (h1-tls-entry-client pooled) t))
                  (connect-fresh))))))
    (error (e)
      (when on-error (funcall on-error e))
      nil)))
