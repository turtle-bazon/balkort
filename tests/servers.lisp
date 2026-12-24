(in-package #:balkort/tests)

;;; Self-contained test servers used by the balkort test suite.
;;;
;;; This file adapts the HTTP/1.1, HTTP/2, HTTP/3, TLS and WebSocket server
;;; mechanics needed by the tests.  It is test support code only: the
;;; production balkort client systems do not load it.

(eval-when (:compile-toplevel :load-toplevel :execute)
  (setf flexi-streams:*default-eol-style* :lf))

(defvar *app* nil)
(defvar *debug* nil)
(defvar *shutting-down* nil)
(defvar *worker-num* nil)

;;; Compression and CORS hooks are disabled in the test servers; the tests
;;; exercise the client, not the server's response filters.

(defvar *tls-max-early-data* 0)
(defvar *gzip-enabled* nil)
(defvar *gzip-types* nil)
(defvar *gzip-min-length* 0)
(defvar *gzip-comp-level* 0)
(defvar *gzip-vary* nil)
(defvar *gunzip-enabled* nil)
(defvar *brotli-enabled* nil)
(defvar *brotli-types* nil)
(defvar *brotli-min-length* 0)
(defvar *brotli-vary* nil)
(defvar *brotli-decompress-enabled* nil)

(defun gzip-response (response env) (declare (ignore env)) response)
(defun gunzip-response (response env) (declare (ignore env)) response)
(defun brotli-response (response env) (declare (ignore env)) response)
(defun brotli-decompress-response (response env) (declare (ignore env)) response)

(defun test-server-cert (name)
  (namestring
   (merge-pathnames
    name
    (uiop:ensure-directory-pathname
     (asdf:system-relative-pathname "balkort-tests" "tests/certs/")))))

(defun request-header-value (env name)
  "Value of request header NAME (case-insensitive) from ENV, or NIL."
  (let ((headers (getf env :headers)))
    (cond ((hash-table-p headers)
           (or (gethash name headers)
               (gethash (string-downcase name) headers)))
          ((consp headers)
           (cdr (assoc name headers :test #'string-equal)))
          (t nil))))

;;; Certificate-store entry points are unused by the tests; the TLS test
;;; server always receives static certificate paths.

(defun certificate-store-material (store)
  (declare (ignore store))
  (values nil nil))
(defun certificate-store-register-domains (store domains)
  (declare (ignore store domains))
  nil)
(defun certificate-store-update (store &rest args)
  (declare (ignore store args))
  nil)


;;; ---- adapted from http.lisp ----
(defstruct (http-request (:constructor make-http-request)
                         (:conc-name http-request-))
  method
  path
  query-string
  headers
  body
  body-octets
  major-version
  minor-version)

(defun get-header (headers name)
  "The value of the header NAME in HEADERS, or NIL.

HEADERS is a hash table of downcased names (HTTP/1 and HTTP/2) or an
alist of (name . value) pairs as they came (HTTP/3), so both shapes are
read here - a lookup that knew only one of them would find nothing on the
other server. The exact name is tried before the downcased one: every
hot caller passes an already-lowercase name against downcased tables,
and downcasing conses a fresh string per call - 13% of the server's
allocation under keep-alive load for copies that never differ."
  (cond ((hash-table-p headers)
         (or (gethash name headers)
             (gethash (string-downcase name) headers)))
        ((consp headers)
         (cdr (assoc name headers :test #'string-equal)))
        (t nil)))

(defun header-alist (headers)
  "HEADERS as an alist of (name . value) pairs.

HTTP/1 and HTTP/2 keep the headers in a hash table of downcased names
and HTTP/3 in an alist of the pairs as they came.  This reads both and
gives one shape to work with, so a caller that has to walk the headers
does not have to know which server it is talking to."
  (cond ((hash-table-p headers)
         (let ((pairs nil))
           (maphash (lambda (name value) (push (cons name value) pairs)) headers)
           (nreverse pairs)))
        ((consp headers) headers)
        (t nil)))

(defun split-uri (resource)
  "Split URI into path and query string."
  (let ((pos (position #\? resource)))
    (if pos
        (values (subseq resource 0 pos) (subseq resource (1+ pos)))
        (values resource nil))))

(defun %scheme-char-p (char)
  (or (alpha-char-p char) (digit-char-p char)
      (member char '(#\+ #\- #\.) :test #'char=)))

(defun %absolute-form-colon (target)
  "Position of the colon in an absolute-form request target, or NIL.
An absolute-form starts with a URI scheme followed by \"//\"."
  (let ((colon (position #\: target)))
    (when (and colon
               (plusp colon)
               (alpha-char-p (char target 0))
               (<= (+ colon 3) (length target))
               (char= (char target (1+ colon)) #\/)
               (char= (char target (+ colon 2)) #\/)
               (loop for i from 1 below colon
                     always (%scheme-char-p (char target i))))
      colon)))

(defun parse-request-target (target)
  "Parse TARGET into (values PATH QUERY AUTHORITY).
For an origin-form target AUTHORITY is NIL and the path is split on the
first question mark as before.  For an absolute-form target the authority
is returned separately, so the caller can ignore the Host header and use
the target's host, as RFC 9112 section 3.2.2 requires.  A malformed
absolute-form signals an error, which the server answers with 400."
  (let ((colon (%absolute-form-colon target)))
    (if (null colon)
        (multiple-value-bind (path query) (split-uri target)
          (values path query nil))
        (let* ((start (+ colon 3))
               (end (length target))
               (delimiter (position-if (lambda (c)
                                         (or (char= c #\/) (char= c #\?)))
                                       target :start start))
               (authority-end (or delimiter end))
               (authority (subseq target start authority-end)))
          (when (or (zerop (length authority))
                    (find #\@ authority)
                    (find #\# target :start start))
            (error "invalid absolute-form request target ~S" target))
          (cond
            ((>= authority-end end)
             (values "/" nil authority))
            ((char= (char target authority-end) #\?)
             (values "/" (subseq target (1+ authority-end)) authority))
            (t
             (multiple-value-bind (path query)
                 (split-uri (subseq target authority-end))
               (values path query authority))))))))

(defvar *connection-parsers* (cl-cht:make-cht :test 'eq :size 65536 :mode :auto))

(defun clear-connection-parser (connection)
  (cl-cht:cht-remhash connection *connection-parsers*))

(defun string-to-bytes (str)
  "STR as octets, one per character code - latin-1, the encoding this layer
has always put on the wire for text.

SBCL's own encoder does the whole string in one pass at C speed: 8.5 times
faster than the per-character walk for a 100 KB body, and the same bytes.  A
character above 255 is an error here as it was there."
  #+sbcl
  (sb-ext:string-to-octets str :external-format :latin-1)
  #-sbcl
  (flexi-streams:string-to-octets str :external-format :iso-8859-1))

(defun string-to-utf8-bytes (str)
  "STR as UTF-8 octets, the encoding of every response body this server sends.

The status line and header names stay latin-1 (STRING-TO-BYTES): they are
protocol syntax, not text, and one octet per character is what they have
always been. A body is text, and HTTP/3 already sends it as UTF-8; the same
string must not arrive as different octets depending on which protocol
carried it. A latin-1 byte 0xB7 is not valid UTF-8, so a client decoding the
body saw a replacement character where the application wrote a middle dot."
  #+sbcl
  (sb-ext:string-to-octets str :external-format :utf-8)
  #-sbcl
  (flexi-streams:string-to-octets str :external-format :utf-8))

(defun string-utf8-length (string)
  "The number of octets STRING takes as UTF-8, without building them.

A string is a sequence of code points, so one character may be one to four
octets. A Content-Length or chunk size taken from LENGTH would cut the body
short at the first non-ASCII character."
  (declare (type string string)
           (optimize (speed 3) (safety 0)))
  (let ((total 0))
    (declare (type fixnum total))
    (dotimes (i (length string) total)
      (let ((code (char-code (char string i))))
        (declare (type fixnum code))
        (incf total
              (cond ((< code #x80) 1)
                    ((< code #x800) 2)
                    ((< code #x10000) 3)
                    (t 4)))))))

(defparameter *body-string-limit* (* 1024 1024)
  "Largest request body copied into a string for :BODY.

A 64 MB upload turned into a second 64 MB object here, on top of the octet
buffer and the outgoing FastCGI request, and exhausted a 512 MB worker heap
before the request could even be dispatched.  Larger bodies stay octet
vectors: the same shape H3 already uses, and every reader has ENV-BODY-STRING
and ENV-BODY-BYTES for those.")

(defun body-for-env (octets)
  "OCTETS in the shape :BODY should use: a string when small, else the vector."
  (when octets
    (if (> (length octets) *body-string-limit*)
        octets
        (bytes-to-string octets))))

(defun bytes-to-string (octets)
  "OCTETS as a string, one character per octet - latin-1 again.

SBCL has no octets-to-string encoder, so this is a per-character loop, which
is still twice as fast as the generic MAP walk it replaces: 2.6 ms to 1.2 ms
for a 100 KB body, and twice as fast for a small one too."
  (declare (type (or null (vector (unsigned-byte 8))) octets))
  (if (null octets)
      ""
      ;; AREF and friends are only open-coded for a simple vector; an
      ;; adjustable buffer with a fill pointer is copied once. That is one
      ;; copy of the body, where the old per-character path boxed every
      ;; access instead.
      (let* ((octets (if (typep octets '(simple-array (unsigned-byte 8) (*)))
                         octets
                         (copy-seq octets)))
             (len (length octets))
             (out (make-string len)))
        (declare (optimize (speed 3) (safety 1))
                 (type (simple-array (unsigned-byte 8) (*)) octets)
                 (type fixnum len))
        (dotimes (i len out)
          (setf (char out i) (code-char (aref octets i)))))))

;;; The HTTP request body path: replace the byte-by-byte copy and the
;;; reallocate-and-copy-on-every-chunk accumulation.
(defstruct (parse-state (:constructor %make-parse-state))
  ;; Incremental parse state for one connection, kept between reads.  The
  ;; cl-http1-codec parser owns partial lines, headers, Content-Length and
  ;; chunked-body state, so a request split across TCP segments does not
  ;; start over and does not fail as INVALID-METHOD.
  codec-parser                  ; cl-http1-codec parser
  (codec-method nil)
  (codec-target nil)
  (codec-major nil)
  (codec-minor nil)
  (codec-headers nil)
  (codec-body nil)
  (codec-done nil)
  (codec-error nil)
  (codec-messages 0))

(defun codec-append-body (st data start end)
  "Append DATA[START:END] to the body being accumulated in ST.

The buffer grows geometrically.  Adjusting to the exact new length on every
read copied the whole body again for each TCP chunk: a 64 MB upload arrived
as hundreds of chunks and spent most of its time reallocating and copying,
blocking the event loop and leaving the client's connections queued."
  (let* ((old (parse-state-codec-body st))
         (have (if old (fill-pointer old) 0))
         (n (- end start))
         (total (+ have n))
         (buf (or old (make-array 65536 :element-type '(unsigned-byte 8)
                                         :fill-pointer 0 :adjustable t)))
         (capacity (array-total-size buf)))
    (when (> total capacity)
      (let ((wanted (max total
                         (if (zerop capacity)
                             65536
                             (* capacity 2)))))
        (setf buf (adjust-array buf wanted :fill-pointer total))))
    (setf (fill-pointer buf) total)
    (replace buf data :start1 have :start2 start :end2 end)
    (setf (parse-state-codec-body st) buf)))

(defun make-codec-request-parser (st)
  (cl-http1-codec:make-http1-parser
   :kind :request
   :on-request-line
   (lambda (method target major minor)
     (setf (parse-state-codec-method st) method
           (parse-state-codec-target st) target
           (parse-state-codec-major st) major
           (parse-state-codec-minor st) minor))
   :on-header
   (lambda (name value)
     (push (cons name value) (parse-state-codec-headers st)))
   :on-body
   (lambda (data start end)
     (codec-append-body st data start end))
   :on-message-end
   (lambda (trailers)
     (declare (ignore trailers))
     (incf (parse-state-codec-messages st))
     (setf (parse-state-codec-done st) t))
   :on-error
   (lambda (condition)
     (setf (parse-state-codec-error st) condition))))

(defun reset-codec-message (st)
  (when (typep (parse-state-codec-parser st) 'cl-http1-codec:http1-parser)
    (cl-http1-codec:http1-parser-reset (parse-state-codec-parser st)))
  (setf (parse-state-codec-method st) nil
        (parse-state-codec-target st) nil
        (parse-state-codec-major st) nil
        (parse-state-codec-minor st) nil
        (parse-state-codec-headers st) nil
        (parse-state-codec-body st) nil
        (parse-state-codec-done st) nil
        (parse-state-codec-error st) nil
        (parse-state-codec-messages st) 0))

(defun codec-header-table (pairs &key set-cookie-list)
  "PARSER header pairs as a hash table.

Duplicate values are joined with \", \", except SET-COOKIE when
SET-COOKIE-LIST is true; that one stays a list in parse order."
  (let ((table (make-hash-table :test 'equal))
        (order nil))
    (dolist (pair (nreverse pairs))
      (let ((name (car pair))
            (value (cdr pair)))
        (cond
          ((and set-cookie-list (string= name "set-cookie"))
           (setf (gethash name table)
                 (append (gethash name table) (list value))))
          ((nth-value 1 (gethash name table))
           (setf (gethash name table)
                 (concatenate 'string (gethash name table)
                              (if (string-equal name "cookie") "; " ", ")
                              value)))
          (t
           (setf (gethash name table) value)
           (push name order)))))
    (values table order)))

(defun codec-feed (st data)
  "Feed DATA into ST's codec parser.  Returns a condition or NIL.

The callback stores parse conditions instead of signalling them, so the
caller can fail the connection with the original condition."
  (let ((parser (parse-state-codec-parser st)))
    (unless (typep parser 'cl-http1-codec:http1-parser)
      (setf parser (make-codec-request-parser st)
            (parse-state-codec-parser st) parser))
    (handler-case
        (if (stringp data)
            (cl-http1-codec:http1-parser-feed parser (string-to-bytes data))
            (let ((buf (if (typep data '(simple-array (unsigned-byte 8) (*)))
                           data
                           #+sbcl (sb-kernel:%data-vector-and-index data 0)
                           #-sbcl data))
                  (n (length data)))
              (cl-http1-codec:http1-parser-feed parser buf :start 0 :end n)))
      (error (condition)
        (setf (parse-state-codec-error st) condition)))
    (parse-state-codec-error st)))

(defun codec-result (st)
  "The HTTP-REQUEST for the message ST's codec parser just finished."
  (let ((method (parse-state-codec-method st))
        (target (parse-state-codec-target st))
        (body (parse-state-codec-body st)))
    (unless method
      (error "HTTP/1 codec finished without a request line"))
    (multiple-value-bind (headers order)
        (codec-header-table (parse-state-codec-headers st)
                            :set-cookie-list t)
      (declare (ignore order))
      (multiple-value-bind (path query authority)
          (parse-request-target (or target ""))
        (when authority
          ;; RFC 9112 3.2.2: an origin server ignores the received Host
          ;; header for an absolute-form target and uses its authority.
          (setf (gethash "host" headers) authority))
        (make-http-request
         :method (intern (string-upcase method) :keyword)
         :path path
         :query-string query
         :headers headers
         :body (body-for-env body)
         :body-octets body
         :major-version (parse-state-codec-major st)
         :minor-version (parse-state-codec-minor st))))))

(defun try-parse-request (connection data)
  "Parse DATA for CONNECTION, returning an HTTP-REQUEST or NIL.

The codec parser is kept per connection so a message split across reads is
resumed, not restarted."
  (let ((st (or (cl-cht:cht-gethash connection *connection-parsers*)
                (setf (cl-cht:cht-gethash connection *connection-parsers*)
                      (%make-parse-state)))))
    (let ((condition (codec-feed st data)))
      (when condition
        (error condition)))
    (when (parse-state-codec-done st)
      (let ((result (codec-result st)))
        (reset-codec-message st)
        result))))

;;; ---- adapted from request.lisp ----
(defun build-request-env (http-request connection &key (default-port 80))
  "Build request environment from HTTP request and connection.
DEFAULT-PORT is used when the Host header names no port; a TLS listener
passes 443 so HTTPS requests do not advertise the plain-HTTP default."
  (let* ((headers (http-request-headers http-request))
         (host (gethash "host" headers))
         (server-name "localhost")
         (server-port (or (and connection
                               (ignore-errors
                                 (cl-pnet:connection-local-port connection)))
                          default-port)))
    (when host
      ;; A trailing colon with nothing after it, a non-numeric port, or a
      ;; bracketed IPv6 literal are all real Host headers; parse-integer
      ;; without :junk-allowed turned the first two into a 500 for the whole
      ;; connection. Garbage keeps the default port - the value is advisory
      ;; for the app env, and a mangled port must never fail a request.
      (if (and (> (length host) 0) (char= (aref host 0) #\[))
          (let ((close (position #\] host)))
            (when close
              (setf server-name (subseq host 0 (1+ close)))
              (when (and (< (1+ close) (length host))
                         (char= (aref host (1+ close)) #\:))
                (let ((port (parse-integer host :start (+ close 2)
                                           :junk-allowed t)))
                  (when (and port (<= 1 port 65535))
                    (setf server-port port))))))
          (let ((pos (position #\: host :from-end t)))
            (if pos
                (let ((port (parse-integer (subseq host (1+ pos))
                                           :junk-allowed t)))
                  (setf server-name (subseq host 0 pos))
                  (when (and port (<= 1 port 65535))
                    (setf server-port port)))
                (setf server-name host)))))
    (let* ((peer (when (and connection (fboundp 'cl-pnet:connection-peer-address))
                  (ignore-errors (cl-pnet:connection-peer-address connection))))
          (remote-addr (or (getf peer :address) "127.0.0.1"))
          (remote-port (or (getf peer :port) 0)))
      (list :request-method (let ((m (http-request-method http-request)))
                      ;; The parser's own keyword, normally: no string is
                      ;; built and no comparison runs. The string table is
                      ;; kept for a request that reached here another way.
                      (if (symbolp m)
                          m
                          (cond ((string-equal m "GET") :get)
                                ((string-equal m "POST") :post)
                                ((string-equal m "PUT") :put)
                                ((string-equal m "DELETE") :delete)
                                ((string-equal m "HEAD") :head)
                                ((string-equal m "OPTIONS") :options)
                                ((string-equal m "PATCH") :patch)
                                (t (intern (string-upcase m) :keyword)))))
          :script-name ""
          :path-info (or (http-request-path http-request) "/")
          :query-string (http-request-query-string http-request)
          :request-uri (let ((path (or (http-request-path http-request)
                                       "/"))
                             (query (http-request-query-string
                                     http-request)))
                         (if (and query (plusp (length query)))
                             (concatenate 'string path "?" query)
                             path))
          :server-name server-name
          :server-port server-port
           :server-protocol (if (= 1 (http-request-minor-version http-request))
                                :http/1.1
                                :http/1.0)
          :remote-addr (if (stringp remote-addr) remote-addr "127.0.0.1")
          :remote-port (if (integerp remote-port) remote-port 0)
          :request-start (get-internal-real-time)
          :headers headers
          :raw-body (http-request-body-octets http-request)
          :body (http-request-body http-request)
          :content-length (when (get-header headers "content-length")
                            (parse-integer (get-header headers "content-length") :junk-allowed t))
          :content-type (get-header headers "content-type")
          ;; The downstream connection, for applications that answer
          ;; asynchronously: an app that returns :async delivers its response
          ;; itself, later, through send-response on this connection. Added
          ;; alongside the async contract; existing keys are untouched.
          :connection connection))))

;;; Stable request contract across H1, H2 and H3.
;;;
;;; The three servers build the same plist keys, but two of them differ in
;;; type: H1 and H2 keep :HEADERS in a hash-table and :BODY as a string with
;;; the wire octets alongside in :RAW-BODY, while H3 keeps :HEADERS as an
;;; alist of (name . value) string pairs and :BODY as an octet vector with no
;;; :RAW-BODY at all. An application that branches on the server kind to read
;;; a header or a body breaks the next time a listener is added; these
;;; readers take any of the three shapes, and NORMALIZE-REQUEST-ENV rewrites
;;; an env into the common one (hash-table headers, octet-vector :RAW-BODY)
;;; for code that wants to hold onto it.

(defun env-header (env name)
  "One request header value by NAME (a string, any case), or NIL. Reads the
H1/H2 hash-table shape as well as the H3 alist of (name . value) pairs."
  (let ((headers (getf env :headers)))
    (cond ((hash-table-p headers)
           ;; The exact name first: HTTP/1 and H2 store downcased names and
           ;; every hot caller passes a lowercase literal, so downcasing
           ;; first consed a fresh string per lookup for a copy that never
           ;; differed - 13% of the server's allocation under keep-alive
           ;; load, which GET-HEADER already knew.
           (or (gethash name headers)
               (gethash (string-downcase name) headers)))
          ((listp headers)
           (cdr (assoc name headers :test #'string-equal))))))

(defun combine-header-pairs (pairs)
  "PAIRS as an alist with duplicate field names combined.
Cookie values join with \"; \", every other duplicate with \", \" - the
Cookie rule matters on HTTP/2, where a client may split one Cookie into
several fields; overwriting instead of joining dropped the session or CSRF
cookie."
  (let ((order nil)
        (values (make-hash-table :test #'equal)))
    (dolist (pair pairs)
      (let* ((name (string-downcase (string (car pair))))
             (value (if (consp (cdr pair)) (second pair) (cdr pair)))
             (value (or value "")))
        (unless (gethash name values)
          (push name order))
        (let ((old (gethash name values)))
          (setf (gethash name values)
                (if old
                    (concatenate 'string old
                                 (if (string= name "cookie") "; " ", ")
                                 value)
                    value)))))
    (loop for name in (nreverse order)
          collect (cons name (gethash name values)))))

(defun env-set (env key value)
  "Set KEY to VALUE in ENV in place, even when KEY is not present yet.

SETF GETF on a plist with an absent key may rebuild the local list binding
instead of mutating the list the server still holds.  A completion hook or
an async responder reads that original list, so an added key has to reach it.
Returns VALUE."
  (let ((cell (member key env :test #'eq)))
    (if cell
        (setf (cadr cell) value)
        (nconc env (list key value))))
  value)

(defun simple-octets (value)
  "VALUE copied into a simple (UNSIGNED-BYTE 8) vector. The H2 buffer is
adjustable and fill-pointered, and downstream codecs want a simple octet
vector rather than the accumulation buffer itself."
  (if (typep value '(simple-array (unsigned-byte 8) (*)))
      value
      (let ((out (make-array (length value)
                             :element-type '(unsigned-byte 8))))
        (replace out value)
        out)))

(defun env-body-bytes (env &key (copy t))
  "The request body as an octet vector, or NIL. Prefers :RAW-BODY (the
exact wire octets H1 and H2 keep); otherwise UTF-8-encodes a string :BODY,
and passes an octet-vector :BODY through (the H3 shape).

COPY defaults to T: callers that keep the vector get a simple array, so an
adjustable transport buffer cannot escape and be mutated.  A caller that
consumes it immediately may pass :COPY NIL to avoid duplicating a large body;
the FastCGI request builder copies it into the outgoing request anyway."
  (let ((raw (getf env :raw-body))
        (body (getf env :body)))
    (flet ((deliver (value)
             (if copy (simple-octets value) value)))
      (cond ((and (vectorp raw)
                  (typep raw '(vector (unsigned-byte 8)))
                  (plusp (length raw)))
             (deliver raw))
            ((typep body '(vector (unsigned-byte 8)))
             (deliver body))
            ((stringp body) (string-to-utf8-bytes body))))))

(defun env-body-string (env)
  "The request body as a string, or NIL. Returns a string :BODY unchanged;
otherwise decodes the octet :BODY/:RAW-BODY as UTF-8 (the H3 shape, and any
binary body read through the byte readers)."
  (let ((body (getf env :body)))
    (cond ((stringp body) body)
          ((typep body '(vector (unsigned-byte 8)))
           (flexi-streams:octets-to-string body :external-format :utf-8))
          ((vectorp (getf env :raw-body))
           (flexi-streams:octets-to-string (getf env :raw-body)
                                           :external-format :utf-8)))))

(defun normalize-request-env (env)
  "A copy of ENV in the common shape: :HEADERS as a hash-table keyed by
downcased strings, :RAW-BODY as the request octets (vector or NIL), and
:BODY untouched (a string from H1/H2, octets from H3). ENV itself is not
modified, so normalizing is safe on an env the server still owns."
  (let ((headers (make-hash-table :test #'equal))
        (raw (env-body-bytes env)))
    (let ((in (getf env :headers)))
      (cond ((hash-table-p in)
             (maphash (lambda (k v)
                        (setf (gethash (string-downcase (string k)) headers) v))
                      in))
            ((listp in)
             (dolist (pair in)
               (setf (gethash (string-downcase (string (car pair))) headers)
                     (cdr pair))))))
    (append (list :headers headers
                  :raw-body (when (and (vectorp raw) (plusp (length raw)))
                              raw))
            (loop for (k v) on env by #'cddr
                  unless (member k '(:headers :raw-body))
                  append (list k v)))))

(defun xml-escape (s)
  "Escape S for inclusion in XML/HTML text. Returns empty string for NIL."
  (with-output-to-string (out)
    (loop for c across (or s "") do
      (case c
        (#\< (write-string "&lt;" out))
        (#\> (write-string "&gt;" out))
        (#\& (write-string "&amp;" out))
        (#\" (write-string "&quot;" out))
        (t (write-char c out))))))

(defun base64url-decode (text)
  "TEXT (base64url) as a byte vector, or NIL when it is not valid base64url."
  (handler-case
      (let* ((fixed (coerce
                     (loop for c across text
                           collect (case c
                                     (#\- #\+) (#\_ #\/) (t c)))
                     'string))
             (rem (mod (length fixed) 4))
             (padded (if (zerop rem)
                          fixed
                          (concatenate 'string fixed
                                       (make-string (- 4 rem)
                                                  :initial-element #\=))))
             (bytes (cl-base64:base64-string-to-usb8-array padded)))
        (coerce bytes 'vector))
    (error (e) (declare (ignore e)) nil)))

;;; ---- adapted from response.lisp ----
;; *EARLY-HINTS* and *SERVER-HEADER* live here because SEND-RESPONSE and
;; ENSURE-SERVER-HEADER-PAIRS below read both.
(defvar *early-hints* nil
  "When non-NIL, send a 103 Early Hints response with Link headers before the final response.")

(defvar *server-header*
  (let ((version (ignore-errors (asdf:component-version (asdf:find-system "balkort-tests")))))
    (if version (format nil "test-server/~A" version) "test-server"))
  "Value sent in the `Server` response header.  NIL omits the header.")

;; The response path runs once per request; at SBCL's default (SPEED 1) every
;; aref, length and fixnum op in the loops below stayed a full call.
(declaim (optimize (speed 3) (safety 1) (debug 1)))

(defvar *header-name-cache* (cl-cht:make-cht :test 'equal :size 64 :mode :auto)
  "Cache of downcased header names.

Shared by every HTTP worker thread, so it must be a concurrent table: a
plain CL hash table triggers SBCL's unsafe-concurrent-operations error in
multi-worker mode, and silently corrupts on implementations without that
check.")

(defun header-name-string (name)
  "The field name as it goes on the wire.
A keyword or symbol is written as its name, downcased: RFC 9110 5.1 makes field
names case-insensitive and lower case is the convention, and printing the symbol
itself would put a colon in front of it."
  (let ((text (cond ((stringp name) name)
                    ((symbolp name) (symbol-name name))
                    (t (princ-to-string name)))))
    (or (cl-cht:cht-gethash text *header-name-cache*)
        (setf (cl-cht:cht-gethash text *header-name-cache*)
              (if (every (lambda (c) (or (not (alpha-char-p c)) (lower-case-p c))) text)
                  text
                  (string-downcase text))))))

(defun header-pairs (headers)
  "The headers as a list of (NAME . VALUE) conses, with NAME a string.

The shapes an application returns all appear here, because all three are in use:
a Clack-style plist (:content-type \"text/plain\"), a list of pairs
(\"content-type\" . \"text/plain\"), and a hash table. Reading a list of pairs
with the plist walk leaves a cons as the name and NIL as the value, and printing
that puts the cons into the response."
  (cond
    ((null headers) nil)
    ((hash-table-p headers)
     (let ((pairs nil))
       (maphash (lambda (k v) (push (cons (header-name-string k) v) pairs)) headers)
       (nreverse pairs)))
    ;; A list of pairs: the first element is a cons. A plist's first element is
    ;; a name, which is a keyword or a string and never a cons, so the two are
    ;; told apart by one test. Looking at the second element as well would call
    ;; a one-pair list a plist, which is most of them.
    ((consp (first headers))
     (mapcar (lambda (pair) (cons (header-name-string (car pair)) (cdr pair)))
             headers))
    (t
     (loop for (name value) on headers by #'cddr
           collect (cons (header-name-string name) value)))))

(defvar *wire-name-cache* (cl-cht:make-cht :test 'equal :size 64 :mode :auto)
  "Downcased field name -> the title-cased octets HTTP/1 puts on the wire.

The same handful of names goes out on every response, so neither the
title-casing nor the encoding is worth doing per request: a hit is one lookup
and a copy of bytes the caller needs anyway. Shared across HTTP worker
threads, so this uses the concurrent table implementation.")

(defvar *canonical-header-names*
  '(("etag" . "ETag")
    ("te" . "TE")
    ("www-authenticate" . "WWW-Authenticate")
    ("content-md5" . "Content-MD5")
    ("x-xss-protection" . "X-XSS-Protection"))
  "Field names whose canonical spelling is not simple title case.
Title-casing every hyphen-delimited word gives Etag and Www-Authenticate;
nginx writes ETag and WWW-Authenticate, and these are the names that differ.")

(declaim (ftype (function (string) (simple-array (unsigned-byte 8) (*)))
                wire-name-octets))
(defun wire-name-octets (name)
  "NAME as the title-cased octets HTTP/1.x writes, cached.
Each hyphen-delimited word starts with an uppercase letter, matching
nginx/Apache - that is what TITLE-CASE-HEADER-NAME built as a string, which
then had to be encoded again before it could be sent. A handful of names have
a canonical spelling that title case would get wrong; those are in
*CANONICAL-HEADER-NAMES*."
  (or (cl-cht:cht-gethash name *wire-name-cache*)
      (setf (cl-cht:cht-gethash name *wire-name-cache*)
            (let* ((cap t)
                   ;; COERCE, not a SIMPLE-STRING declaration: a caller may
                   ;; hand in an adjustable string, and the copies are per
                   ;; unique field name, not per response.
                   (text (the simple-string
                              (coerce (or (cdr (assoc (string-downcase name)
                                                       *canonical-header-names*
                                                       :test #'string=))
                                          (if (every (lambda (c)
                                                       (or (not (alpha-char-p c))
                                                           (lower-case-p c)))
                                                     name)
                                              name
                                              (string-downcase name)))
                                      'simple-string)))
                   (out (make-array (length text) :element-type '(unsigned-byte 8))))
              (dotimes (i (length text) out)
                (let* ((c (char text i))
                       (code (char-code c)))
                  ;; Field names are ASCII tokens (RFC 9110 5.8.1), so the
                  ;; title case is an a-z step in char codes. CHAR-UPCASE on
                  ;; a general CHARACTER is not open-coded; it is also wrong
                  ;; for the token grammar, which has no non-ASCII letters.
                  (setf (aref out i)
                        (if (and cap (<= 97 code) (<= code 122))
                            (- code 32)
                            code))
                  (setf cap (char= c #\-))))))))

;;; INLINE has to be proclaimed before the first call, or the calls compiled
;;; earlier in this file miss the expansion (SBCL warns). Header BLOCK is the
;;; first caller, below.
(declaim (inline %fill-text %fill-octets %fill-crlf %fill-number %fill-hex))
(declaim (ftype (function ((simple-array (unsigned-byte 8) (*)) fixnum string)
                          fixnum)
                %fill-text))

(declaim (ftype (function (fixnum) fixnum) %decimal-length))
(defun %decimal-length (n)
  "Digits N takes when written in decimal - the same three cases %FILL-NUMBER
handles."
  (cond ((< n 10) 1)
        ((< n 100) 2)
        (t 3)))

(defun %fill-text (out pos text)
  "TEXT latin-1 at POS; the index just past it. The same characters, and the
same refusal, as SB-EXT:STRING-OCTETS in latin-1 gave."
  (declare (type (simple-array (unsigned-byte 8) (*)) out)
           (type fixnum pos)
           (type string text)
           (optimize (speed 3) (safety 1) (debug 0)))
  ;; COERCE, because a header value may be an adjustable string and CHAR on
  ;; a non-simple STRING is not open-coded. Copying only happens for those.
  (let* ((text (the simple-string (coerce text 'simple-string)))
         (n (length text)))
    (declare (type fixnum n))
    (dotimes (k n)
      (declare (type fixnum k))
      (let ((code (char-code (char text k))))
        (declare (type (integer 0 1114111) code))
        (setf (aref out (+ pos k))
              (if (< code 256)
                  code
                  (error "A character above 255 has no octet on the wire: ~S"
                         text)))))
    (+ pos n)))

(declaim (ftype (function ((simple-array (unsigned-byte 8) (*)) fixnum
                           (simple-array (unsigned-byte 8) (*)))
                          fixnum)
                %fill-octets))

(defun %fill-octets (out pos octets)
  "OCTETS at POS; the index just past them."
  (declare (type (simple-array (unsigned-byte 8) (*)) out)
           (type fixnum pos)
           (type (simple-array (unsigned-byte 8) (*)) octets)
           (optimize (speed 3) (safety 1) (debug 0)))
  (replace out octets :start1 pos)
  (+ pos (length octets)))

(defun %fill-crlf (out pos)
  (declare (type (simple-array (unsigned-byte 8) (*)) out)
           (type fixnum pos)
           (optimize (speed 3) (safety 1) (debug 0)))
  (setf (aref out pos) 13
        (aref out (1+ pos)) 10)
  (+ pos 2))

(declaim (inline digit-char-octet))
(defun digit-char-octet (n)
  "The uppercase hex digit for 0-15 as its octet."
  (declare (type fixnum n))
  ;; '0' is 48, 'A' is 65: digits above 9 skip the seven punctuation
  ;; characters between '9' and 'A'.  The old formula added N-9, which
  ;; turned A-F into 1-6 and produced malformed chunk lengths for any
  ;; body from 10 to 15 (and every length whose hex digits include A-F).
  (the fixnum (+ 48 (if (< n 10) n (+ n 7)))))

(declaim (ftype (function ((simple-array (unsigned-byte 8) (*)) fixnum fixnum)
                          fixnum)
                %fill-hex))
(defun %fill-hex (out pos n)
  "N in uppercase hex at POS; the index just past it - the digits ~X writes,
which is what a chunk length line is."
  (declare (type (simple-array (unsigned-byte 8) (*)) out)
           (type fixnum pos n)
           (optimize (speed 3) (safety 1) (debug 0)))
  (let ((digits (if (plusp n) (max 1 (ceiling (integer-length n) 4)) 1))
        (value n))
    (declare (type fixnum digits value))
    (loop for k downfrom (1- digits) to 0
          do (setf (aref out (+ pos k)) (digit-char-octet (logand value 15))
                   value (ash value -4)))
    (the fixnum (+ pos digits))))

(declaim (ftype (function ((simple-array (unsigned-byte 8) (*)) fixnum fixnum)
                          fixnum)
                %fill-number))
(defun %fill-number (out pos n)
  "N in decimal at POS; the index just past it. Three digits covers every
status and every chunk length this layer prints."
  (declare (type (simple-array (unsigned-byte 8) (*)) out)
           (type fixnum pos n)
           (optimize (speed 3) (safety 1) (debug 0)))
  (cond ((< n 10)
         (setf (aref out pos) (+ 48 n))
         (1+ pos))
        ((< n 100)
         (setf (aref out pos) (+ 48 (truncate n 10))
               (aref out (1+ pos)) (+ 48 (mod n 10)))
         (+ pos 2))
        (t (setf (aref out pos) (+ 48 (truncate n 100))
                 (aref out (1+ pos)) (+ 48 (mod (truncate n 10) 10))
                 (aref out (+ pos 2)) (+ 48 (mod n 10)))
           (+ pos 3))))

(declaim (ftype (function (fixnum) simple-string) get-status-text))
(declaim (ftype (function (fixnum list t fixnum fixnum)
                          (simple-array (unsigned-byte 8) (*)))
                header-block))
(defun header-block (status pairs close major-version minor-version)
  "The whole header block as octets, ready for the wire.

Sending the status line, each header and the blank line separately cost a
syscall, a copy and an allocation each - a dozen of them for an ordinary
response, on the hot path of every request. One buffer, one write.

The size is known before a byte is written, so OUT is exactly that big and
is filled by index: filling an adjustable vector a byte at a time through
VECTOR-PUSH-EXTEND costs a type dispatch and a bounds test per byte, which
was 6.7us of a 23us request. The field names are collected once, so the
sizing pass and the filling pass do not both go looking for them.

PAIRS is the header list as (NAME . VALUE) string pairs, computed by the
caller: the response path needs them anyway, and walking the headers three
times per response built three lists and downcased every name three times."
  (declare (type fixnum status major-version minor-version)
           (type list pairs))
  (let* ((status-text (get-status-text status))
         (count (length pairs))
         (names (make-array count))
         ;; "HTTP/" + version + "." + version + " " is 9, then the status
         ;; and its reason and CRLF, then each name with ": " and its value
         ;; and CRLF, then "Connection: close" and CRLF when closing, then
         ;; the blank line that ends the head.
         (size (+ 9 (%decimal-length status) (length status-text) 5
                      (if close (+ 17 2) 0)))
         (index 0))
    (declare (type fixnum size index))
    (dolist (pair pairs)
      (let* ((value (cdr pair))
             (text (if (stringp value) value (princ-to-string value)))
             (name (if (= major-version 1)
                       (wire-name-octets (car pair))
                       (the (simple-array (unsigned-byte 8) (*))
                            (string-to-bytes
                             (header-name-string (car pair)))))))
        (setf (aref names index) name)
        (incf size (+ 4 (length name) (length text)))
        (incf index)))
    (let ((out (make-array size :element-type '(unsigned-byte 8)))
          (pos 0))
      (declare (type fixnum pos))
      (setf pos (%fill-text out pos "HTTP/"))
      (setf (aref out pos) (+ 48 major-version))
      (incf pos)
      (setf (aref out pos) 46)
      (incf pos)
      (setf (aref out pos) (+ 48 minor-version))
      (incf pos)
      (setf (aref out pos) 32)
      (incf pos)
      (setf pos (%fill-number out pos status))
      (setf (aref out pos) 32)
      (incf pos)
      (setf pos (%fill-text out pos status-text))
      (setf pos (%fill-crlf out pos))
      (let ((i 0))
        (declare (type fixnum i))
        (dolist (pair pairs)
          (let ((value (cdr pair))
                (name (aref names i)))
            (declare (type (simple-array (unsigned-byte 8) (*)) name))
            (if (= major-version 1)
                (setf pos (%fill-octets out pos name))
                (setf pos (%fill-text out pos (header-name-string (car pair)))))
            (setf (aref out pos) 58     ; ":"
                  (aref out (1+ pos)) 32 ; " "
                  pos (+ pos 2))
            (setf pos (%fill-text out pos
                                  (if (stringp value) value
                                      (princ-to-string value))))
            (setf pos (%fill-crlf out pos)))
          (incf i)))
      (when close
        (setf pos (%fill-text out pos "Connection: close"))
        (setf pos (%fill-crlf out pos)))
      (setf pos (%fill-crlf out pos))
      (assert (= pos size) (pos size) "header block filled ~A of ~A" pos size)
      out)))

(defun send-headers (connection status headers &optional close (major-version 1) (minor-version 1))
  "Send HTTP headers."
  (cl-pnet:send-data connection
                     (header-block status (header-pairs headers) close
                                   major-version minor-version)))

(defun send-body (connection body)
  "Send response body. Strings are UTF-8, matching the other protocols and
the Content-Length/ chunk sizes the caller measured. A pathname is a
body-source: its pieces go out one write at a time, and this call returns
before the file is finished when the socket takes only part of it."
  (etypecase body
    (null nil)
    (string (cl-pnet:send-data connection
                              (string-to-utf8-bytes body)))
    (pathname (send-body-source
               (lambda (octets &key on-write on-error last)
                 (declare (ignore last))
                 (cl-pnet:send-data connection octets
                                   :on-write on-write :on-error on-error))
               (make-file-body-source body)))
    (body-source (send-body-source
                  (lambda (octets &key on-write on-error last)
                    (declare (ignore last))
                    (cl-pnet:send-data connection octets
                                      :on-write on-write :on-error on-error))
                  body))
    (vector (cl-pnet:send-data connection body))
    (list (dolist (chunk body)
            (when chunk
              ;; A byte-vector chunk travels as it is; a string is turned
              ;; into octets by the socket layer, which does it at C speed.
              ;; Turning a byte vector into a string and back was a copy in
              ;; each direction, for nothing.
              (cl-pnet:send-data connection chunk))))))

(declaim (ftype (function (t)
                          (values (simple-array (unsigned-byte 8) (*)) &optional))
                chunk-octets))
(defun chunk-octets (chunk)
  "CHUNK as octets for the wire. Strings are UTF-8, the encoding every
protocol sends a body in; byte vectors travel as they are. A byte vector
that is not simple - an adjustable buffer with a fill pointer, which is how
this server accumulates bodies - is copied to a simple one so the REPLACE and
AREF downstream can use their fast paths."
  (etypecase chunk
    (null (make-array 0 :element-type '(unsigned-byte 8)))
    (string (string-to-utf8-bytes chunk))
    ((simple-array (unsigned-byte 8) (*)) chunk)
    (list (coerce chunk '(simple-array (unsigned-byte 8) (*))))
    (vector (coerce (subseq chunk 0)
                    '(simple-array (unsigned-byte 8) (*))))))

;;; Streaming bodies ------------------------------------------------------
;;
;; A body given as a pathname used to be read into one array before its first
;; octet could go out, so a 1 GiB file cost 1 GiB of server memory for as long
;; as it took to send.  A body-source is the same body as a sequence of pieces:
;; one 64 KiB buffer is live at a time, and the next piece is read only after
;; the previous write has gone out.  A streaming writer (the Clack responder
;; returning a writer) uses the same type with pieces arriving from the
;; application instead of from a file.

(defconstant +stream-piece-size+ (* 64 1024)
  "Octets per piece for a streamed body. One page-sized write per turn, not a
whole file in memory.")

(defstruct (body-source (:constructor %make-body-source) (:copier nil))
  (kind :bytes :type symbol)            ; :file or :writer
  (stream nil)                          ; open input stream, :FILE only
  (remaining 0 :type integer)           ; octets left, :FILE only
  (length nil)                          ; wire octets if known, else NIL
  (queue-head nil)                      ; entries: (octets on-write on-error)
  (queue-tail nil)
  (queued 0 :type integer)              ; queued, not yet handed to transport
  (in-flight 0 :type integer)           ; handed to transport, not yet written
  (closed nil)
  (pump nil)                            ; protocol's kick function
  (lock (bordeaux-threads:make-lock "test-server body source"))
  (waiters (bordeaux-threads:make-condition-variable
            :name "test-server body source waiters")
           :read-only t)
  (waiters-count 0 :type integer))

(defun make-file-body-source (pathname &key start end)
  "A body-source for PATHNAME, from START (default 0) to END (default EOF).
The file is opened once; each call to BODY-SOURCE-NEXT reads at most
+STREAM-PIECE-SIZE+ octets. START and END are byte offsets, so a Range
response is the same source with a smaller window."
  (let* ((stream (open pathname :direction :input
                                :element-type '(unsigned-byte 8)))
         (start (or start 0))
         (end (or end (file-length stream))))
    (when (plusp start)
      (file-position stream start))
    (%make-body-source :kind :file
                       :stream stream
                       :remaining (max 0 (- end start))
                       :length (max 0 (- end start)))))

(defun make-writer-body-source ()
  "A body-source fed by an application's streaming writer."
  (%make-body-source :kind :writer))

(defun parse-byte-range-spec (text)
  "Parse one byte-range-spec: START-END, START- or -SUFFIX.
Returns (VALUES KIND FIRST LAST); KIND is :RANGE, :FROM or :SUFFIX, and the
unused endpoint is NIL."
  (let ((dash (position #\- text)))
    (when dash
      (let ((a (subseq text 0 dash))
            (b (subseq text (1+ dash))))
        (cond ((and (plusp (length a)) (plusp (length b))
                    (every #'digit-char-p a) (every #'digit-char-p b))
               (values :range (parse-integer a) (parse-integer b)))
              ((and (plusp (length a)) (zerop (length b))
                    (every #'digit-char-p a))
               (values :from (parse-integer a) nil))
              ((and (zerop (length a)) (plusp (length b))
                    (every #'digit-char-p b))
               (values :suffix nil (parse-integer b)))
              (t nil))))))

(defun parse-single-range (header size)
  "The single byte range HEADER asks for, against a body of SIZE octets.
Returns (VALUES START END) with END inclusive, :UNSATISFIABLE when the range
begins past the end, or NIL when the header is absent, is not a bytes range,
or holds more than one range. A multi-range request is served whole rather
than answered with a multipart body the rest of this path does not build:
RFC 9110 14.2 lets a server ignore Range, and the client still gets every
octet."
  (when header
    (let* ((eq (position #\= header))
           (unit (and eq (string-trim '(#\Space #\Tab) (subseq header 0 eq))))
           (spec (and eq (string-trim '(#\Space #\Tab) (subseq header (1+ eq))))))
      (when (and spec (string-equal unit "bytes") (not (find #\, spec)))
        (multiple-value-bind (kind a b) (parse-byte-range-spec spec)
          (case kind
            (:suffix
             (if (or (zerop b) (zerop size))
                 :unsatisfiable
                 (values (max 0 (- size b)) (1- size))))
            (:from
             (if (or (zerop size) (>= a size))
                 :unsatisfiable
                 (values a (1- size))))
            (:range
             (cond ((or (zerop size) (>= a size)) :unsatisfiable)
                   ;; An invalid spec (last before first) is ignored, so the
                   ;; whole body is served, not an error.
                   ((< b a) nil)
                   (t (values a (min b (1- size))))))))))))

(defun remove-header-pairs (pairs name)
  (remove-if (lambda (pair) (string-equal (car pair) name)) pairs))

(defun serve-pathname-range (env status headers body)
  "Prepare BODY, a pathname, for a Range request in ENV.
Returns (VALUES STATUS HEADERS BODY). Every pathname response advertises
Accept-Ranges; a single satisfiable range becomes a 206 whose body-source is
narrowed to it, and a range past the end becomes a 416 carrying the size.
A body that is not a pathname, or one whose size cannot be read, is returned
untouched."
  (if (not (pathnamep body))
      (values status headers body)
      (let* ((method (getf env :request-method))
             (range (and (member method '(:get :head))
                         (get-header (getf env :headers) "range")))
             (size (ignore-errors
                     (with-open-file (s body :direction :input
                                           :element-type '(unsigned-byte 8))
                       (file-length s)))))
        (if (null size)
            (values status headers body)
            (let ((pairs (header-pairs headers)))
              (unless (assoc "accept-ranges" pairs :test #'string-equal)
                (setf pairs (append pairs (list (cons "Accept-Ranges" "bytes")))))
              (multiple-value-bind (start end) (parse-single-range range size)
                (cond
                  ((eq start :unsatisfiable)
                   (let* ((pairs (remove-header-pairs pairs "content-range"))
                          (pairs (remove-header-pairs pairs "content-length")))
                     (values 416
                             (append pairs
                                     (list (cons "Content-Range"
                                                 (format nil "bytes */~D" size))
                                           (cons "Content-Length" "0")))
                             #())))
                  ((null start)
                   (values status pairs body))
                  (t
                   (let* ((pairs (remove-header-pairs pairs "content-range"))
                          (pairs (remove-header-pairs pairs "content-length")))
                     (values 206
                             (append pairs
                                     (list (cons "Content-Range"
                                                 (format nil "bytes ~D-~D/~D"
                                                         start end size))
                                           (cons "Content-Length"
                                                 (format nil "~D"
                                                         (1+ (- end start))))))
                             (make-file-body-source body :start start
                                                         :end (1+ end))))))))))))

(defun streaming-body-p (body)
  "T when BODY must be sent in pieces rather than held as one array: a
pathname, or a body-source an application already handed over."
  (or (pathnamep body) (body-source-p body)))

(defun ensure-body-source (body)
  (cond ((body-source-p body) body)
        ((pathnamep body) (make-file-body-source body))
        (t (error "not a streaming body: ~S" (type-of body)))))

(defun body-source-kick (source)
  "Let SOURCE's protocol pump send whatever is queued, if any."
  (let ((pump (body-source-pump source)))
    (when pump (funcall pump)))
  t)

(defun body-source-wake-waiters (source)
  "Wake every thread in BODY-SOURCE-WAIT.  The lock must be held.

Bordeaux-threads v1 has CONDITION-NOTIFY (one waiter), not a broadcast, so
notify as many times as there are waiters."
  (dotimes (i (body-source-waiters-count source))
    (declare (ignore i))
    (bordeaux-threads:condition-notify (body-source-waiters source))))

(defun body-source-pending (source)
  "Octets SOURCE still owes the wire: queued but unsent plus sent-but-
unacknowledged.  This is the number a producer should bound; zero means the
last piece has gone out."
  (bordeaux-threads:with-lock-held ((body-source-lock source))
    (+ (body-source-queued source) (body-source-in-flight source))))

(defun body-source-wait (source &key (max-pending 0) timeout)
  "Block until SOURCE has at most MAX-PENDING octets pending, or TIMEOUT.

Returns (VALUES PENDING NOTIFIED).  NOTIFIED is NIL when TIMEOUT expired first.
Call this from a producer thread, never from the event-loop thread: the loop is
what drains SOURCE, so a blocking wait there could never return."
  (bordeaux-threads:with-lock-held ((body-source-lock source))
    (loop
      (let ((pending (+ (body-source-queued source)
                        (body-source-in-flight source))))
        (when (or (<= pending max-pending)
                  (body-source-finished-p source))
          (return (values pending t)))
        (incf (body-source-waiters-count source))
        (unwind-protect
             (unless (bordeaux-threads:condition-wait
                      (body-source-waiters source) (body-source-lock source)
                      :timeout timeout)
               (return (values pending nil)))
          (decf (body-source-waiters-count source)))))))

(defvar *body-source-total-in-flight* 0
  "Octets handed to a transport but not yet written, across every response.
A streamed body keeps this at one piece per response, so it is the number that
shows memory does not grow with the body's length.")

(defvar *body-source-total-in-flight-lock*
  (bordeaux-threads:make-lock "test-server body source total"))

(defun body-source-total-in-flight ()
  "Octets every streamed response currently has buffered awaiting a write."
  (bordeaux-threads:with-lock-held (*body-source-total-in-flight-lock*)
    *body-source-total-in-flight*))

(defun body-source-note-sent (source octets)
  "Account OCTETS as written and wake anyone waiting for room."
  (bordeaux-threads:with-lock-held ((body-source-lock source))
    (setf (body-source-in-flight source)
          (max 0 (- (body-source-in-flight source) octets)))
    (bordeaux-threads:with-lock-held (*body-source-total-in-flight-lock*)
      (setf *body-source-total-in-flight*
            (max 0 (- *body-source-total-in-flight* octets))))
    (body-source-wake-waiters source)))

(defun body-source-mark-in-flight (source octets)
  "Account OCTETS as handed to the transport, not yet written."
  (bordeaux-threads:with-lock-held ((body-source-lock source))
    (incf (body-source-in-flight source) octets)
    (bordeaux-threads:with-lock-held (*body-source-total-in-flight-lock*)
      (incf *body-source-total-in-flight* octets))))

(defun body-source-write (source octets &key on-write on-error)
  "Give OCTETS to SOURCE's writer queue.  The protocol's pump sends it in
turn; nothing is copied twice, and an octet vector the caller keeps is copied
here because the pump may still be holding it after the writer returns.
ON-WRITE runs once OCTETS has gone out; ON-ERROR runs with the condition when
the write fails.  Use ON-WRITE to produce the next piece only after this one,
which is how a writer keeps a large generated body out of memory."
  (when (and octets (plusp (length octets)))
    (let ((copy (if (typep octets '(simple-array (unsigned-byte 8) (*)))
                    (copy-seq octets)
                    (coerce octets '(simple-array (unsigned-byte 8) (*))))))
      (bordeaux-threads:with-lock-held ((body-source-lock source))
        (when (body-source-closed source)
          (error "write to a body source that is already closed"))
        (let ((cell (list (list copy on-write on-error))))
          (if (body-source-queue-tail source)
              (setf (cdr (body-source-queue-tail source)) cell)
              (setf (body-source-queue-head source) cell))
          (setf (body-source-queue-tail source) cell)
          (incf (body-source-queued source) (length copy))))))
  ;; Wake the protocol's pump now that there is something to send.  Before the
  ;; response has started the pump is not set yet, and the first pump reads
  ;; whatever is already queued.
  (body-source-kick source)
  t)

(defun body-source-close (source)
  "No more pieces will be written to SOURCE.  Pieces already queued still go."
  (bordeaux-threads:with-lock-held ((body-source-lock source))
    (setf (body-source-closed source) t)
    (body-source-wake-waiters source))
  t)

(defun body-source-finish (source)
  "Release a source's resources once its last piece has gone out."
  (when (body-source-stream source)
    (ignore-errors (close (body-source-stream source)))
    (setf (body-source-stream source) nil))
  (bordeaux-threads:with-lock-held ((body-source-lock source))
    (setf (body-source-queue-head source) nil
          (body-source-queue-tail source) nil
          (body-source-queued source) 0
          (body-source-in-flight source) 0
          (body-source-closed source) t
          (body-source-pump source) nil)
    (body-source-wake-waiters source)))

(defun body-source-finished-p (source)
  "T when SOURCE has sent everything and released its file or queue."
  (and (body-source-closed source)
       (null (body-source-stream source))
       (zerop (body-source-queued source))
       (zerop (body-source-in-flight source))))

(defun body-source-next (source)
  "The next piece of SOURCE, as (VALUES OCTETS STATE ON-WRITE ON-ERROR).

STATE is :MORE when another piece follows, :LAST when this is the final piece,
:WAIT when a writer has produced nothing yet, and :DONE when there is nothing
at all left to send.  ON-WRITE and ON-ERROR are the callbacks the application
attached to this piece, or NIL."
  (ecase (body-source-kind source)
    (:file
     (let ((left (body-source-remaining source)))
       (if (<= left 0)
           (values nil :done nil nil)
           (let* ((n (min +stream-piece-size+ left))
                  (buf (make-array n :element-type '(unsigned-byte 8)))
                  (got (read-sequence buf (body-source-stream source) :end n)))
             (cond ((zerop got)
                    (setf (body-source-remaining source) 0)
                    (values nil :done nil nil))
                   (t
                    (decf (body-source-remaining source) got)
                    (values (if (= got n) buf (subseq buf 0 got))
                            (if (zerop (body-source-remaining source))
                                :last :more)
                            nil nil)))))))
    (:writer
     (bordeaux-threads:with-lock-held ((body-source-lock source))
       (let ((entry (pop (body-source-queue-head source))))
         (when (null (body-source-queue-head source))
           (setf (body-source-queue-tail source) nil))
         (cond (entry
                (let ((piece (first entry)))
                  (decf (body-source-queued source) (length piece))
                  (values piece
                          (if (and (body-source-closed source)
                                   (null (body-source-queue-head source)))
                              :last :more)
                          (second entry)
                          (third entry))))
               ((body-source-closed source) (values nil :done nil nil))
               (t (values nil :wait nil nil))))))))

(defun make-chunk-frame (data)
  "DATA framed as one HTTP/1.1 chunk: hex length, CRLF, bytes, CRLF."
  (let* ((n (length data))
         (digits (max 1 (ceiling (integer-length n) 4)))
         (out (make-array (+ digits 2 n 2) :element-type '(unsigned-byte 8)))
         ;; The length is BIG-endian hex: "10000" for 65536.  Writing the
         ;; low nibble first produced "00001", which a client reads as one
         ;; octet and then reports the body as malformed.
         (pos (%fill-hex out 0 n)))
    (setf (aref out pos) 13
          (aref out (1+ pos)) 10)
    (incf pos 2)
    (replace out data :start1 pos)
    (incf pos n)
    (setf (aref out pos) 13
          (aref out (1+ pos)) 10)
    out))

(defvar +chunked-end-octets+
  #(48 13 10 13 10)
  "The zero chunk that ends a chunked body: 0, CRLF, CRLF.
A constant, because FORMAT built it into a fresh string on every response.")

(defun send-body-source (send source &key chunked on-done)
  "Send SOURCE through SEND, one piece per write.

SEND is called as (funcall SEND OCTETS :ON-WRITE FN :ON-ERROR FN).  The next
piece is read only from the previous write's ON-WRITE callback, so at most one
piece is alive at a time.  Returns T when the whole body has gone out (ON-DONE
has run), or NIL when it is still in progress.  CHUNKED frames each piece with
the HTTP/1.1 chunked coding and ends the body with the zero chunk.  ON-DONE is
called exactly once, after the final write (or immediately for an empty body)."
  (let* ((state (list :busy nil :pumping nil :again nil :finished nil
                      :lock (bordeaux-threads:make-lock "test-server body pump")))
         (lock (getf state :lock)))
    (labels ((done ()
               (let ((run nil))
                 (bordeaux-threads:with-lock-held (lock)
                   (unless (getf state :finished)
                     (setf (getf state :finished) t
                           run t)))
                 (when run
                   (body-source-finish source)
                   (when on-done (funcall on-done)))))
             (finish-chunked ()
               (funcall send +chunked-end-octets+
                        :on-write (lambda (n)
                                    (declare (ignore n))
                                    (done))
                        :on-error (lambda (e)
                                    (declare (ignore e))
                                    (done))))
             (finish-body (last)
               (if (and last chunked)
                   (finish-chunked)
                   (done)))
             (send-piece (data last piece-on-write piece-on-error)
               (let ((octets (length data))
                     (reported nil))
                 (labels ((complete ()
                            (unless reported
                              (setf reported t)
                              (body-source-note-sent source octets)
                              (bordeaux-threads:with-lock-held (lock)
                                (setf (getf state :busy) nil))
                              (when piece-on-write
                                (funcall piece-on-write octets))
                              (pump)))
                          (fail-piece (e)
                            (unless reported
                              (setf reported t)
                              (body-source-note-sent source octets)
                              (bordeaux-threads:with-lock-held (lock)
                                (setf (getf state :busy) nil))
                              (when piece-on-error
                                (funcall piece-on-error e))
                              (done))))
                   (body-source-mark-in-flight source octets)
                   (handler-case
                       (funcall send
                                (if chunked (make-chunk-frame data) data)
                                :last last
                                :on-write (lambda (n)
                                            (declare (ignore n))
                                            (complete))
                                :on-error #'fail-piece)
                     (error (e) (fail-piece e))))))
             (pump ()
               (let ((run nil))
                 (bordeaux-threads:with-lock-held (lock)
                   (cond ((getf state :pumping)
                          (setf (getf state :again) t))
                         ((or (getf state :busy) (getf state :finished))
                          nil)
                         (t
                          (setf (getf state :pumping) t
                                run t))))
                 (when run
                   (unwind-protect
                        (loop
                          (setf (getf state :again) nil)
                          (when (getf state :finished) (return))
                          (multiple-value-bind (data next piece-on-write piece-on-error)
                              (body-source-next source)
                            (case next
                              (:wait
                               ;; Nothing queued yet. Release the pump so the
                               ;; writer's next kick can run it: leaving
                               ;; :PUMPING set made every later write set
                               ;; :AGAIN and return, and a Clack writer that
                               ;; started after an empty queue sent no body.
                               (bordeaux-threads:with-lock-held (lock)
                                 (setf (getf state :pumping) nil))
                               (return))
                              (:done
                               (finish-body t)
                               (bordeaux-threads:with-lock-held (lock)
                                 (setf (getf state :pumping) nil))
                               (return))
                              (t
                               (bordeaux-threads:with-lock-held (lock)
                                 (setf (getf state :busy) t))
                               (send-piece data (eq next :last)
                                           piece-on-write piece-on-error))))
                          ;; A synchronous ON-WRITE sets :AGAIN and asks the
                          ;; trampoline for the next piece; an asynchronous one
                          ;; leaves :AGAIN NIL and wakes PUMP later.
                          (let ((again nil))
                            (bordeaux-threads:with-lock-held (lock)
                              (setf again (getf state :again))
                              (unless again
                                (setf (getf state :pumping) nil)))
                            (unless again (return))))
                     (when (getf state :finished)
                       (bordeaux-threads:with-lock-held (lock)
                         (setf (getf state :pumping) nil)))))
                 (getf state :finished))))
      (setf (body-source-pump source) #'pump)
      (pump))))

(defun make-body-source-writer (source)
  "The Clack streaming writer over SOURCE.

The writer is (lambda (octets &key start end close on-write on-error)).  OCTETS
are appended to SOURCE's queue and the protocol's pump sends them in turn; a
string is UTF-8, the encoding every response body uses.  NIL with :CLOSE T ends
the body, and so does any call with :CLOSE T after its piece.

ON-WRITE runs once that piece has gone out, with its octet count, so a generator
can produce the next one only then and keep a large body out of memory.
ON-ERROR runs with the condition if the write fails.  The writer returns two
values: the number of octets still pending (queued plus in flight), and SOURCE,
for BODY-SOURCE-WAIT.  OCTETS are copied, so a caller may reuse the buffer it
wrote."
  (lambda (octets &key (start 0) (end nil) (close nil) on-write on-error)
    (let ((end (if end end (and octets (length octets)))))
      (when (and octets end (> end start))
        (let ((slice (if (or (plusp start) (< end (length octets)))
                         (subseq octets start end)
                         octets)))
          (body-source-write
           source
           (if (stringp slice)
               (string-to-utf8-bytes slice)
               slice)
           :on-write on-write
           :on-error on-error))))
    (when close
      (body-source-close source)
      (body-source-kick source))
    (values (body-source-pending source) source)))

(defun send-chunked (connection body)
  "Send BODY, a list of chunks, with chunked transfer coding (RFC 9112 7.1):
each chunk as hex length, CRLF, bytes, CRLF, then the zero terminator. Empty
chunks carry no bytes and emitting one would terminate the body early, so they
are skipped rather than sent."
  (dolist (chunk body)
    (let ((data (when chunk (chunk-octets chunk))))
      (when (and data (plusp (length data)))
        (cl-pnet:send-data connection (make-chunk-frame data)))))
  (cl-pnet:send-data connection +chunked-end-octets+))

(defun response-framed-p (headers)
  "T when HEADERS already frame the body: a Transfer-Encoding or
Content-Length the application set itself. Chunked coding is only added when
it is absent, so an application that framed its own body is never second-framed."
  (response-framed-p-pairs (header-pairs headers)))

(defun response-framed-p-pairs (pairs)
  "T when the header PAIRS already frame the body."
  (or (assoc "transfer-encoding" pairs :test #'string=)
      (assoc "content-length" pairs :test #'string=)))

(defun finish-response (connection)
  "Finish response and close connection.

Also drops the per-connection tables. A non-keep-alive reply closes from here,
and without this the listener map and the HTTP/1 parser stayed for every
such connection - a leak that only showed under connection churn (the fork
model spread it over workers; one threaded process accumulates it all)."
  (ignore-errors (remove-connection-state connection))
  (cl-pnet:close-connection connection))

(declaim (ftype (function (t) (or null fixnum)) response-body-length))
(defun response-body-length (body)
  "Wire octets of BODY when known up front, else NIL. Strings are UTF-8 on
the wire, so one character may take up to four octets and LENGTH would
understate the body; vectors go octet-per-character. Lists stream chunk by
chunk, so a list does not know without walking it; a pathname or a body-source
knows its length without reading the body."
  (cond ((null body) 0)
        ((stringp body) (string-utf8-length body))
        ((vectorp body) (length body))
        ((body-source-p body) (body-source-length body))
        ((pathnamep body)
         ;; FILE-LENGTH on an octet stream is a stat, not a read: the file
         ;; still streams in pieces afterwards.
         (handler-case
             (with-open-file (in body :element-type '(unsigned-byte 8))
               (file-length in))
           (error () nil)))
        (t nil)))

(defun response-needs-length-p (status headers body close major-version minor-version)
  "T when the response would otherwise leave a kept-open connection
unframable: a known-length body on HTTP/1.x without a close and without
framing the application already did. List bodies get chunked coding and
closing connections frame by close, so neither needs this; 1xx/204/304
carry no body by definition and must not claim one."
  (response-needs-length-p-pairs status (header-pairs headers) body close
                                major-version minor-version))

(defun response-needs-length-p-pairs (status pairs body close major-version minor-version)
  "T when the response would otherwise leave a kept-open connection
unframable.  PAIRS is the header list as (NAME . VALUE) string pairs."
  ;; MINOR-VERSION is part of the pair's signature for symmetry with its
  ;; caller; only the major version gates this decision (HTTP/1.0 also wants
  ;; the length, and neither version frames by minor).
  (declare (ignore minor-version)
           (type fixnum major-version))
  (and (null close)
       (= major-version 1)
       (not (response-framed-p-pairs pairs))
       (let ((len (response-body-length body)))
         ;; Zero counts: a kept-open reply with nothing in it still has to
         ;; say so, or the peer reads the next response as this one's body.
         ;; TYPEP FIXNUM, not INTEGERP: full calls on a bignum are the slow
         ;; path, and a status that does not fit a fixnum is not a status.
         (and len
              (not (and (typep status 'fixnum)
                        (or (< status 200) (= status 204) (= status 304))))))))

(defvar *server-header-pair* nil
  "Cached server-header pair for *server-header*, or NIL.")

(defun ensure-server-header-pairs (pairs)
  "Append the configured Server header to PAIRS when it is missing and
`*server-header*` is non-NIL."
  (declare (type list pairs))
  (if (or (null *server-header*)
          (find "server" pairs :key #'car :test #'string-equal))
      pairs
      (progn
        (unless *server-header-pair*
          (setf *server-header-pair* (cons "server" *server-header*)))
        (nconc pairs (list *server-header-pair*)))))

(defvar *http-date-cache* (cons 0 (cons "date" ""))
  "The Date pair for one wall-clock second: (UNIVERSAL-TIME . (\"date\" . VALUE)).
Replaced whole and never mutated in place: two worker threads racing the
second boundary each see a complete pair, one of them possibly a second
stale - which is what a Date may be - where a slot written in pieces could
hand out the new second under the old string's tail.")

(declaim (type (simple-vector 7) +http-days+))
(defparameter +http-days+ #("Mon" "Tue" "Wed" "Thu" "Fri" "Sat" "Sun")
  "Weekday names for DECODE-UNIVERSAL-TIME's index, where 0 is Monday.")

(declaim (type (simple-vector 12) +http-months+))
(defparameter +http-months+ #("Jan" "Feb" "Mar" "Apr" "May" "Jun"
                              "Jul" "Aug" "Sep" "Oct" "Nov" "Dec"))

(defun format-http-date (universal-time)
  "UNIVERSAL-TIME as an IMF-fixdate (RFC 9110 5.6.7): Tue, 15 Nov 1994 08:12:31 GMT.

Zone 0 to DECODE-UNIVERSAL-TIME: GMT is what the grammar wants and the
server's local zone has no business appearing in a field. A wrong zone here
reads as a correct-looking date that is hours out, so nothing derived from
the environment goes into it."
  (multiple-value-bind (sec min hour day month year weekday)
      (decode-universal-time universal-time 0)
    (format nil "~A, ~2,'0D ~A ~4,'0D ~2,'0D:~2,'0D:~2,'0D GMT"
            (aref +http-days+ weekday) day
            (aref +http-months+ (1- month))
            year hour min sec)))

(defun current-http-date-pair ()
  "The (\"date\" . value) pair for now, formatted at most once per second.

The steady state is one clock read, one fixnum comparison and a car/cdr.
Formatting on every response would put DECODE-UNIVERSAL-TIME and FORMAT -
both of which walk and allocate - on the path of every request, for a value
that changes once a second. The pair itself is shared between responses the
way *SERVER-HEADER-PAIR* is: the conses around it are what get built per
response, never the pair."
  (let* ((now (get-universal-time))
         (cached *http-date-cache*))
    (if (eql now (car cached))
        (cdr cached)
        (let ((pair (cons "date" (format-http-date now))))
          (setf *http-date-cache* (cons now pair))
          pair))))

(defun ensure-date-header-pairs (pairs status)
  "PAIRS with a Date field appended when STATUS owes one.

RFC 9110 6.6.1: an origin server with a clock MUST generate Date in all
2xx, 3xx and 4xx responses, and MAY in 1xx and 5xx. Every 2xx/3xx/4xx goes
through here, 5xx gets one too, and 1xx does not - MAY covers its absence,
and an early-hints response is better small.

An application that set its own Date keeps it: having a clock is not a
reason to put two of them on the wire for a client to pick between."
  (declare (type list pairs)
           (type fixnum status))
  (if (or (< status 200)
          (assoc "date" pairs :test #'string-equal))
      pairs
      (nconc pairs (list (current-http-date-pair)))))

(declaim (type fixnum +merge-response-max+))
(defparameter +merge-response-max+ 16384
  "Octets above which HEAD and BODY go out as separate writes.

One buffer costs a copy of the body; separate writes cost a syscall each.
Below this the copy is the cheap half and one write wins outright - it also
takes the whole response to the socket as one segment, which is what TCP_CORK
was for, so the cork and its two setsockopt go with it. Above it the copy is
the expensive half and the old path stays.")

(declaim (ftype (function (t) (or null fixnum)) %chunk-wire-size))
(defun %chunk-wire-size (chunk)
  "Octets CHUNK takes with its chunked framing, or NIL when this layer cannot
count it without building it. Empty chunks take none - SEND-CHUNKED skips
them, because emitting one would end the body early."
  (typecase chunk
    (null 0)
    (string (let ((n (string-utf8-length chunk)))
              (if (plusp n) (+ n 2 (max 1 (ceiling (integer-length n) 4)) 2) 0)))
    (vector (let ((n (length chunk)))
              (if (plusp n) (+ n 2 (max 1 (ceiling (integer-length n) 4)) 2) 0)))
    (t nil)))

(declaim (ftype (function ((simple-array (unsigned-byte 8) (*)) t t)
                          (or null (simple-array (unsigned-byte 8) (*))))
                merged-response-octets))
(defun merged-response-octets (head body chunked-p)
  "HEAD plus BODY as the one buffer a single write sends, or NIL when the pair
is not worth copying - the caller then falls back to the separate writes.

The bytes are the ones SEND-HEADERS and SEND-CHUNKED would have written, one
write at a time: same framing, same order, same terminator."
  (declare (type (simple-array (unsigned-byte 8) (*)) head))
  (let ((size (length head)))
    (declare (type fixnum size))
    (if chunked-p
        (progn
          (dolist (chunk body)
            (let ((n (%chunk-wire-size chunk)))
              (unless n (return-from merged-response-octets nil))
              (incf size n)))
          (incf size 5)                    ; the zero terminator
          (when (> size +merge-response-max+)
            (return-from merged-response-octets nil))
          ;; LET*, not LET: POS's initialiser reads OUT, and parallel
          ;; bindings would evaluate it before OUT is bound.
          (let* ((out (make-array size :element-type '(unsigned-byte 8)))
                 (pos (%fill-octets out 0 head)))
            (dolist (chunk body)
              (let ((data (chunk-octets chunk)))
                (when (and data (plusp (length data)))
                  (let ((n (length data)))
                    (setf pos (%fill-hex out pos n))
                    (setf (aref out pos) 13 (aref out (1+ pos)) 10 pos (+ pos 2))
                    (setf pos (%fill-octets out pos data))
                    (setf (aref out pos) 13 (aref out (1+ pos)) 10 pos (+ pos 2))))))
            (setf (aref out pos) 48
                  (aref out (1+ pos)) 13
                  (aref out (+ pos 2)) 10
                  (aref out (+ pos 3)) 13
                  (aref out (+ pos 4)) 10)
            out))
        (let ((len (response-body-length body)))
          (unless len (return-from merged-response-octets nil))
          ;; A pathname or a body-source is sent piece by piece; copying it
          ;; into the head buffer would defeat the whole point.
          (when (streaming-body-p body)
            (return-from merged-response-octets nil))
          (when (> (+ size len) +merge-response-max+)
            (return-from merged-response-octets nil))
          (let ((out (make-array (+ size len) :element-type '(unsigned-byte 8))))
            (%fill-octets out 0 head)
            (cond ((null body) out)
                  ((stringp body)
                   (replace out
                            (the (simple-array (unsigned-byte 8) (*))
                                 (string-to-utf8-bytes body))
                            :start1 size)
                   out)
                  ((vectorp body)
                   (replace out
                            (if (typep body '(simple-array (unsigned-byte 8) (*)))
                                body
                                (copy-seq body))
                            :start1 size)
                   out)))))))

(declaim (ftype (function (t fixnum)
                          (or null (simple-array (unsigned-byte 8) (*))))
                flatten-chunks))
(defun flatten-chunks (body max)
  "BODY's chunks as one octet vector, or NIL when they cannot be counted
without building them, or when they exceed MAX octets.

HTTP/1.0 has no chunked coding, so a list body on a kept-open connection has
nothing framing it at all - no length, no chunked, no close - and the peer
reads the next response as this one's body. Flattening gives it a
Content-Length. MAX keeps that from costing a second copy of a large body;
the caller closes instead, which frames by close."
  (declare (type fixnum max))
  (let ((total 0))
    (declare (type fixnum total))
    (dolist (chunk body)
      (let ((n (typecase chunk
                 (null 0)
                 (string (string-utf8-length chunk))
                 (vector (length chunk))
                 (t (return-from flatten-chunks nil)))))
        (declare (type fixnum n))
        (incf total n)
        (when (> total max) (return-from flatten-chunks nil))))
    (let ((out (make-array total :element-type '(unsigned-byte 8)))
          (pos 0))
      (declare (type fixnum pos))
      (dolist (chunk body out)
        (let ((data (chunk-octets chunk)))
          (when (and data (plusp (length data)))
            (replace out data :start1 pos)
            (incf pos (length data))))))))

(defun send-response (connection status headers body &optional close (major-version 1) (minor-version 1))
  "Send complete HTTP response. A list BODY on HTTP/1.1 goes out with chunked
transfer coding and the header to say so, which is what list bodies are for;
on 1.0, which has no chunked coding, or when the application already framed
the body, it goes out concatenated as before. A known-length string or vector
body on a kept-open connection gains a Content-Length, without which the
connection is unframable for a strict client: no length, no chunked coding,
and no close to end it.

A response small enough is built as ONE buffer and written once: three writes
for an ordinary reply meant three trips through the socket layer - each of
which on libuv is nine locked table lookups - and TCP_CORK plus two
setsockopt to make them arrive as one packet anyway. One buffer arrives as one
packet with nothing to coalesce. Past +MERGE-RESPONSE-MAX+ the copy would cost
more than the writes it replaces, so the corked two-write path stays."
  (declare (type fixnum major-version minor-version))
  (when (and *early-hints* headers)
    (let ((links (cdr (assoc "link" (header-pairs headers) :test #'string-equal))))
      (when links
        (send-headers connection 103 (list (cons "link" links)) nil major-version minor-version))))
  (let* ((source (and (streaming-body-p body)
                      (ensure-body-source body)))
         (pairs (header-pairs headers))
         ;; CONSP, not LISTP: NIL is a list with nothing in it, and chunking an
         ;; absent body wrote a zero chunk and called it a body. A 304 answered
         ;; that way carried five octets of terminator after its headers, which
         ;; is exactly the body RFC 9110 15.4.5 says it must not have - and on
         ;; a Connection: close reply the close frames the body by itself.
         (chunkable (and (consp body)
                         (= major-version 1) (= minor-version 1)
                         (not (response-framed-p-pairs pairs))))
         ;; A list body that is neither chunkable nor closing has no framing
         ;; on the wire: HTTP/1.0 cannot chunk it, and without a close the peer
         ;; has nothing to read up to - which is what an ab run over HTTP/1.0
         ;; was served. Flatten the small ones and give them a Content-Length;
         ;; a list too big to flatten a second time is framed by closing.
         (flat (and (consp body) (not chunkable) (not close)
                    (flatten-chunks body +merge-response-max+)))
         (close (if (and (consp body) (not chunkable) (not close) (null flat))
                    t
                    close))
         (body (cond (flat flat)
                     ;; Encode once, here: the length branch, the merged
                     ;; buffer and the fallback write then all see the same
                     ;; octets, and a multi-byte character cannot be counted
                     ;; as one octet and sent as several.
                     ((stringp body)
                      (string-to-utf8-bytes body))
                     (t body))))
    (if source
        ;; A pathname or body-source: the head goes out, then one piece per
        ;; write. The connection closes (when it does) from the last write's
        ;; callback, not from here, or a closing response would be cut off
        ;; after its first 64 KiB.
        (let* ((length (body-source-length source))
               (chunked (and (null length)
                             (= major-version 1) (= minor-version 1)
                             (not (response-framed-p-pairs pairs))))
               (pairs (ensure-date-header-pairs
                       (ensure-server-header-pairs pairs) status))
               (pairs (cond ((and length
                                  (not (assoc "content-length" pairs :test #'string=)))
                             (append pairs
                                     (list (cons "content-length"
                                                 (princ-to-string length)))))
                            (chunked
                             (append pairs (list (cons "transfer-encoding"
                                                       "chunked"))))
                            (t pairs)))
               ;; HTTP/1.0 has no chunked coding, and a lengthless body
               ;; without one has no end on a kept-open connection.
               (close (or close (and (null length) (not chunked))))
               (head (header-block status pairs close major-version minor-version))
               (send-fn (lambda (octets &key on-write on-error last)
                          (declare (ignore last))
                          (cl-pnet:send-data connection octets
                                            :on-write on-write
                                            :on-error on-error))))
          (cl-pnet:send-data connection head)
          (send-body-source send-fn source :chunked chunked
                            :on-done (lambda ()
                                       (when close
                                         (finish-response connection)))))
        (if chunkable
        (let* ((pairs (ensure-date-header-pairs
                       (ensure-server-header-pairs pairs) status))
               (head (header-block status
                                   (append pairs
                                           (list (cons "transfer-encoding"
                                                       "chunked")))
                                   close major-version minor-version))
               (merged (merged-response-octets head body t)))
          (if merged
              (cl-pnet:send-data connection merged)
              (progn
                (cl-pnet:send-data connection head)
                (send-chunked connection body))))
        (let* ((pairs (ensure-date-header-pairs
                       (ensure-server-header-pairs pairs) status))
               (hdrs (if (response-needs-length-p-pairs status pairs body close
                                                        major-version minor-version)
                         (append pairs
                                 (list (cons "content-length"
                                             (princ-to-string
                                              (response-body-length body)))))
                         pairs))
               (head (header-block status hdrs close major-version minor-version))
               (merged (merged-response-octets head body nil)))
          (if merged
              (cl-pnet:send-data connection merged)
              ;; Head and body go out under TCP_CORK so the kernel coalesces
              ;; them into one segment: the zero-copy send's missing half (two
              ;; writes under NODELAY would otherwise be two packets).
              ;; Uncorking flushes immediately, so this never delays; if the
              ;; writes queue in userspace instead of reaching the kernel, the
              ;; cork is merely useless, not wrong.
              (let ((fd (ignore-errors (cl-pnet:connection-fileno connection))))
                (when fd (ignore-errors (cl-pnet-sockets:set-tcp-cork fd t)))
                (unwind-protect
                     (progn
                       (cl-pnet:send-data connection head)
                       (send-body connection body))
                  (when fd (ignore-errors (cl-pnet-sockets:set-tcp-cork fd nil)))))))))
    ;; The connection closes after the last byte, not before it: a streamed
    ;; body's ON-DONE callback closes it, so this covers the bodies that went
    ;; out in one call.
    (unless source
      (when close
        (finish-response connection)))))

(defun get-status-text (status)
  "Get HTTP status text."
  (case status
    (200 "OK")
    (201 "Created")
    (204 "No Content")
    (301 "Moved Permanently")
    (302 "Found")
    (304 "Not Modified")
    (400 "Bad Request")
    (401 "Unauthorized")
    (403 "Forbidden")
    (404 "Not Found")
    (413 "Payload Too Large")
    (431 "Request Header Fields Too Large")
    (500 "Internal Server Error")
    (502 "Bad Gateway")
    (503 "Service Unavailable")
    (504 "Gateway Timeout")
    (otherwise "OK")))

;;; ---- adapted from cors.lisp ----
;;; CORS response filter.

(defvar *cors-allow-origin* nil
  "Allowed origin(s).  NIL disables CORS, T mirrors the request Origin, a
string is used verbatim, a list is matched against the request Origin.")

(defvar *cors-allow-methods* "GET, POST, PUT, DELETE, PATCH, OPTIONS, HEAD"
  "Value of Access-Control-Allow-Methods.")

(defvar *cors-allow-headers* "*"
  "Value of Access-Control-Allow-Headers.")

(defvar *cors-allow-credentials* nil
  "When non-NIL, emit Access-Control-Allow-Credentials: true.")

(defvar *cors-max-age* 86400
  "Value of Access-Control-Max-Age for preflight responses.")

(defun cors-allowed-origin (env)
  (let ((origin (request-header-value env "origin")))
    (cond ((null *cors-allow-origin*) nil)
          ((eq *cors-allow-origin* t) (or origin "*"))
          ((stringp *cors-allow-origin*) *cors-allow-origin*)
          ((listp *cors-allow-origin*)
           (if (member origin *cors-allow-origin* :test #'string=) origin nil))
          (t nil))))

(defun cors-response (response env)
  "Apply CORS headers to RESPONSE.  Handles OPTIONS preflight."
  (destructuring-bind (status raw-headers body) response
    (if (null *cors-allow-origin*)
        response
        (let* ((headers (loop for (k . v) in (header-pairs raw-headers)
                              append (list (intern (string-upcase k) :keyword) v)))
               (origin (request-header-value env "origin"))
               (allowed (cors-allowed-origin env)))
          (if (null allowed)
              response
              (let ((new-headers (copy-list headers)))
                (setf (getf new-headers :access-control-allow-origin) allowed)
                (when *cors-allow-credentials*
                  (setf (getf new-headers :access-control-allow-credentials) "true"))
                (setf (getf new-headers :vary) "Origin")
                (if (and (eq (getf env :request-method) :options) origin)
                    (progn
                      (setf (getf new-headers :access-control-allow-methods) *cors-allow-methods*)
                      (setf (getf new-headers :access-control-allow-headers) *cors-allow-headers*)
                      (setf (getf new-headers :access-control-max-age) (format nil "~A" *cors-max-age*))
                      (list 204 new-headers nil))
                    (list status new-headers body))))))))

;;; ---- adapted from websocket.lisp ----
;;; The wire format itself lives in cl-websocket-codec: handshake accept keys,
;;; frame encode/parse, validation, UTF-8 and close codes.  This file keeps the
;;; HTTP-facing parts (header checks, the 101/4xx responses, the application
;;; marker) and the send functions that route frames through a connection's
;;; transport hooks.

(defun websocket-upgrade-p (headers)
  "Check if HEADERS indicate a WebSocket upgrade (upgrade/connection tokens).
HEADERS may be a hash-table (H1/H2) or alist (H3). This is a permissive check;
use WEBSOCKET-REQUEST-P for full HTTP/1.1 handshake validation."
  (flet ((hdr (name)
           (cond
             ((hash-table-p headers) (gethash name headers))
             ((listp headers) (cdr (assoc name headers :test #'string-equal)))
             (t nil))))
    (let ((upgrade (hdr "upgrade"))
          (connection (hdr "connection")))
      (and (stringp upgrade)
           (string-equal upgrade "websocket")
           (%header-token-present-p connection "Upgrade")))))

(defun websocket-accept-key (key)
  "Compute Sec-WebSocket-Accept from Sec-WebSocket-Key."
  (cl-websocket-codec:accept-key key))

(defun %header-token-present-p (value token)
  "True when comma-separated header VALUE contains TOKEN (case-insensitive)."
  (and (stringp value)
       (loop for start = 0 then (1+ end)
             for end = (position #\, value :start start)
             for part = (string-trim '(#\Space #\Tab) (subseq value start (or end (length value))))
             thereis (string-equal part token)
             while end)))

(defun websocket-request-p (env)
  "Check if ENV is a WebSocket upgrade request.
True for the HTTP/1.1 Upgrade handshake (RFC 6455) and for the Extended
CONNECT form used by HTTP/2 and HTTP/3 (RFC 8441, RFC 9220), where the
request method is CONNECT and :PROTOCOL names the tunnelled protocol instead
of Upgrade/Connection header fields."
  (let* ((headers (getf env :headers))
         (method (getf env :request-method))
         (version (getf env :server-protocol))
         (protocol (getf env :protocol))
         (upgrade (env-header env "upgrade"))
         (connection (env-header env "connection"))
         (ws-version (env-header env "sec-websocket-version"))
         (key (env-header env "sec-websocket-key")))
    (declare (ignore headers))
    (and (or (eq method :get) (eq method :connect))
         (or (eq version :http/1.1) (equal version "HTTP/1.1")
             (eq version :http/2) (equal version "HTTP/2")
             (eq version :http/3) (equal version "HTTP/3")
             ;; Extended CONNECT identifies itself by :protocol; the server
             ;; version is not needed to tell it from an HTTP/1.1 upgrade.
             (eq method :connect))
         (or (and (eq method :get)
                  (stringp upgrade)
                  (string-equal upgrade "websocket")
                  (%header-token-present-p connection "Upgrade"))
             (and (eq method :connect)
                  (stringp protocol)
                  (string-equal protocol "websocket")))
         (stringp ws-version)
         (string= ws-version "13")
         (stringp key)
         (plusp (length key))
         (websocket-valid-key-p key))))

(defun websocket-make-frame (opcode payload &key (mask nil))
  "Create a WebSocket frame."
  (cl-websocket-codec:make-frame opcode payload :mask mask))

(defun websocket-parse-frame (data &optional (start 0))
  "Parse a WebSocket frame. Returns (values opcode payload new-start),
or NIL when the bytes so far do not hold a whole frame."
  (multiple-value-bind (frame end)
      (cl-websocket-codec:parse-frame data start)
    (when frame
      (values (cl-websocket-codec:ws-frame-opcode frame)
              (cl-websocket-codec:ws-frame-payload frame)
              end))))

(defun %connection-send-bytes (connection bytes)
  "Send BYTES on CONNECTION, honoring per-connection WS transport hooks if present."
  (let ((state (get-connection-state connection)))
    (if (ws-state-p state)
        (let ((send-fn (ws-state-send-fn state)))
          (if send-fn
              (funcall send-fn bytes)
              (cl-pnet:send-data connection bytes)))
        (cl-pnet:send-data connection bytes))))

(defun websocket-send-text (connection text)
  "Send a text WebSocket frame. RFC 6455 5.6 requires text frames to be
UTF-8, so a non-ASCII message is encoded the same way a body is."
  (let* ((bytes (cl-websocket-codec:utf8-octets text))
         (frame (websocket-make-frame #x01 bytes)))
    (%connection-send-bytes connection frame)))

(defun websocket-send-binary (connection data)
  "Send a binary WebSocket frame."
  (let ((frame (websocket-make-frame #x02 data)))
    (%connection-send-bytes connection frame)))

(defun websocket-send-ping (connection &optional payload)
  "Send a ping WebSocket frame."
  (let* ((data (or payload (cl-websocket-codec:utf8-octets "ping")))
         (frame (websocket-make-frame #x09 data)))
    (%connection-send-bytes connection frame)))

(defun websocket-send-pong (connection &optional payload)
  "Send a pong WebSocket frame."
  (let* ((data (or payload (cl-websocket-codec:utf8-octets "pong")))
         (frame (websocket-make-frame #x0A data)))
    (%connection-send-bytes connection frame)))

(defun websocket-send-close (connection &optional (code 1000) (reason "Normal closure"))
  "Send a close WebSocket frame."
  (let* ((code-bytes (make-array 2 :element-type '(unsigned-byte 8)))
         ;; A close reason is text, which RFC 6455 5.5.1 requires to be UTF-8;
         ;; the receiver validates it as UTF-8.
         (reason-bytes (if reason
                           (cl-websocket-codec:utf8-octets reason)
                           #()))
         (payload nil))
    (setf (aref code-bytes 0) (ldb (byte 8 8) code)
          (aref code-bytes 1) (ldb (byte 8 0) code))
    (setf payload (cl-websocket-codec:concat-octets code-bytes reason-bytes))
    (let ((frame (websocket-make-frame #x08 payload)))
      (%connection-send-bytes connection frame))))

(defun websocket-close-code (payload)
  "Extract close code from close payload."
  (cl-websocket-codec:close-code payload))

(defun websocket-close-reason (payload)
  "Extract close reason from close payload."
  (cl-websocket-codec:close-reason payload))

(defun accept (&key on-open on-message on-close on-error on-ping subprotocol (max-message-size (* 16 1024 1024)))
  "Return a response marker that accepts a WebSocket upgrade.
Return this from a test application when ENV is a WebSocket upgrade request.

Callbacks:
  ON-OPEN    (lambda (connection))
  ON-MESSAGE (lambda (connection payload &key opcode textp)) ; payload string for text, octets for binary
  ON-CLOSE   (lambda (connection code reason))
  ON-ERROR   (lambda (connection condition))
  ON-PING    (lambda (connection payload)) ; if NIL, server auto-replies with pong"
  (list :websocket
        :on-open on-open
        :on-message on-message
        :on-close on-close
        :on-error on-error
        :on-ping on-ping
        :subprotocol subprotocol
        :max-message-size max-message-size))

(defun websocket-accept-p (response)
  "True when RESPONSE is the marker ACCEPT returns, i.e. the application
accepts the WebSocket upgrade request it was handed."
  (and (consp response) (eq (first response) :websocket)))

(defun ws-connection-p (connection)
  "T when CONNECTION is currently in WebSocket state (in this server instance)."
  (let ((state (get-connection-state connection)))
    (and state (ws-state-p state))))


;;; ---- Handshake ----

(defun websocket-valid-key-p (key)
  "T when KEY is a plausible Sec-WebSocket-Key (base64 of 16 bytes)."
  (cl-websocket-codec:valid-key-p key))

(defun websocket-handshake-response-bytes (accept-key &key protocol)
  "Build a correct 101 Switching Protocols response for WebSocket upgrade."
  (with-output-to-string (out)
    (write-string "HTTP/1.1 101 Switching Protocols" out)
    (write-string (string #\Return) out) (write-char #\Newline out)
    (write-string "Upgrade: websocket" out)
    (write-string (string #\Return) out) (write-char #\Newline out)
    (write-string "Connection: Upgrade" out)
    (write-string (string #\Return) out) (write-char #\Newline out)
    (format out "Sec-WebSocket-Accept: ~A" accept-key)
    (write-string (string #\Return) out) (write-char #\Newline out)
    (when (and protocol (stringp protocol) (plusp (length protocol)))
      (format out "Sec-WebSocket-Protocol: ~A" protocol)
      (write-string (string #\Return) out) (write-char #\Newline out))
    (write-string (string #\Return) out) (write-char #\Newline out)))

(defun websocket-handshake-error-response (status &key reason headers)
  "Build a simple HTTP error response for a failed WebSocket handshake."
  (let* ((reason (or reason (case status (426 "Upgrade Required") (400 "Bad Request") (403 "Forbidden") (t "Error"))))
         (body (format nil "~A~%" reason))
         (body-bytes (string-to-utf8-bytes body))
         (base-headers (list (cons "Content-Type" "text/plain; charset=utf-8")
                             (cons "Content-Length" (princ-to-string (length body-bytes)))))
         (all-headers (append headers base-headers))
         (has-conn (find "connection" all-headers :key (lambda (h) (string-downcase (princ-to-string (car h)))) :test #'string=)))
    (unless has-conn
      (setf all-headers (append all-headers (list (cons "Connection" "close")))))
    (concatenate '(vector (unsigned-byte 8))
                 (header-block status all-headers t 1 1)
                 body-bytes)))

;;; ---- Server-side frame parsing ----

(defun websocket-parse-frame* (data &optional (start 0))
  "Parse one WebSocket frame with metadata. Returns (values frame new-start) or NIL if incomplete.
Signals an error on protocol violations detectable at frame level (oversize)."
  (cl-websocket-codec:parse-frame data start))

(defun validate-server-frame (frame)
  "Validate a frame received from a client. Signals WEBSOCKET-PROTOCOL-ERROR on violation."
  (cl-websocket-codec:validate-frame frame :masked t))

;;; ---- adapted from h2server.lisp ----
;;; HTTP/2 Server (RFC 7540)

;;; What remains of the pre-event-loop blocking server: only the request
;;; builder, which the event loop still calls. The blocking accept loop,
;;; the frame handlers and the response senders went dead with the loop
;;; they served; the event paths live in the server and TLS server sections below.

;;; Request building (for Clack compatibility)

(defun split-path-query (path)
  "PATH as (values path query), splitting on the first ?.

HTTP/1 and HTTP/3 hand the application the path and the query separately;
HTTP/2 carries them together in :path.  Passing the whole thing as :path-info
made every query-dependent handler see no query at all - DoH's GET ?dns= was
a 400 over H2 while the same request worked over H1 - and made routes match
only by prefix."
  (let ((pos (position #\? (or path "/"))))
    (if pos
        (values (subseq path 0 pos) (subseq path (1+ pos)))
        (values (or path "/") nil))))

(defun build-http2-request (stream &optional connection)
  "Build Clack-compatible request from HTTP/2 stream. CONNECTION, when given,
is the downstream transport; its peer address becomes :REMOTE-ADDR, so an
access log names the client instead of the loopback placeholder."
  (let* ((peer (when (and connection (fboundp 'cl-pnet:connection-peer-address))
                 (ignore-errors (cl-pnet:connection-peer-address connection))))
         (remote-addr (or (getf peer :address) "127.0.0.1"))
         (remote-port (or (getf peer :port) 0))
         (headers (cl-pnet-http2:http2-stream-headers stream)))
    (let ((method (or (second (find ":method" headers :key #'first :test #'string=)) "GET"))
          (raw-path (or (second (find ":path" headers :key #'first :test #'string=)) "/"))
          (scheme (or (second (find ":scheme" headers :key #'first :test #'string=)) "https"))
          (authority (or (second (find ":authority" headers :key #'first :test #'string=)) "")))
      (multiple-value-bind (path query) (split-path-query raw-path)
        (let ((body (if (> (length (cl-pnet-http2:http2-stream-data-buffer stream)) 0)
                        (cl-pnet-http2:http2-stream-data-buffer stream)
                        nil))
              (http-headers (remove-if (lambda (h)
                                         (or (null (first h))
                                             (zerop (length (first h)))
                                             (char= (char (first h) 0) #\:)))
                                      headers)))
          (list :request-method (intern (string-upcase method) :keyword)
                :path-info path
                :query-string query
                :request-uri raw-path
                :script-name ""
              ;; A keyword, like :http/1.1 and :http/3 on the other servers:
              ;; an access log or a protocol test can then compare one shape,
              ;; and HTTP/2 stops being reported as HTTP/1.1.
              :server-protocol :http/2
              :server-name authority
              :server-port (or (and connection
                                    (ignore-errors
                                      (cl-pnet:connection-local-port connection)))
                               443)
              :scheme (intern scheme :keyword)
              :body (body-for-env body)
              :raw-body body
              :remote-addr remote-addr
              :remote-port remote-port
              :request-start (get-internal-real-time)
              :content-length (when body (length body))
              :content-type (second (find "content-type" http-headers :key #'first :test #'string=))
              :headers (let ((ht (make-hash-table :test #'equal)))
                         (dolist (pair (combine-header-pairs
                                        http-headers))
                           (setf (gethash (car pair) ht) (cdr pair)))
                         ht)))))))

;;; ---- adapted from server.lisp ----
(defvar *response-hook* nil
  "Called once per completed HTTP response with (ENV STATUS HEADERS BODY).

The core knows the exact completion point for H1, H2, H3, TLS and the async
SEND-RESPONSE-FOR-ENV path, so analytics and access logging do not have to
guess from application middleware.  A hook must not signal into the request
path; NOTE-RESPONSE catches its errors.")

(defun note-response (env status headers body)
  "Call *RESPONSE-HOOK* once for this request."
  (when (and env (not (getf env :response-noted)))
    (env-set env :response-noted t)
    (let ((hook *response-hook*))
      (when hook
        (ignore-errors (funcall hook env status headers body)))))
  t)

(defvar *listeners* nil
  "Live plaintext listeners, most recent first. Several may serve at once -
each with its own application - which is what two plaintext entries, or
two TLS endpoints below, need.")

(defvar *listener* nil
  "Most recently started live plaintext listener. Compat for callers that
only ever start one; multi-listener code keeps its own handle.")

(defvar *tls-alt-svc* nil
  "Alt-Svc value advertised on HTTP/1.1 responses, or NIL for none. Set to
e.g. \"h3=\\\":44426\\\"\" when a QUIC server answers on that port: browsers
learn HTTP/3 only through Alt-Svc (or DNS HTTPS records), so without this a
browser never attempts QUIC no matter how ready the QUIC side is.")

;; *TLS-SERVERS* lives here because STOP-SERVER below reads it to decide
;; nothing is left listening.
(defvar *tls-servers* nil
  "Live TLS servers, most recent first. Several may serve at once - two
endpoints with different certificates and applications is the case that
singletons forbid.")

(defvar *listener-apps* (cl-cht:make-cht :test 'eq :size 65536 :mode :auto)
  "Application per plaintext listener, by listener object. NIL for a listener
means the global *APP* answers its connections.")

(defvar *listener-app* nil
  "Dynamic: the application of the listener whose read callback is running.
Bound fresh on every callback, so several listeners share these handlers
without sharing an application. Sync callbacks on the loop thread only: an
:async answer carries its connection in the env and never reads this.")

(defvar *connection-listeners* (cl-cht:make-cht :test 'eq :size 65536 :mode :auto)
  "Owning plaintext listener per connection. Stopping a listener drops its
connections, and without this the stop would not know which those are.")

(defvar *listeners-lock* (bordeaux-threads:make-lock "test-server-listeners")
  "Guards *LISTENERS* and *LISTENER*. The per-connection tables above are
synchronized hash tables, but the listener list is pushed from every worker
thread when each builds its own reuseport listener, and two pushes at once
lose one - so the list goes under a lock.")

(define-condition server-start-error (error)
  ((address :initarg :address :reader server-start-error-address)
   (port :initarg :port :reader server-start-error-port)
   (detail :initarg :detail :initform nil :reader server-start-error-detail))
  (:report
   (lambda (condition stream)
     (format stream "Cannot listen on ~A:~A~@[: ~A~]"
             (server-start-error-address condition)
             (server-start-error-port condition)
             (server-start-error-detail condition))))
  (:documentation
   "A listener could not be created. The backend reports a failed bind through
its ON-ERROR callback and returns NIL, so a caller that used the return value
without checking went on to serve nothing: START-SERVER pushed the NIL and
RUN returned without a word, and the port looked occupied while connections
went unanswered. This condition makes that a failure at the call."))

(defun listener-failure-detail (status)
  "A message for a listener creation that failed with STATUS, a negative errno
or NIL when the backend gave no code."
  (if status
      (format nil "~A (errno ~D)" (cl-pnet:strerror status) (abs status))
      "the listener could not be created"))

;;; Per-connection state tracking

(defstruct h2c-state
  connection               ; http2-connection object
  buffer                   ; accumulated bytes
  (preface-received nil))  ; whether connection preface was received

(defstruct ws-state
  connection
  buffer                         ; accumulated raw octets
  (on-open nil)
  (on-message nil)               ; (lambda (ws payload &key opcode textp))
  (on-close nil)                 ; (lambda (ws code reason))
  (on-error nil)                 ; (lambda (ws condition))
  (on-ping nil)                  ; optional (lambda (ws payload))
  (subprotocol nil)
  (max-message-size (* 16 1024 1024))
  ;; fragmentation
  (frag-opcode nil)
  (frag-parts nil)
  (frag-size 0)
  ;; lifecycle
  (close-sent nil)
  (close-received nil)
  (closed nil)
  ;; transport hooks (nil => plaintext cl-pnet connection)
  (send-fn nil)                  ; (lambda (bytes))
  (close-fn nil)                 ; (lambda ())
  (tls-server nil)
  ;; HTTP/2 only: bytes of a WebSocket frame that did not fit in the send
  ;; windows when the application asked for them. A response body keeps its
  ;; own pending data on the stream; this is the WebSocket's, which must not
  ;; carry END_STREAM when it is finally sent.
  (pending-ws-data nil))

(defvar *connection-states* (cl-cht:make-cht :test 'eq :size 65536 :mode :auto))
(defvar *enable-connect-tunnel* nil
  "When true, an HTTP/1 CONNECT opens a TCP tunnel in the core server.
The default is NIL: an origin server is not a forward proxy, and opening
arbitrary tunnels for every listener was an open-proxy hole.  A server that
really wants CONNECT must opt in explicitly.")

(defvar *connection-tunnels* (cl-cht:make-cht :test 'eq :size 65536 :mode :auto))

(defvar *tls-async-servers* (make-hash-table :test 'eq #+sbcl :synchronized #+sbcl t)
  "TLS server per connection for async responses sent via send-response-for-env.")

(defvar *any-tunnel* nil
  "Set before the first CONNECT tunnel is recorded, and never cleared.

Every request on every connection otherwise pays a locked lookup in
*CONNECTION-TUNNELS* to be told there is no tunnel - a table that is empty
for every server that does not proxy. The flag is set before the table
entry, so a reader that sees it clear is reading before the tunnel existed
either, and a connection is only ever handled by its own loop thread.")

(defun get-connection-state (connection)
  (cl-cht:cht-gethash connection *connection-states*))

(defun set-connection-state (connection state)
  (setf (cl-cht:cht-gethash connection *connection-states*) state))

(defun remove-connection-state (connection)
  (cl-cht:cht-remhash connection *connection-states*)
  (cl-cht:cht-remhash connection *connection-listeners*)
  ;; The parse state is per-connection and must die with it: leaving it in
  ;; *CONNECTION-PARSERS* leaked one HTTP/1 parser (and its request/headers)
  ;; per closed connection, which exhausted the heap under connection churn.
  (ignore-errors (clear-connection-parser connection)))

;;; HTTP/1.x handling

(defun %ws-transport-send (state bytes)
  (let ((send-fn (and state (ws-state-send-fn state))))
    (if send-fn
        (ignore-errors (funcall send-fn bytes))
        (ignore-errors (cl-pnet:send-data (ws-state-connection state) bytes)))))

(defun %ws-send-bytes (connection bytes &optional state)
  (let ((state (or state (get-connection-state connection))))
    (if (ws-state-p state)
        (%ws-transport-send state bytes)
        (ignore-errors (cl-pnet:send-data connection bytes)))))

(defun %ws-send-close-frame (connection &optional (code 1000) (reason "") state)
  (handler-case
      (let ((state (or state (get-connection-state connection))))
        (if (ws-state-p state)
            (websocket-send-close connection code (or reason ""))
            (websocket-send-close connection code (or reason ""))))
    (error () nil)))

(defun %ws-transport-close (state)
  (let ((close-fn (and state (ws-state-close-fn state))))
    (if close-fn
        (ignore-errors (funcall close-fn))
        (ignore-errors (cl-pnet:close-connection (ws-state-connection state))))))

(defun %ws-fail-connection (state code &optional message)
  "Fail WS connection with protocol error: send close and close socket."
  (let ((conn (ws-state-connection state)))
    (unless (ws-state-close-sent state)
      (setf (ws-state-close-sent state) t)
      (%ws-send-close-frame conn code (or message "") state))
    (unless (ws-state-closed state)
      (setf (ws-state-closed state) t)
      (remove-connection-state conn)
      (%ws-transport-close state))
    (when (ws-state-on-close state)
      (ignore-errors (funcall (ws-state-on-close state) conn code (or message ""))))))

(defun %ws-deliver-message (state opcode payload)
  (let* ((conn (ws-state-connection state))
         (textp (= opcode #x1))
         (data (if textp
                   (cl-websocket-codec:utf8-octets-to-string payload)
                   (simple-octets payload))))
    (when (ws-state-on-message state)
      (funcall (ws-state-on-message state) conn data :opcode opcode :textp textp))))

(defun %ws-handle-frame (state frame)
  (validate-server-frame frame)
  (let ((opcode (cl-websocket-codec:ws-frame-opcode frame))
        (fin (cl-websocket-codec:ws-frame-fin frame))
        (payload (cl-websocket-codec:ws-frame-payload frame))
        (conn (ws-state-connection state)))
    (cond
      ((or (= opcode #x1) (= opcode #x2)) ; data start
       (when (ws-state-frag-opcode state)
         (error 'cl-websocket-codec:websocket-protocol-error :code 1002 :message "expected continuation"))
       (when (and (= opcode #x1) (not (cl-websocket-codec:valid-utf8-octets-p payload)))
         ;; For fragmented text, validate on complete message; single frame validate now.
         (unless (not fin)
           (error 'cl-websocket-codec:websocket-protocol-error :code 1007 :message "invalid UTF-8")))
       (if fin
           (progn
             (when (and (= opcode #x1) (not (cl-websocket-codec:valid-utf8-octets-p payload)))
               (error 'cl-websocket-codec:websocket-protocol-error :code 1007 :message "invalid UTF-8"))
             (when (> (length payload) (ws-state-max-message-size state))
               (error 'cl-websocket-codec:websocket-protocol-error :code 1009 :message "message too large"))
             (%ws-deliver-message state opcode payload))
           (progn
             (setf (ws-state-frag-opcode state) opcode
                   (ws-state-frag-parts state) (list payload)
                   (ws-state-frag-size state) (length payload))
             (when (> (ws-state-frag-size state) (ws-state-max-message-size state))
               (error 'cl-websocket-codec:websocket-protocol-error :code 1009 :message "message too large")))))
      ((= opcode #x0) ; continuation
       (unless (ws-state-frag-opcode state)
         (error 'cl-websocket-codec:websocket-protocol-error :code 1002 :message "unexpected continuation"))
       (push payload (ws-state-frag-parts state))
       (incf (ws-state-frag-size state) (length payload))
       (when (> (ws-state-frag-size state) (ws-state-max-message-size state))
         (error 'cl-websocket-codec:websocket-protocol-error :code 1009 :message "message too large"))
       (when fin
         (let* ((parts (nreverse (ws-state-frag-parts state)))
                (total-len (ws-state-frag-size state))
                (out (make-array total-len :element-type '(unsigned-byte 8)))
                (pos 0)
                (fop (ws-state-frag-opcode state)))
           (dolist (p parts)
             (replace out p :start1 pos)
             (incf pos (length p)))
           (setf (ws-state-frag-opcode state) nil
                 (ws-state-frag-parts state) nil
                 (ws-state-frag-size state) 0)
           (when (and (= fop #x1) (not (cl-websocket-codec:valid-utf8-octets-p out)))
             (error 'cl-websocket-codec:websocket-protocol-error :code 1007 :message "invalid UTF-8"))
           (%ws-deliver-message state fop out))))
      ((= opcode #x9) ; ping
       (if (ws-state-on-ping state)
           (funcall (ws-state-on-ping state) conn payload)
           (%ws-send-bytes conn (websocket-make-frame #xA payload))))
      ((= opcode #xA) ; pong
       nil)
      ((= opcode #x8) ; close
       (setf (ws-state-close-received state) t)
       (let ((code (or (websocket-close-code payload) 1000))
             (reason (or (websocket-close-reason payload) "")))
         (unless (ws-state-close-sent state)
           (setf (ws-state-close-sent state) t)
           (%ws-send-close-frame conn code "" state))
         (unless (ws-state-closed state)
           (setf (ws-state-closed state) t)
           (remove-connection-state conn)
           (%ws-transport-close state))
         (when (ws-state-on-close state)
           (ignore-errors (funcall (ws-state-on-close state) conn code reason)))))
      (t
       (error 'cl-websocket-codec:websocket-protocol-error :code 1002 :message "unknown opcode")))))

(defun %ws-append-buffer (state data)
  (let* ((buf (ws-state-buffer state))
         (old-len (length buf))
         (new-len (+ old-len (length data)))
         (new (make-array new-len :element-type '(unsigned-byte 8))))
    (replace new buf)
    (replace new data :start1 old-len)
    (setf (ws-state-buffer state) new)))

(defun handle-websocket-data (connection state data)
  "Process incoming DATA for a WebSocket connection STATE."
  (when (null data)
    (unless (ws-state-closed state)
      (setf (ws-state-closed state) t)
      (remove-connection-state connection)
      (%ws-transport-close state)
      (when (ws-state-on-close state)
        (ignore-errors (funcall (ws-state-on-close state) connection 1006 "abnormal closure"))))
    (return-from handle-websocket-data nil))
  (when (ws-state-closed state) (return-from handle-websocket-data nil))
  (%ws-append-buffer state data)
  (handler-case
      (loop
        (multiple-value-bind (frame consumed)
            (websocket-parse-frame* (ws-state-buffer state) 0)
          (unless frame (return))
          ;; consume
          (let* ((buf (ws-state-buffer state))
                 (remaining-len (- (length buf) consumed)))
            (setf (ws-state-buffer state)
                  (if (zerop remaining-len)
                      (make-array 0 :element-type '(unsigned-byte 8))
                      (subseq buf consumed))))
          (%ws-handle-frame state frame)
          (when (ws-state-closed state) (return))))
    (cl-websocket-codec:websocket-protocol-error (e)
      (%ws-fail-connection state
                           (cl-websocket-codec:websocket-protocol-error-code e)
                           (cl-websocket-codec:websocket-protocol-error-message e)))
    (error (e)
      (if (ws-state-on-error state)
          (ignore-errors (funcall (ws-state-on-error state) connection e))
          (%ws-fail-connection state 1011 "internal error")))))

(defun %websocket-accept-response-p (response)
  (and (consp response) (eq (first response) :websocket)))

(defun perform-websocket-upgrade (connection env response &key send-fn close-fn tls-server)
  "Validate and perform WebSocket upgrade for ENV, returning T on success.
Optional SEND-FN/CLOSE-FN/TLS-SERVER allow TLS or other transports."
  (let* ((key (env-header env "sec-websocket-key"))
         (version (env-header env "sec-websocket-version"))
         (method (getf env :request-method))
         (proto (getf env :server-protocol))
         (upgrade (env-header env "upgrade"))
         (conn-hdr (env-header env "connection")))
    (labels ((raw-send (bytes)
               (if send-fn
                   (ignore-errors (funcall send-fn bytes))
                   (ignore-errors (cl-pnet:send-data connection bytes))))
             (raw-close ()
               (if close-fn
                   (ignore-errors (funcall close-fn))
                   (ignore-errors (cl-pnet:close-connection connection)))))
      ;; basic validation (some already in websocket-request-p but be strict)
      (cond
        ((not (eq method :get))
         (raw-send (websocket-handshake-error-response 400 :reason "Bad Request"))
         (raw-close)
         nil)
        ((not (and (eq proto :http/1.1) (stringp upgrade) (string-equal upgrade "websocket")
                   (%header-token-present-p conn-hdr "Upgrade")))
         (raw-send (websocket-handshake-error-response 400 :reason "Bad Request"))
         (raw-close)
         nil)
        ((not (and (stringp version) (string= version "13")))
         (raw-send (websocket-handshake-error-response
                    426 :reason "Upgrade Required"
                    :headers (list (cons "Sec-WebSocket-Version" "13"))))
         (raw-close)
         nil)
        ((not (websocket-valid-key-p key))
         (raw-send (websocket-handshake-error-response 400 :reason "Bad Request"))
         (raw-close)
         nil)
        (t
         (let* ((accept-key (websocket-accept-key key))
                (subprotocol (getf (rest response) :subprotocol))
                (resp-bytes (string-to-bytes
                             (websocket-handshake-response-bytes accept-key :protocol subprotocol)))
                (state (make-ws-state
                        :connection connection
                        :buffer (make-array 0 :element-type '(unsigned-byte 8))
                        :on-open (getf (rest response) :on-open)
                        :on-message (getf (rest response) :on-message)
                        :on-close (getf (rest response) :on-close)
                        :on-error (getf (rest response) :on-error)
                        :on-ping (getf (rest response) :on-ping)
                        :subprotocol subprotocol
                        :max-message-size (or (getf (rest response) :max-message-size) (* 16 1024 1024))
                        :send-fn send-fn
                        :close-fn close-fn
                        :tls-server tls-server)))
           (set-connection-state connection state)
           (raw-send resp-bytes)
           (when (ws-state-on-open state)
             (handler-case (funcall (ws-state-on-open state) connection)
               (error (e)
                 (if (ws-state-on-error state)
                     (ignore-errors (funcall (ws-state-on-error state) connection e))
                     nil))))
           t))))))

(defun handle-connect-tunnel (connection request)
  "Handle HTTP CONNECT by opening a tunnel to the target."
  (let* ((target (http-request-path request))
         (colon (position #\: target))
         (host (if colon (subseq target 0 colon) target))
         (port (if colon (parse-integer (subseq target (1+ colon)) :junk-allowed t) 443))
         (upstream (cl-pnet:make-tcp-connection
                    host port
                    ;; A connection's read callback takes the octets alone.
                    :read-cb (lambda (data)
                               (if (null data)
                                   (ignore-errors (cl-pnet:close-connection connection))
                                   (ignore-errors (cl-pnet:send-data connection data))))
                    :on-connect (lambda (up)
                                  (declare (ignore up))
                                  ;; \r and \n in a Lisp string are the letters
                                  ;; r and n, not CR and LF: the head has to be
                                  ;; built from the characters, or the client
                                  ;; reads "rnrn" and waits for a terminator
                                  ;; that never comes.
                                  (cl-pnet:send-data connection
                                    (flexi-streams:string-to-octets
                                     (format nil "HTTP/1.1 200 Connection Established~C~C~C~C"
                                             #\Return #\Linefeed #\Return #\Linefeed)
                                     :external-format :ascii)))
                    :on-error (lambda (err)
                                (declare (ignore err))
                                (ignore-errors (cl-pnet:close-connection connection))))))
    (when upstream
      ;; Flag first: a reader that never sees the flag must not need the
      ;; table, and a reader that sees it always consults the table.
      (setf *any-tunnel* t)
      (setf (cl-cht:cht-gethash connection *connection-tunnels*) upstream)
      ;; A connection's read callback takes the octets alone on every
      ;; backend; only a listener's callback also receives the connection.
      (cl-pnet:tcp-read connection
                        (lambda (data)
                          (if (null data)
                              (ignore-errors (cl-pnet:close-connection upstream))
                              (ignore-errors (cl-pnet:send-data upstream data))))))))

(defun handle-http1-request (connection data)
  "Handle HTTP/1.x request."
  (let ((request (handler-case (try-parse-request connection data)
                   ;; A request the parser cannot read is a 400 for that
                   ;; connection, not a dead event loop for every listener in
                   ;; the process. Parsing runs on the loop thread, so anything
                   ;; it signals and nobody catches ends the thread - and with
                   ;; it every protocol sharing the loop. A split request used
                   ;; to do exactly that before the parser state persisted.
                   (error ()
                     (clear-connection-parser connection)
                     (ignore-errors
                       (send-response connection 400 nil nil t))
                     nil))))
    (when request
      (when (and *enable-connect-tunnel*
                 (eq (http-request-method request) :connect))
        (handle-connect-tunnel connection request)
        (return-from handle-http1-request nil))
      ;; ENV lives outside HANDLER-CASE: the error branch below has to be
      ;; able to name the request it failed to answer.  A binding made
      ;; inside the protected form is gone by the time the handler runs,
      ;; and referring to it there used to signal "ENV is unbound" instead
      ;; of reporting the original failure.
      (let ((env nil))
        (handler-case
          (let ((env (build-request-env request connection)))
            (let* ((upgrade-hdr (env-header env "upgrade"))
                   ;; A proxy or other tunnel may forward a WebSocket
                   ;; handshake without the version field; only a request
                   ;; that actually claims version 13 is ours to validate.
                   (ws-version-hdr (env-header env "sec-websocket-version"))
                   (ws-attempt (and (stringp upgrade-hdr)
                                    (string-equal upgrade-hdr "websocket")
                                    (stringp ws-version-hdr))))
              (cond
                (ws-attempt
                 ;; WebSocket upgrade attempt: validate protocol basics, then
                 ;; let the application accept (return (:websocket ...)) or refuse
                 ;; with a normal HTTP response.
                 (let ((version (env-header env "sec-websocket-version"))
                       (key (env-header env "sec-websocket-key"))
                       (conn-hdr (env-header env "connection"))
                       (method (getf env :request-method))
                       (proto (getf env :server-protocol)))
                   (cond
                     ((not (and (eq method :get)
                                (eq proto :http/1.1)
                                (%header-token-present-p conn-hdr "Upgrade")))
                      (%ws-send-bytes connection
                                      (websocket-handshake-error-response 400 :reason "Bad Request"))
                      (ignore-errors (cl-pnet:close-connection connection)))
                     ((not (and (stringp version) (string= version "13")))
                      (%ws-send-bytes connection
                                      (websocket-handshake-error-response
                                       426 :reason "Upgrade Required"
                                       :headers (list (cons "Sec-WebSocket-Version" "13"))))
                      (ignore-errors (cl-pnet:close-connection connection)))
                     ((not (websocket-valid-key-p key))
                      (%ws-send-bytes connection
                                      (websocket-handshake-error-response 400 :reason "Bad Request"))
                      (ignore-errors (cl-pnet:close-connection connection)))
                     (t
                      (let ((app (or *listener-app* *app*)))
                        (if app
                            (let ((response (funcall app env)))
                              (cond
                                ((%websocket-accept-response-p response)
                                 (perform-websocket-upgrade connection env response))
                                ((eq response :async)
                                 nil)
                                ((and (consp response) (integerp (first response)))
                                 ;; App refused upgrade with a normal HTTP response.
                                 (let* ((pairs (header-pairs (second response)))
                                        (headers (if (get-header pairs "connection")
                                                     pairs
                                                     (cons (cons "Connection" "close") pairs))))
                                   (send-response
                                    connection
                                    (first response)
                                    headers
                                    (third response)
                                    t
                                    (http-request-major-version request)
                                    (http-request-minor-version request))))
                                (t
                                 (%ws-send-bytes connection
                                                 (websocket-handshake-error-response 403 :reason "Forbidden"))
                                 (ignore-errors (cl-pnet:close-connection connection)))))
                            (progn
                              (%ws-send-bytes connection
                                              (websocket-handshake-error-response 403 :reason "Forbidden"))
                              (ignore-errors (cl-pnet:close-connection connection)))))))))
                (t
                 (let ((app (or *listener-app* *app*)))
                   (when app
                     (let ((response (funcall app env)))
                       ;; :async means the application delivers the response
                       ;; itself, later, through send-response on the env's
                       ;; :connection. (:websocket ...) is only meaningful for
                       ;; upgrade requests handled above.
                       (unless (or (eq response :async)
                                   (%websocket-accept-response-p response))
                         (let* ((response
                                  (multiple-value-list
                                   (serve-pathname-range
                                    env (first response) (second response)
                                    (third response))))
                                (response-gz (if *gzip-enabled*
                                                (gzip-response response env)
                                                response))
                                (response (if *gunzip-enabled*
                                              (gunzip-response response-gz env)
                                              response-gz))
                                (response-br (if *brotli-enabled*
                                                (brotli-response response env)
                                                response))
                                (response (if *brotli-decompress-enabled*
                                              (brotli-decompress-response response-br env)
                                              response-br))
                                (response (cors-response response env))
                                (keep-alive-p
                                  (and (= 1 (http-request-major-version request))
                                       (let ((conn-hdr (get-header
                                                        (http-request-headers request)
                                                        "connection")))
                                         (if (= 1 (http-request-minor-version request))
                                             (not (and (stringp conn-hdr)
                                                       (search "close" conn-hdr :test #'char-equal)))
                                             (and (stringp conn-hdr)
                                                  (search "keep-alive" conn-hdr :test #'char-equal))))))
                                (pairs (header-pairs (second response)))
                                (headers (if (and keep-alive-p
                                                  (= 0 (http-request-minor-version request))
                                                  (null (get-header pairs "connection")))
                                             (cons (cons "connection" "keep-alive") pairs)
                                             pairs)))
                           (note-response env (first response) headers
                                                  (third response))
                           (send-response
                            connection
                            (first response)
                            headers
                            (if (eq (getf env :request-method) :head)
                                nil
                                (third response))
                            (not keep-alive-p)
                            (http-request-major-version request)
                            (http-request-minor-version request)))))))))))
        (error (e)
          (when *debug*
            (format t "Error: ~A~%" e)
            #+sbcl (dolist (f (sb-debug:backtrace 25)) (format t "  ~A~%" f))
            (force-output))
          (when env
            (note-response env 500 nil nil))
          (handler-case
              (send-response connection 500 nil nil t)
            (error (se)
              ;; Swallowing a failed response send is how a request that was
              ;; parsed and handled correctly ends up as silence on the wire:
              ;; the client sees a closed connection with nothing in it, and
              ;; nothing anywhere says the send failed. Say it.
              (when *debug*
                (format t "Response send failed: ~A~%" se))
              nil))))))))

;;; HTTP/2 h2c handling

;;; ---- cl-http2-codec / cl-pnet-http2 compat helpers ----
(defun h2-make-frame (type stream-id payload &optional (flags 0))
  (cl-http2-codec:make-frame
   :header (cl-http2-codec:make-frame-header :length (length payload) :type type
                                              :flags flags :stream-id stream-id)
   :payload payload))

(defun h2-encode-frame (frame) (cl-http2-codec:serialize-frame frame))
(defun h2-frame-type (frame) (cl-http2-codec:frame-header-type (cl-http2-codec:frame-header frame)))
(defun h2-frame-flags (frame) (cl-http2-codec:frame-header-flags (cl-http2-codec:frame-header frame)))
(defun h2-frame-stream-id (frame) (cl-http2-codec:frame-header-stream-id (cl-http2-codec:frame-header frame)))
(defun h2-frame-payload (frame) (cl-http2-codec:frame-payload frame))
(defun h2-frame-length (frame) (cl-http2-codec:frame-header-length (cl-http2-codec:frame-header frame)))

(defun h2-try-decode-frame (buffer pos)
  (cl-http2-codec:parse-frame buffer :start pos))

(defun h2-peek-frame-length (buffer pos)
  (when (>= (- (length buffer) pos) cl-http2-codec:+frame-header-size+)
    (logior (ash (aref buffer pos) 16)
            (ash (aref buffer (+ pos 1)) 8)
            (aref buffer (+ pos 2)))))

(defun h2-decode-settings (payload) (cl-http2-codec:parse-settings payload))
(defun h2-encode-settings (&optional (alist nil)) (cl-http2-codec:encode-settings alist))
(defun h2-make-settings-payload (alist)
  "Settings parameters as payload bytes (for embedding in a frame)."
  (getf (cl-http2-codec:make-settings-frame alist) :payload))
(defun h2-encode-goaway (last-stream-id error-code &optional (debug-data nil))
  (cl-http2-codec:encode-goaway last-stream-id error-code debug-data))
(defun h2-encode-push-promise-frame (stream-id promised-stream-id header-block &optional (end-headers t))
  (cl-http2-codec:encode-push-promise-frame stream-id promised-stream-id header-block end-headers))
(defun h2-encode-rst-stream-frame (stream-id error-code &optional debug-data)
  (cl-pnet-http2:encode-rst-stream-frame stream-id error-code debug-data))

;; Error code aliases
(defconstant +h2-error-frame-size-error+ cl-http2-codec:+error-frame-size-error+)
(defconstant +h2-error-compression-error+ cl-http2-codec:+error-compression-error+)
(defconstant +h2-error-enhance-your-calm+ cl-http2-codec:+error-enhance-your-calm+)
(defconstant +h2-error-refused-stream+ cl-http2-codec:+error-refused-stream+)
(defconstant +h2-error-protocol-error+ cl-http2-codec:+error-protocol-error+)

(defvar *h2-max-stream-body* (* 16 1024 1024)
  "Max request body bytes buffered per H2 stream.")

(defun h2-normalize-decoded-headers (hdrs)
  "Convert cl-http2-codec's ((name . value) ...) to the test server's ((name value) ...) format."
  (mapcar (lambda (h) (list (car h) (cdr h))) hdrs))

(defun h2-headers-for-encode (hdrs)
  "Convert the test server's ((name value) ...) to cl-http2-codec's ((name . value) ...) format."
  (mapcar (lambda (h) (cons (first h) (second h))) hdrs))


(defvar +connection-preface+
  ;; RFC 9113 3.4, as characters: "PRI * HTTP/2.0", CR LF CR LF, "SM", CR LF
  ;; CR LF. Built from characters rather than escapes because a Lisp string
  ;; does not read \r as a carriage return, and the previous format string hid
  ;; literal R and S characters among the control codes, producing 25 wrong
  ;; bytes that never matched a peer.
  (concatenate 'string "PRI * HTTP/2.0"
               (string #\Return) (string #\Linefeed)
               (string #\Return) (string #\Linefeed)
               "SM"
               (string #\Return) (string #\Linefeed)
               (string #\Return) (string #\Linefeed)))
(defvar +connection-preface-bytes+ (string-to-bytes +connection-preface+))

(defun h2c-preface-p (data)
  "Check if data starts with HTTP/2 connection preface."
  (let ((preface-bytes +connection-preface-bytes+))
    (and (>= (length data) (length preface-bytes))
         (equalp (subseq data 0 (length preface-bytes)) preface-bytes))))

(defun create-h2c-state ()
  "Create HTTP/2 connection state for h2c."
  (make-h2c-state
   :connection (cl-pnet-http2:make-http2-connection)
   :buffer (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer t)))

(defvar *h2c-max-frame-size* 16384
  "The SETTINGS_MAX_FRAME_SIZE we advertise. RFC 9113 6.5.2: a frame longer
than the peer's limit is a FRAME_SIZE_ERROR, and it is also the reason the
receive buffer can be bounded at all - every frame that is legal fits in one
header plus this many bytes, so a peer claiming more is not going to deliver
it.")

(defvar *h2c-max-buffered* (* 4 1024 1024)
  "Ceiling on unprocessed bytes held for one HTTP/2 connection.

A single TCP read can carry many complete DATA frames.  The old limit of one
frame plus its header (16 KiB) treated such a read as a frame-size error and
closed the connection - a large upload sends several frames back to back, so
the client lost the connection and every request on it failed until reload.
Individual frames are still checked against *H2C-MAX-FRAME-SIZE*; this bound
only stops a peer from using the buffer as unbounded storage.")

(define-condition h2c-frame-size-error (error)
  ()
  (:report (lambda (c s)
             (declare (ignore c))
             (format s "HTTP/2 frame larger than ~D bytes"
                     *h2c-max-frame-size*))))

(defun append-to-buffer (state data)
  "Append DATA to the connection buffer. Signals H2C-FRAME-SIZE-ERROR when that
would take the unprocessed bytes past one frame, which a peer can only reach by
announcing a frame we would refuse anyway."
  (let* ((old-len (length (h2c-state-buffer state)))
         (data-len (length data))
         (new-len (+ old-len data-len)))
    (when (> new-len *h2c-max-buffered*)
      (error 'h2c-frame-size-error))
    (when *debug*
      (format t "APPEND-BUFFER: old=~A data=~A new=~A~%" old-len data-len new-len)
      (force-output))
    (setf (h2c-state-buffer state)
          (adjust-array (h2c-state-buffer state) new-len
                        :fill-pointer new-len))
    (replace (h2c-state-buffer state) data :start1 old-len)))

(defun compact-buffer (state consumed)
  "Remove processed bytes from buffer."
  (let* ((buffer (h2c-state-buffer state))
         (remaining (- (length buffer) consumed)))
    (if (<= remaining 0)
        (setf (h2c-state-buffer state)
              (make-array 0 :element-type '(unsigned-byte 8)
                          :adjustable t :fill-pointer 0))
        (let ((new-buf (make-array remaining :element-type '(unsigned-byte 8)
                                             :adjustable t :fill-pointer remaining)))
          (replace new-buf buffer :start1 0 :start2 consumed)
          (setf (h2c-state-buffer state) new-buf)))))

(defun process-h2c-frames (connection state)
  "Process HTTP/2 frames from the buffer."
  (let* ((conn (h2c-state-connection state))
         (buffer (h2c-state-buffer state))
         (pos 0))
    (when *debug*
      (format t "H2C-PROCESS-FRAMES: buffer-len=~A~%" (length buffer))
      (force-output))
    (loop
      (when (>= pos (length buffer))
        (return))
      ;; A frame header is 9 bytes, so this can be asked before any of the
      ;; payload has arrived: refusing here says FRAME_SIZE_ERROR rather than
      ;; making the peer fill a buffer we will not accept anyway.
      (let ((peek-len (h2-peek-frame-length buffer pos)))
        (when (and peek-len (> peek-len *h2c-max-frame-size*))
          (error 'h2c-frame-size-error)))
      (multiple-value-bind (frame consumed)
          (h2-try-decode-frame buffer pos)
        (when *debug*
          (format t "H2C-DECODE: pos=~A consumed=~A frame=~A~%" pos consumed (if frame :ok :nil))
          (force-output))
        (if frame
            (handler-case
                (progn
                  (let ((response (process-h2c-frame connection conn state frame)))
                    (when response
                      (cl-pnet:send-data connection response)))
                  (incf pos consumed))
              (error (e)
                ;; Loud only on a loud server: a malformed frame on a quiet
                ;; one is still skipped, just without the commentary.
                (when *debug*
                  (format t "H2C-ERROR: ~A~%" e)
                  (force-output))
                (incf pos consumed)))
            (return))))
    (when *debug*
      (format t "H2C-PROCESS-FRAMES: done pos=~A buffer-len=~A~%" pos (length buffer))
      (force-output))
    (when (> pos 0)
      (compact-buffer state pos))))

(defun process-h2c-frame (connection conn state frame)
  "Process a single HTTP/2 frame. Returns bytes to send or NIL."
  (declare (ignore state))
  (let ((type (h2-frame-type frame))
        (stream-id (h2-frame-stream-id frame)))
    (when *debug*
      (format t "H2C-FRAME: type=#x~2,'0X stream=~A~%" type stream-id)
      (force-output))
    (case type
      (#x04 (handle-h2c-settings conn frame))
      (#x01 (handle-h2c-headers connection conn frame stream-id))
      (#x09 (handle-h2c-continuation connection conn frame stream-id))
      (#x00 (let ((stream (cl-pnet-http2:get-stream conn stream-id)))
              (if (and stream (cl-pnet-http2:http2-stream-ws-state stream))
                  (handle-h2c-ws-data connection conn frame stream-id)
                  (handle-h2c-data connection conn frame stream-id))))
      (#x08 (handle-h2c-window-update conn frame))
      (#x06 (handle-h2c-ping conn frame))
      (#x07 nil)
      (#x03 (h2-abort-streaming conn stream-id)
            (cl-pnet-http2:close-stream conn stream-id) nil)
      (#x02 nil)
      (otherwise nil))))

(defun handle-h2c-settings (conn frame)
  "Handle SETTINGS frame."
  ;; ACK (flag 0x1) is a receipt - do not ACK an ACK.
  (when (logbitp 0 (h2-frame-flags frame))
    (return-from handle-h2c-settings nil))
  (let ((settings (h2-decode-settings (h2-frame-payload frame))))
    (setf (cl-pnet-http2:http2-connection-remote-settings conn) settings)
    (dolist (setting settings)
      (let ((id (car setting))
            (value (cdr setting)))
        (case id
          (#x01
           ;; The peer's decoder starts at 4096 no matter what it advertises
           ;; here; the new maximum takes effect only once we signal it in a
           ;; header block (RFC 7541 4.2), which HPACK-ENCODER-SET-MAX-SIZE
           ;; arranges.
           (cl-http2-codec:hpack-encoder-set-max-size
            (cl-pnet-http2:http2-connection-hpack-encode-context conn)
            value))
          (#x03
           ;; Deliberately not written to HTTP2-CONNECTION-MAX-CONCURRENT-STREAMS:
           ;; that field is the limit WE advertised and hold the peer to, while
           ;; this value is the limit the peer sets on streams WE initiate
           ;; (server push). The peer's whole SETTINGS list is already on
           ;; REMOTE-SETTINGS above, which is where a push would read it.
           ;; Writing it here made the server enforce the client's number
           ;; against the client's own streams: change the client's
           ;; MAX_CONCURRENT_STREAMS and the point where the server started
           ;; refusing its streams moved with it.
           nil)
          (#x04
           ;; RFC 9113 6.9.2: SETTINGS_INITIAL_WINDOW_SIZE moves every open
           ;; stream's send window by the difference between the new value and
           ;; the old one, and it is the window a new stream starts with. Setting
           ;; each stream to VALUE outright over-credited whatever had already
           ;; gone out on it, and left new streams seeded from the connection's
           ;; shrinking window.
           (let ((delta (- value
                           (cl-pnet-http2:http2-connection-peer-initial-window-size
                            conn))))
             (setf (cl-pnet-http2:http2-connection-peer-initial-window-size conn)
                   value)
             (maphash (lambda (s-id stream)
                        (declare (ignore s-id))
                        (incf (cl-pnet-http2:http2-stream-remote-window-size stream)
                              delta))
                      (cl-pnet-http2:http2-connection-streams conn))))
          (#x05
           (setf (cl-pnet-http2:http2-connection-max-frame-size conn) value)))))
    (h2-encode-frame
     (h2-make-frame #x04 0 #() #x01))))

(defun h2-end-stream-flag-p (frame)
  "T when FRAME carries END_STREAM (flag bit 0, RFC 9113 6.1)."
  (logbitp 0 (h2-frame-flags frame)))

(defun h2-end-headers-flag-p (frame)
  "T when FRAME carries END_HEADERS (flag bit 2, RFC 9113 6.2): its payload
is the last fragment of the header block."
  (logbitp 2 (h2-frame-flags frame)))

(defvar *h2-max-header-block* 65536
  "Ceiling on one stream's reassembled header block. A header block arrives
in 16 KiB frames at most, but the frame count is unbounded, so without this
a peer streams CONTINUATIONs forever into memory we will never decode.")

(defun h2-header-block-length (stream)
  "Octets buffered for STREAM's incomplete header block."
  (reduce #'+ (cl-pnet-http2:http2-stream-header-block stream)
          :key #'length :initial-value 0))

(defun h2-accumulate-header-block (stream payload)
  "Stash one HEADERS/CONTINUATION PAYLOAD on STREAM. Returns T when the block
is still within budget, NIL when it ran past it and was dropped."
  (push payload (cl-pnet-http2:http2-stream-header-block stream))
  (if (> (h2-header-block-length stream) *h2-max-header-block*)
      (progn
        (setf (cl-pnet-http2:http2-stream-header-block stream) nil)
        nil)
      t))

(defun h2-take-header-block (stream)
  "The reassembled header block for STREAM as one vector, clearing it."
  (let ((block (apply #'cl-pnet:concat-octets
                      (nreverse (cl-pnet-http2:http2-stream-header-block stream)))))
    (setf (cl-pnet-http2:http2-stream-header-block stream) nil)
    block))

(defun h2-decode-header-block (conn stream)
  "Decode STREAM's reassembled header block into its headers."
  (setf (cl-pnet-http2:http2-stream-headers stream)
        (h2-normalize-decoded-headers
         (cl-http2-codec:hpack-decode-headers
          (cl-pnet-http2:http2-connection-hpack-decode-context conn)
          (h2-take-header-block stream)))))

(defun handle-h2c-headers (connection conn frame stream-id)
  "Handle HEADERS frame: open the stream and buffer the header block, which
may continue across CONTINUATION frames (RFC 9113 6.2). The request is
dispatched only once the block is complete and the peer has finished
sending - and only once, no matter what arrives afterwards."
  (when *debug*
    (format t "H2C-HEADERS: stream-id=~A flags=~A~%" stream-id (h2-frame-flags frame))
    (force-output))
  (let ((stream (cl-pnet-http2:get-stream conn stream-id)))
    (unless stream
      (when *debug*
        (format t "H2C-HEADERS: creating new stream ~A~%" stream-id)
        (force-output))
      (setf stream (cl-pnet-http2:create-stream conn stream-id))
      (unless stream
        ;; Past MAX_CONCURRENT_STREAMS, which is in the SETTINGS we sent. The
        ;; stream is refused, not queued: we would not answer it anyway.
        (send-h2c-rst-stream connection conn stream-id
                             +h2-error-refused-stream+
                             "too many concurrent streams")
        (return-from handle-h2c-headers nil)))
    (unless (h2-accumulate-header-block
             stream (cl-http2-codec:headers-fragment frame))
      ;; A header block without end is memory, not a request: refuse the
      ;; stream rather than keep buffering fragments we will not decode.
      (send-h2c-rst-stream connection conn stream-id
                           +h2-error-compression-error+
                           "header block over the limit")
      (cl-pnet-http2:close-stream conn stream-id)
      (return-from handle-h2c-headers nil))
    (when (h2-end-stream-flag-p frame)
      (cl-pnet-http2:stream-receive-end-stream stream))
    (when (h2-end-headers-flag-p frame)
      (h2-decode-header-block conn stream)
      (when *debug*
        (format t "H2C-HEADERS: decoded ~A headers~%" (length (cl-pnet-http2:http2-stream-headers stream)))
        (force-output))
      (when (cl-pnet-http2:http2-stream-end-stream-received stream)
        (when *debug*
          (format t "H2C-HEADERS: end-stream received, calling handle-h2c-request~%")
          (force-output))
        (handle-h2c-request connection conn stream stream-id))
      (when (h2-websocket-request-p stream)
        (when *debug*
          (format t "H2C-HEADERS: extended CONNECT, calling handle-h2c-request~%")
          (force-output))
        (handle-h2c-request connection conn stream stream-id)))
    nil))

(defun handle-h2c-continuation (connection conn frame stream-id)
  "Handle CONTINUATION frame: a further fragment of an open header block
(RFC 9113 6.10). A CONTINUATION with no open block answers to nothing, so it
is ignored rather than decoded."
  (let ((stream (cl-pnet-http2:get-stream conn stream-id)))
    (when (and stream (cl-pnet-http2:http2-stream-header-block stream))
      (unless (h2-accumulate-header-block
               stream (h2-frame-payload frame))
        (send-h2c-rst-stream connection conn stream-id
                             +h2-error-compression-error+
                             "header block over the limit")
        (cl-pnet-http2:close-stream conn stream-id)
        (return-from handle-h2c-continuation nil))
      (when (h2-end-stream-flag-p frame)
        (cl-pnet-http2:stream-receive-end-stream stream))
      (when (h2-end-headers-flag-p frame)
        (h2-decode-header-block conn stream)
        (when (cl-pnet-http2:http2-stream-end-stream-received stream)
          (handle-h2c-request connection conn stream stream-id)))))
  nil)

(defun h2-request-window-credit (conn stream-id n)
  "WINDOW_UPDATE frames crediting N request-body octets to the peer.

Incoming DATA consumes the receive window advertised in SETTINGS.  Without
an update the peer may send only the initial 64 KiB and then wait forever;
large form posts stalled once that window ran out.  Credit the stream and
the connection together, and keep our own accounting in step."
  (when (plusp n)
    (let ((stream-update
            (cl-http2-codec:serialize-frame
             (cl-http2-codec:make-window-update-frame stream-id n)))
          (connection-update
            (cl-http2-codec:serialize-frame
             (cl-http2-codec:make-window-update-frame 0 n))))
      (cl-pnet-http2:add-local-window conn stream-id n)
      (concatenate '(vector (unsigned-byte 8))
                   stream-update connection-update))))

(defun handle-h2c-data (connection conn frame stream-id)
  "Handle DATA frame."
  (let ((stream (cl-pnet-http2:get-stream conn stream-id)))
    (when stream
      (let ((data (h2-frame-payload frame)))
        (when (> (length data) 0)
          (unless (cl-pnet-http2:append-stream-body stream data *h2-max-stream-body*)
            ;; Past the body we are willing to assemble for one stream. The
            ;; window is never credited for these bytes, so the peer runs out
            ;; of credit rather than getting to keep sending.
            (send-h2c-rst-stream connection conn stream-id
                                  +h2-error-enhance-your-calm+
                                  "request body over the limit")
            (cl-pnet-http2:close-stream conn stream-id)
            (return-from handle-h2c-data nil)))
        (cl-pnet-http2:consume-local-window conn stream-id (length data))
        ;; Credit the peer BEFORE answering a completed request.  Sending a
        ;; stream WINDOW_UPDATE after the response's END_STREAM makes the
        ;; stream closed while an update for it is still in flight; curl and
        ;; Chrome then report the stream as not closed cleanly.
        (let ((credit (h2-request-window-credit conn stream-id (length data))))
          (when credit
            (cl-pnet:send-data connection credit)))
        (when (logbitp 0 (h2-frame-flags frame))
          (cl-pnet-http2:stream-receive-end-stream stream))
        (when (cl-pnet-http2:http2-stream-end-stream-received stream)
          (handle-h2c-request connection conn stream stream-id))))))

(defun handle-h2c-window-update (conn frame)
  "Handle WINDOW_UPDATE frame. Credits the connection or stream send window,
then resumes any response data that was waiting on it. The resumed bytes go
back as the return value, the same way every other handler answers - the
plaintext path sends them and the TLS path encrypts them."
  (let ((stream-id (h2-frame-stream-id frame))
        (payload (h2-frame-payload frame)))
    (let ((increment (logior (ash (aref payload 0) 24)
                             (ash (aref payload 1) 16)
                             (ash (aref payload 2) 8)
                             (aref payload 3))))
      (if (zerop stream-id)
          (incf (cl-pnet-http2:http2-connection-remote-window-size conn) increment)
          (cl-pnet-http2:update-remote-window-size conn stream-id increment)))
    ;; Streamed bodies send through their own sender as soon as a window
    ;; opens; they return no bytes for the caller to send.
    (h2-resume-streaming conn stream-id)
    (let ((regular (h2-resume-data-frames conn stream-id))
          (ws (h2-ws-resume-pending conn stream-id)))
      (cond ((and regular ws)
             (concatenate '(vector (unsigned-byte 8)) regular ws))
            (regular regular)
            (ws ws)))))

(defun handle-h2c-ping (conn frame)
  "Handle PING frame."
  (declare (ignore conn))
  (h2-encode-frame
   (h2-make-frame #x06 0
                             (h2-frame-payload frame)
                             #x01)))

(defun convert-headers-to-hpack (headers)
  "The response headers as the (name value) pairs HPACK wants.
An application may answer with a Clack-style plist, a list of pairs or a hash
table, and this is where all three are read, so the h2 path and the h1 path
agree on what an application may return."
  (let* ((pairs (header-pairs headers))
         ;; The H1-over-TLS path appends Alt-Svc itself; this one covers
         ;; every H2 responder.
         (pairs (if (and *tls-alt-svc*
                         (not (find "alt-svc" pairs :key #'car :test #'string-equal)))
                    (append pairs (list (cons "alt-svc" *tls-alt-svc*)))
                    pairs))
         (pairs (if (and *server-header*
                         (not (find "server" pairs :key #'car :test #'string-equal)))
                    (append pairs (list (cons "server" *server-header*)))
                    pairs)))
    (mapcar (lambda (pair) (list (header-name-string (car pair))
                                  (cdr pair)))
            pairs)))

(defun body-to-bytes (body)
  "Convert Clack body to byte vector. Strings become UTF-8, the encoding
every protocol sends a body in."
  (when body
    (etypecase body
      (null nil)
      (string (string-to-utf8-bytes body))
      (vector body)
      (list (let* ((total (reduce #'+ body :key
                                  (lambda (c)
                                    (cond ((null c) 0)
                                          ((stringp c)
                                           (string-utf8-length c))
                                          (t (length c))))))
                   (result (make-array total :element-type '(unsigned-byte 8)))
                   (pos 0))
              (dolist (chunk body)
                (when chunk
                  (let ((bytes (if (stringp chunk)
                                   (string-to-utf8-bytes chunk)
                                   chunk)))
                    (replace result bytes :start1 pos)
                    (incf pos (length bytes)))))
              result)))))

(defun h2-with-date (header-list)
  "HEADER-LIST with a Date field, when the response's status owes one.

RFC 9110 6.6.1 again: 2xx/3xx/4xx MUST carry Date, 5xx MAY and does here,
1xx MAY and does not. Every H2 response - plain h2c, TLS, pushed - goes
through SEND-H2C-RESPONSE*, so this one place covers them all.

The HPACK side's field shape is (NAME VALUE), a list, not HTTP/1's
(NAME . VALUE) cons, so the shared pair in *HTTP-DATE-CACHE* cannot be
reused and a fresh list is built. A response with no parseable :status is
left alone rather than guessed at."
  (let* ((status-pair (find ":status" header-list :key #'first :test #'string=))
         (status (and status-pair
                      (parse-integer (second status-pair) :junk-allowed t))))
    (if (or (null status)
            (< status 200)
            (find "date" header-list :key #'first :test #'string-equal))
        header-list
        (append header-list
                (list (list "date"
                            (cdr (current-http-date-pair))))))))

(defun send-h2c-response (connection conn stream-id header-list body-bytes &optional trailers)
  "Send HTTP/2 response frames via cl-pnet connection.  TRAILERS, when
given, is a list of (name . value) pairs sent as a HEADERS frame with
END_STREAM after the body (for gRPC and similar)."
  (send-h2c-response* #'cl-pnet:send-data connection conn stream-id header-list body-bytes trailers))

(defun h2-pseudo-header-p (header)
  "T when HEADER is a pseudo-header (its name starts with a colon)."
  (let ((name (first header)))
    (and (stringp name) (plusp (length name))
         (char= (aref name 0) #\:))))

(defun h2-trailer-bytes (conn stream-id trailers)
  "TRAILERS as a HEADERS frame with END_STREAM for STREAM-ID."
  (h2-encode-frame
   (h2-make-frame
    #x01 stream-id
    (cl-http2-codec:hpack-encode-headers
     (cl-pnet-http2:http2-connection-hpack-encode-context conn)
     (h2-headers-for-encode trailers))
    #x05)))

(defun send-h2c-response* (send-fn send-target conn stream-id header-list body-bytes &optional trailers)
  "Send HTTP/2 response frames using SEND-FN to send data to SEND-TARGET."
  ;; END_STREAM goes on the last frame of the response and nowhere else: a
  ;; response that ends its stream on the headers and then sends a body is a
  ;; stream the peer is entitled to ignore the rest of.  When trailers are
  ;; present, END_STREAM belongs to the trailers HEADERS, not to DATA.
  ;; Pseudo-headers lead: RFC 9113 8.4 refuses a response whose :status comes
  ;; after regular headers, and the list arrives with the application order
  ;; intact, so sort it here rather than trusting every caller to prepend.
  (let* ((header-list (h2-with-date header-list))
         (body-len (if body-bytes (length body-bytes) 0))
         (stream (cl-pnet-http2:get-stream conn stream-id)))
    (funcall send-fn send-target
             (h2-encode-frame
              (h2-make-frame
               #x01 stream-id
               (cl-http2-codec:hpack-encode-headers
                (cl-pnet-http2:http2-connection-hpack-encode-context conn)
                (h2-headers-for-encode
                 (append (remove-if-not #'h2-pseudo-header-p header-list)
                         (remove-if #'h2-pseudo-header-p header-list))))
               (if (or (plusp body-len) trailers) #x04 #x05))))
    (when (plusp body-len)
      (let ((data-bytes (h2-response-data-frames
                         conn stream-id body-bytes :trailers trailers)))
        (when (plusp (length data-bytes))
          (funcall send-fn send-target data-bytes))))
    (when (and trailers
               (or (null stream)
                   (null (cl-pnet-http2:http2-stream-pending-data stream))))
      (funcall send-fn send-target (h2-trailer-bytes conn stream-id trailers)))
    ;; The exchange is over: END_STREAM went out above, the caller reaches
    ;; here only for a request whose END_STREAM was already received, and a
    ;; response with nothing pending has nothing left to send. Retire the
    ;; stream now or STREAM-LIMIT-REACHED-P keeps counting it, and the
    ;; connection runs out of its advertised limit at that many requests
    ;; instead of that many open streams.
    (cl-pnet-http2:close-stream-if-finished conn stream-id)))

(defun send-response-for-env (env status headers body)
  "Answer the request described by ENV later, on whichever protocol it
arrived: H1, H2 or H3. This is the send half of the :ASYNC application
contract - the handler has already returned :ASYNC, and no other code will
answer the stream."
  (let* ((connection (getf env :connection))
         (h2-conn (getf env :h2-conn))
         (h2-stream-id (getf env :h2-stream-id))
         (h3-conn (getf env :h3-conn))
         (h3-stream-id (getf env :h3-stream-id))
         (tls-server (and (boundp '*tls-async-servers*)
                          (hash-table-p *tls-async-servers*)
                          connection
                          (gethash connection *tls-async-servers*))))
    ;; A pathname body may be answered with a single byte range, whichever
    ;; protocol carried the request.  Doing it here, once, keeps the 206
    ;; framing and the narrowed body-source identical on H1, H2, H3 and TLS.
    (multiple-value-bind (status headers body)
        (serve-pathname-range env status headers body)
      ;; Async responders outlive the listener app's dynamic binding, so the
      ;; site's Alt-Svc value travels in ENV.  Sync responses were already
      ;; decorated by the listener app; this is the async half.
      (let ((alt-svc (getf env :response-alt-svc)))
        (when alt-svc
          (let ((pairs (header-pairs headers)))
            (unless (find "alt-svc" pairs :key #'car :test #'string-equal)
              (setf headers
                    (append pairs (list (cons "Alt-Svc" alt-svc))))))))
      (note-response env status headers body)
      (let ((body (if (eq (getf env :request-method) :head)
                      nil
                      body)))
        (cond
      (h3-conn
       (if (streaming-body-p body)
           (start-h3-streaming-response h3-conn h3-stream-id status headers body)
           (cl-pnet-http3:h3-send-response
            h3-conn h3-stream-id status
            (ensure-date-header-pairs
             (header-pairs headers) status)
            body)))
      (h2-conn
       (let ((send-fn (or (getf env :h2-send-fn) #'cl-pnet:send-data)))
         (if (streaming-body-p body)
             ;; A pathname or writer body: HEADERS now, DATA in window-sized
             ;; pieces, END_STREAM on the last.
             (start-h2-streaming-response h2-conn h2-stream-id status headers
                                          body send-fn connection)
             (send-h2c-response*
              send-fn
              connection h2-conn h2-stream-id
              (append (list (list ":status" (format nil "~A" status)))
                      (convert-headers-to-hpack headers))
              (or (body-to-bytes body) #())))))
      (tls-server
       (let* ((pairs (header-pairs headers))
              (pairs (if (and *tls-alt-svc*
                              (not (find "alt-svc" pairs :key #'car :test #'string-equal)))
                         (append pairs (list (cons "Alt-Svc" *tls-alt-svc*)))
                         pairs))
              (conn (or connection (getf env :connection)))
              (minor (if (eq (getf env :server-protocol) :http/1.0) 0 1)))
         (if (streaming-body-p body)
             ;; A pathname or a writer: the head goes out now, the pieces
             ;; follow. An HTTP/1.0 writer has no length and no chunked
             ;; coding, so the close is what ends its body.
             (let ((source (ensure-body-source body)))
               (tls-h1-send-stream tls-server conn status pairs source
                                   (and (zerop minor)
                                        (null (body-source-length source)))
                                   1 minor))
             (let* ((body-bytes (body-to-bytes body))
                    (bytes (build-http1-response status pairs body-bytes :close nil
                                                 :head (eq (getf env :request-method) :head)
                                                 :major-version 1
                                                 :minor-version minor)))
               (tls-http-send tls-server conn bytes)))))
      (connection
       (send-response connection status headers body))
      (t (error "SEND-RESPONSE-FOR-ENV: env carries no downstream")))))))

(defun send-streaming-response-for-env (env status headers)
  "Answer the request described by ENV with a streaming body: send the head
now and return the Clack writer. The writer takes octets (or a string) and
:CLOSE T ends the body. No Content-Length is known up front, so HTTP/1.1 uses
the chunked coding, HTTP/2 and HTTP/3 use DATA frames, and HTTP/1.0 closes to
end the body."
  (let* ((connection (getf env :connection))
         (h2-conn (getf env :h2-conn))
         (h2-stream-id (getf env :h2-stream-id))
         (h3-conn (getf env :h3-conn))
         (h3-stream-id (getf env :h3-stream-id))
         (tls-server (and (boundp '*tls-async-servers*)
                          (hash-table-p *tls-async-servers*)
                          connection
                          (gethash connection *tls-async-servers*))))
    (let ((alt-svc (getf env :response-alt-svc)))
      (when alt-svc
        (let ((pairs (header-pairs headers)))
          (unless (find "alt-svc" pairs :key #'car :test #'string-equal)
            (setf headers
                  (append pairs (list (cons "Alt-Svc" alt-svc))))))))
    (cond
      (h3-conn
       (multiple-value-bind (source bs)
           (start-h3-streaming-response h3-conn h3-stream-id status headers nil)
         (declare (ignore bs))
         (make-body-source-writer source)))
      (h2-conn
       (multiple-value-bind (source bs)
           (start-h2-streaming-response h2-conn h2-stream-id status headers nil
                                        (or (getf env :h2-send-fn)
                                            #'cl-pnet:send-data)
                                        connection)
         (declare (ignore bs))
         (make-body-source-writer source)))
      (tls-server
       (let* ((pairs (header-pairs headers))
              (pairs (if (and *tls-alt-svc*
                              (not (find "alt-svc" pairs :key #'car :test #'string-equal)))
                         (append pairs (list (cons "Alt-Svc" *tls-alt-svc*)))
                         pairs))
              (source (make-writer-body-source))
              (conn (or connection (getf env :connection)))
              (minor (if (eq (getf env :server-protocol) :http/1.0) 0 1)))
         (tls-h1-send-stream tls-server conn status pairs source
                             (zerop minor) 1 minor)
         (make-body-source-writer source)))
      (connection
       (let ((source (make-writer-body-source)))
         (send-response connection status headers source)
         (make-body-source-writer source)))
      (t (error "SEND-STREAMING-RESPONSE-FOR-ENV: env carries no downstream")))))

(defun h2-send-allowance (conn stream)
  "Octets we may put in one DATA frame for STREAM: the peer's max frame
size and both send windows, floored at zero. A DATA frame past any of the
three is a connection error of type FLOW_CONTROL_ERROR (or FRAME_SIZE_ERROR
for the size), so sending nothing when nothing is allowed is the only
legal move - the remainder waits as pending-data for a WINDOW_UPDATE."
  (max 0 (min (cl-pnet-http2:http2-connection-max-frame-size conn)
              (cl-pnet-http2:http2-connection-remote-window-size conn)
              (cl-pnet-http2:http2-stream-remote-window-size stream))))

(defun h2-data-frame-threshold (conn)
  "Smallest DATA frame worth sending while more of the body is pending.

A WINDOW_UPDATE that leaves a handful of bytes must not become a DATA frame
of its own: the peer has to consume it and send another update, and on a
high-latency link that turns one large response into thousands of tiny round
trips. Wait for a full frame, or for a quarter of the peer's initial window
when that is smaller. The last piece of the body is always sent, however
small it is."
  (min (cl-pnet-http2:http2-connection-max-frame-size conn)
       (max 1 (floor (cl-pnet-http2:http2-connection-peer-initial-window-size
                      conn)
                     4))))

(defun h2-response-data-frames (conn stream-id body &key trailers)
  "DATA frames for as much of BODY as the send windows allow, concatenated.
Windows shrink by what goes out; whatever does not fit waits on the stream
as pending-data for the next WINDOW_UPDATE.  When TRAILERS follow the body,
END_STREAM waits for the trailers HEADERS instead of riding on the last DATA
frame.  Returns empty bytes when nothing fits, which is not an error - it is
a pause."
  (let ((stream (cl-pnet-http2:get-stream conn stream-id)))
    (if (null stream)
        #()
        (let ((parts nil)
              (offset 0)
              (total (length body))
              (threshold (h2-data-frame-threshold conn)))
          (loop
            (let* ((remaining (- total offset))
                   (allowance (h2-send-allowance conn stream)))
              (when (or (zerop remaining) (zerop allowance))
                (return))
              ;; More body is waiting and this is only window scrap: leave it
              ;; pending for the next WINDOW_UPDATE instead of sending a
              ;; tiny DATA frame that costs a round trip.
              (when (and (> remaining allowance) (< allowance threshold))
                (return))
              (let ((n (min allowance remaining)))
                (push (h2-encode-frame
                       (h2-make-frame
                        #x00 stream-id
                        (subseq body offset (+ offset n))
                        (if (and (not trailers) (= (+ offset n) total))
                            #x01
                            #x00)))
                      parts)
                (decf (cl-pnet-http2:http2-connection-remote-window-size conn) n)
                (decf (cl-pnet-http2:http2-stream-remote-window-size stream) n)
                (incf offset n))))
          (setf (cl-pnet-http2:http2-stream-pending-data stream)
                (when (< offset total)
                  (subseq body offset))
                (cl-pnet-http2::http2-stream-pending-trailers stream)
                (and (< offset total) trailers))
          (if (null parts)
              (make-array 0 :element-type '(unsigned-byte 8))
              (apply #'cl-pnet:concat-octets (nreverse parts)))))))

(defun h2-resume-data-frames (conn stream-id)
  "Bytes for STREAM-ID's pending response data, now that a WINDOW_UPDATE
credited it - or for every pending stream when STREAM-ID is zero. Streams
that closed meanwhile have no entry and are skipped; their data dies with
them, which is what closing means."
  (if (zerop stream-id)
      (let ((parts nil)
            (resumed nil))
        (maphash (lambda (id stream)
                   (when (cl-pnet-http2:http2-stream-pending-data stream)
                     (let* ((trailers
                              (cl-pnet-http2::http2-stream-pending-trailers stream))
                            (bytes (h2-response-data-frames
                                    conn id
                                    (cl-pnet-http2:http2-stream-pending-data stream)
                                    :trailers trailers)))
                       (push id resumed)
                       (when (plusp (length bytes))
                         (push bytes parts))
                       (when (and trailers
                                  (null (cl-pnet-http2:http2-stream-pending-data
                                         stream)))
                         (setf (cl-pnet-http2::http2-stream-pending-trailers
                                stream)
                               nil)
                         (push (h2-trailer-bytes conn id trailers) parts)))))
                 (cl-pnet-http2:http2-connection-streams conn))
        ;; Retire the streams whose last bytes just went - after the walk,
        ;; never during it: REMHASH inside MAPHASH is unspecified, so the ids
        ;; are collected first and the table is edited once, after.
        (dolist (id resumed)
          (cl-pnet-http2:close-stream-if-finished conn id))
        (if (null parts)
            nil
            (apply #'cl-pnet:concat-octets (nreverse parts))))
      (let ((stream (cl-pnet-http2:get-stream conn stream-id)))
        (when (and stream (cl-pnet-http2:http2-stream-pending-data stream))
          (let* ((trailers
                   (cl-pnet-http2::http2-stream-pending-trailers stream))
                 (bytes (h2-response-data-frames
                         conn stream-id
                         (cl-pnet-http2:http2-stream-pending-data stream)
                         :trailers trailers))
                 (trailer-bytes
                   (when (and trailers
                              (null (cl-pnet-http2:http2-stream-pending-data
                                     stream)))
                     (setf (cl-pnet-http2::http2-stream-pending-trailers stream)
                           nil)
                     (h2-trailer-bytes conn stream-id trailers))))
            (cl-pnet-http2:close-stream-if-finished conn stream-id)
            (when (or trailer-bytes (plusp (length bytes)))
              (concatenate '(vector (unsigned-byte 8))
                           bytes (or trailer-bytes #()))))))))

(defstruct (h2-body-stream (:constructor %make-h2-body-stream))
  "A response body being produced over one HTTP/2 stream.

PENDING holds the part of the current piece the send windows did not allow
yet; ON-WRITE is the body pump's continuation for that piece and is attached
to the DATA frame that finishes it, so the next piece is read only after the
previous one reached the socket.  ENDED records that END_STREAM has gone out."
  conn
  stream-id
  send-fn
  send-target
  source
  (pending nil)
  (pending-last nil)
  (on-write nil)
  (on-error nil)
  (ended nil))

(defun h2-body-stream-stream (bs)
  (cl-pnet-http2:get-stream (h2-body-stream-conn bs)
                            (h2-body-stream-stream-id bs)))

(defun h2-body-stream-send-frames (bs)
  "Frame and send as much of BS's PENDING piece as the send windows allow.

Returns T when the piece has been handed to the sender in full, NIL when a
window paused it.  The piece's ON-WRITE rides on its last DATA frame, so a
piece split across WINDOW_UPDATEs still reports completion only once its
final octets are queued.  The pending slot is cleared before that send: a
sender may call ON-WRITE synchronously, and the pump it wakes may put the
next piece in the slot - which must not then be overwritten by this call."
  (let ((conn (h2-body-stream-conn bs))
        (stream-id (h2-body-stream-stream-id bs))
        (send-fn (h2-body-stream-send-fn bs))
        (send-target (h2-body-stream-send-target bs)))
    (let ((stream (h2-body-stream-stream bs)))
      (unless stream
        ;; The peer reset the stream: nothing left to write to, and the body
        ;; source must not stay open waiting for a callback that cannot come.
        (setf (h2-body-stream-pending bs) nil
              (h2-body-stream-on-write bs) nil
              (h2-body-stream-on-error bs) nil)
        (return-from h2-body-stream-send-frames t))
      (loop
        (let ((pending (h2-body-stream-pending bs)))
          (when (or (null pending) (zerop (length pending)))
            (return))
          (let ((allowance (h2-send-allowance conn stream)))
            (when (zerop allowance)
              (return-from h2-body-stream-send-frames nil))
            (let* ((n (min allowance (length pending)))
                   (end (= n (length pending)))
                   (last (h2-body-stream-pending-last bs))
                   (flags (if (and end last) #x01 #x00))
                   (data (if end pending (subseq pending 0 n))))
              (decf (cl-pnet-http2:http2-connection-remote-window-size conn) n)
              (decf (cl-pnet-http2:http2-stream-remote-window-size stream) n)
              (if end
                  (progn
                    (setf (h2-body-stream-pending bs) nil)
                    (when last
                      (setf (h2-body-stream-ended bs) t))
                    (let ((on-write (h2-body-stream-on-write bs))
                          (on-error (h2-body-stream-on-error bs)))
                      (setf (h2-body-stream-on-write bs) nil
                            (h2-body-stream-on-error bs) nil)
                      (funcall send-fn send-target
                               (h2-encode-frame
                                (h2-make-frame #x00 stream-id data flags))
                               :on-write (and on-write
                                              (lambda (written)
                                                (declare (ignore written))
                                                (funcall on-write 0)))
                               :on-error on-error)))
                  (progn
                    (setf (h2-body-stream-pending bs) (subseq pending n))
                    (funcall send-fn send-target
                             (h2-encode-frame
                              (h2-make-frame #x00 stream-id data flags)))))))))
      t)))

(defun h2-body-stream-send (bs octets &key on-write on-error last)
  "The body pump's sender for BS: one piece, framed within the windows."
  (setf (h2-body-stream-pending bs) octets
        (h2-body-stream-pending-last bs) last
        (h2-body-stream-on-write bs) on-write
        (h2-body-stream-on-error bs) on-error)
  (h2-body-stream-send-frames bs))

(defun h2-body-stream-done (bs)
  "The body pump has finished BS: end the stream, even when it sent nothing.

A writer that closes without a piece still owes the peer END_STREAM; an empty
DATA frame carries it.  The stream is retired only now - CLOSE-STREAM-IF-
FINISHED would otherwise see a fully received request and no pending data and
close a stream whose response is still being produced."
  (let ((conn (h2-body-stream-conn bs))
        (stream-id (h2-body-stream-stream-id bs)))
    (unless (h2-body-stream-ended bs)
      (setf (h2-body-stream-ended bs) t)
      (funcall (h2-body-stream-send-fn bs)
               (h2-body-stream-send-target bs)
               (h2-encode-frame
                (h2-make-frame #x00 stream-id #() #x01))))
    (let ((stream (cl-pnet-http2:get-stream conn stream-id)))
      (when stream
        (setf (cl-pnet-http2:http2-stream-streaming-response stream) nil)))
    (cl-pnet-http2:close-stream-if-finished conn stream-id)))

(defun h2-resume-streaming (conn stream-id)
  "Send whatever a WINDOW_UPDATE just made sendable for STREAM-ID's streamed
body - or for every stream on CONN when STREAM-ID is zero.  Sends directly
through the record's own sender, so the plaintext and TLS paths both work."
  (flet ((resume (stream)
           (let ((bs (cl-pnet-http2:http2-stream-streaming-response stream)))
             (when (and bs (h2-body-stream-pending bs))
               (h2-body-stream-send-frames bs)))))
    (if (zerop stream-id)
        (maphash (lambda (id stream)
                   (declare (ignore id))
                   (resume stream))
                 (cl-pnet-http2:http2-connection-streams conn))
        (let ((stream (cl-pnet-http2:get-stream conn stream-id)))
          (when stream (resume stream))))))

(defun h2-abort-streaming (conn stream-id)
  "Drop STREAM-ID's streamed body, closing its file or writer queue.  The
stream is about to be reset or the connection is going away, so the pump
will never be woken again and the source must not stay open."
  (let ((stream (cl-pnet-http2:get-stream conn stream-id)))
    (when stream
      (let ((bs (cl-pnet-http2:http2-stream-streaming-response stream)))
        (when bs
          (setf (cl-pnet-http2:http2-stream-streaming-response stream) nil)
          (body-source-finish (h2-body-stream-source bs)))))))

(defun h2-abort-all-streaming (conn)
  "Drop every streamed body on CONN, for a connection that is closing."
  (maphash (lambda (id stream)
             (declare (ignore id))
             (let ((bs (cl-pnet-http2:http2-stream-streaming-response stream)))
               (when bs
                 (setf (cl-pnet-http2:http2-stream-streaming-response stream) nil)
                 (body-source-finish
                  (h2-body-stream-source bs)))))
           (cl-pnet-http2:http2-connection-streams conn)))

(defun start-h2-streaming-response (conn stream-id status headers body
                                    send-fn send-target)
  "Start a streamed response on STREAM-ID: HEADERS now, DATA as BODY allows.

BODY is a pathname, a body-source, or NIL for a writer the caller will feed
through the returned writer.  A known length becomes Content-Length; a writer
has none, and its DATA frames carry the body.  The HEADERS frame never ends
the stream - even an empty body ends with a DATA frame, so the caller can keep
writing until it closes."
  (let* ((source (if body
                     (ensure-body-source body)
                     (make-writer-body-source)))
         (header-list (h2-with-date
                       (append (list (list ":status" (format nil "~A" status)))
                               (convert-headers-to-hpack headers))))
         (length (body-source-length source))
         (header-list
           (if (and length
                    (not (find "content-length" header-list
                               :key #'first :test #'string-equal)))
               (append header-list
                       (list (list "content-length" (format nil "~A" length))))
               header-list))
         (stream (cl-pnet-http2:get-stream conn stream-id))
         (bs (%make-h2-body-stream :conn conn
                                   :stream-id stream-id
                                   :send-fn send-fn
                                   :send-target send-target
                                   :source source)))
    (funcall send-fn send-target
             (h2-encode-frame
              (h2-make-frame
               #x01 stream-id
               (cl-http2-codec:hpack-encode-headers
                (cl-pnet-http2:http2-connection-hpack-encode-context conn)
                (h2-headers-for-encode
                 (append (remove-if-not #'h2-pseudo-header-p header-list)
                         (remove-if #'h2-pseudo-header-p header-list))))
               #x04)))
    (when stream
      (setf (cl-pnet-http2:http2-stream-streaming-response stream) bs))
    (send-body-source
     (lambda (octets &key on-write on-error last)
       (h2-body-stream-send bs octets
                            :on-write on-write :on-error on-error :last last))
     source
     :on-done (lambda () (h2-body-stream-done bs)))
    (values source bs)))

(defun send-h2c-rst-stream* (send-fn send-target stream-id error-code message)
  "RST_STREAM on STREAM-ID carrying ERROR-CODE, sent through SEND-FN: the
plaintext path passes cl-pnet:send-data and the TLS path its encrypting
sender, so a refusal on a TLS connection goes out encrypted rather than as
plaintext the peer discards. RFC 9113 5.1.2: refusing a stream past
MAX_CONCURRENT_STREAMS is REFUSED_STREAM, which is a stream error, so the
connection stays up for the streams that were allowed."
  (funcall send-fn send-target
           (cl-pnet-http2:encode-rst-stream-frame
            stream-id error-code
            (string-to-bytes message))))

(defun send-h2c-rst-stream (connection conn stream-id error-code message)
  "RST_STREAM on STREAM-ID carrying ERROR-CODE. RFC 9113 5.1.2: refusing a
stream past MAX_CONCURRENT_STREAMS is REFUSED_STREAM, which is a stream error,
so the connection stays up for the streams that were allowed."
  (declare (ignore conn))
  (send-h2c-rst-stream* #'cl-pnet:send-data connection
                        stream-id error-code message))

(defun send-h2c-goaway* (send-fn send-target error-code error-message)
  "GOAWAY carrying ERROR-CODE, sent through SEND-FN for the same reason:
a connection-level refusal on a TLS connection has to be encrypted.
Last stream id is 0, so the peer learns nothing was processed beyond the
refusal."
  (funcall send-fn send-target
           (h2-encode-goaway
            0 error-code
            (string-to-bytes error-message))))

(defun send-h2c-goaway (connection error-code error-message)
  "GOAWAY on CONNECTION carrying ERROR-CODE, for a connection-level refusal: a
frame larger than the peer was allowed is one (RFC 9113 6.5.2). A problem with
one stream is an RST_STREAM instead and goes through the stream. Last stream id
is 0, so the peer learns nothing was processed beyond the refusal."
  (send-h2c-goaway* #'cl-pnet:send-data connection error-code error-message))

(defun send-h2c-error (connection stream-id error-message)
  "Send HTTP/2 GOAWAY frame on error."
  (cl-pnet:send-data connection
                     (h2-encode-goaway
                      stream-id #x02
                      (string-to-bytes error-message))))

(defun handle-h2c-request (connection conn stream stream-id)
  "Handle completed HTTP/2 request through Clack app via cl-pnet."
  (handle-h2c-request* #'cl-pnet:send-data connection conn stream stream-id
                       *listener-app*))

(defun h2-websocket-request-p (stream)
  "T when STREAM is an extended CONNECT request with :protocol = websocket
(RFC 8441)."
  (let ((protocol (second (find ":protocol" (cl-pnet-http2:http2-stream-headers stream)
                                :key #'first :test #'string=))))
    (and protocol (string-equal protocol "websocket"))))

(defun h2-websocket-upgrade (send-fn send-target conn stream stream-id env response)
  "Perform the RFC 8441 extended-CONNECT -> WebSocket upgrade on STREAM.
RESPONSE is the application's (:websocket ...) accept marker."
  (let* ((key (env-header env "sec-websocket-key"))
         (version (env-header env "sec-websocket-version"))
         (subprotocol (getf (rest response) :subprotocol))
         (accept-key (websocket-accept-key key)))
    ;; Extended CONNECT carries the same handshake fields the HTTP/1.1 form
    ;; does, and both H1 paths above answer 426 to a version they do not know.
    ;; This path used to bind VERSION and then never look at it, so a peer
    ;; claiming any version at all was upgraded.
    (unless (and (stringp version) (string= version "13"))
      (send-h2c-response*
       send-fn send-target conn stream-id
       (list (list ":status" "426")
             (list "sec-websocket-version" "13")
             (list "content-type" "text/plain; charset=utf-8"))
       (string-to-bytes "Upgrade Required
"))
      (return-from h2-websocket-upgrade nil))
    (when *debug*
      (format t "H2C-WS: upgrading stream ~A~%" stream-id)
      (force-output))
    ;; One stream is one WebSocket connection, so its handle has to be
    ;; distinct from every other stream's on the same HTTP/2 connection.
    ;; The handle is what callbacks receive and what websocket-send-text
    ;; looks the state up by; registering it keeps the application's own
    ;; sends on the same path as the server's.
    (let* ((handle (cons conn stream-id))
           (state (make-ws-state
                   :connection handle
                   :buffer (make-array 0 :element-type '(unsigned-byte 8))
                   :on-open (getf (rest response) :on-open)
                   :on-message (getf (rest response) :on-message)
                   :on-close (getf (rest response) :on-close)
                   :on-error (getf (rest response) :on-error)
                   :on-ping (getf (rest response) :on-ping)
                   :subprotocol subprotocol
                   :max-message-size (or (getf (rest response) :max-message-size) (* 16 1024 1024))
                   :send-fn (lambda (bytes)
                              (h2-ws-send-data send-fn send-target conn stream-id bytes))
                   :close-fn (lambda ()
                               (funcall send-fn send-target
                                        (h2-encode-rst-stream-frame stream-id #x01 ""))))))
      (setf (cl-pnet-http2:http2-stream-ws-state stream) state)
      (set-connection-state handle state)
      ;; 101 response as HEADERS with END_STREAM? No: keep stream open (no END_STREAM).
      (let* ((headers (list (list ":status" "101")
                            (list "sec-websocket-accept" accept-key)))
             (headers (if subprotocol (append headers (list (list "sec-websocket-protocol" subprotocol))) headers)))
        (funcall send-fn send-target
                 (h2-encode-frame
                  (h2-make-frame
                   #x01 stream-id
                   (cl-http2-codec:hpack-encode-headers
                    (cl-pnet-http2:http2-connection-hpack-encode-context conn)
                    (h2-headers-for-encode headers))
                   #x04)))) ; END_HEADERS, no END_STREAM
      (when (ws-state-on-open state)
        (handler-case (funcall (ws-state-on-open state) handle)
          (error (e)
            (if (ws-state-on-error state)
                (ignore-errors (funcall (ws-state-on-error state) handle e))
                nil)))))))

(defun h2-ws-send-data (send-fn send-target conn stream-id bytes)
  "Send BYTES as DATA frames on STREAM-ID (WebSocket frame over H2).
A frame larger than the send windows allow is split at the window edge; the
remainder waits on the stream's WebSocket state for the next WINDOW_UPDATE.
Unlike a response body, these frames never carry END_STREAM: the tunnel stays
open until the WebSocket close frame (RFC 8441 section 5)."
  (let ((stream (cl-pnet-http2:get-stream conn stream-id)))
    (when stream
      (let* ((state (cl-pnet-http2:http2-stream-ws-state stream))
             (pending (and state (ws-state-pending-ws-data state)))
             (bytes (if pending
                        (concatenate '(vector (unsigned-byte 8)) pending bytes)
                        bytes)))
        (when pending (setf (ws-state-pending-ws-data state) nil))
        (let ((allowance (h2-send-allowance conn stream)))
          (when (plusp allowance)
            (let ((n (min allowance (length bytes))))
              (funcall send-fn send-target
                       (h2-encode-frame
                        (h2-make-frame #x00 stream-id (subseq bytes 0 n) 0)))
              (decf (cl-pnet-http2:http2-connection-remote-window-size conn) n)
              (decf (cl-pnet-http2:http2-stream-remote-window-size stream) n)
              (when (< n (length bytes))
                (when state
                  (setf (ws-state-pending-ws-data state)
                        (subseq bytes n)))))))))))

(defun h2-ws-resume-one (conn stream)
  "Send one WS stream's pending bytes that now fit. Returns a frame or NIL."
  (let* ((state (cl-pnet-http2:http2-stream-ws-state stream))
         (pending (and state (ws-state-pending-ws-data state))))
    (when pending
      (let ((allowance (h2-send-allowance conn stream)))
        (when (zerop allowance)
          (return-from h2-ws-resume-one nil))
        (let* ((n (min allowance (length pending)))
               (bytes (subseq pending 0 n)))
          (decf (cl-pnet-http2:http2-connection-remote-window-size conn) n)
          (decf (cl-pnet-http2:http2-stream-remote-window-size stream) n)
          (setf (ws-state-pending-ws-data state)
                (if (< n (length pending)) (subseq pending n) nil))
          (h2-encode-frame
           (h2-make-frame #x00 (cl-pnet-http2:http2-stream-id stream) bytes 0)))))))

(defun h2-ws-resume-pending (conn stream-id)
  "Bytes for the WebSocket data waiting on STREAM-ID after a WINDOW_UPDATE.
STREAM-ID 0 resumes every WS stream on the connection, which is what a
connection-level WINDOW_UPDATE credits."
  (if (zerop stream-id)
      (let ((parts nil))
        (maphash (lambda (id stream)
                   (declare (ignore id))
                   (let ((bytes (h2-ws-resume-one conn stream)))
                     (when bytes (push bytes parts))))
                 (cl-pnet-http2:http2-connection-streams conn))
        (if parts (apply #'cl-pnet:concat-octets (nreverse parts)) nil))
      (let ((stream (cl-pnet-http2:get-stream conn stream-id)))
        (when stream (h2-ws-resume-one conn stream)))))

(defun handle-h2c-ws-data (connection conn frame stream-id)
  "Handle a DATA frame on a WebSocket-over-H2 stream (RFC 8441)."
  (declare (ignore connection))
  (let ((stream (cl-pnet-http2:get-stream conn stream-id)))
    (when (and stream (cl-pnet-http2:http2-stream-ws-state stream))
      (let* ((state (cl-pnet-http2:http2-stream-ws-state stream))
             (data (h2-frame-payload frame)))
        (when (> (length data) 0)
          (cl-pnet-http2:consume-local-window conn stream-id (length data))
          (handle-websocket-data (ws-state-connection state) state data)))
      (when (logbitp 0 (h2-frame-flags frame))
        (cl-pnet-http2:stream-receive-end-stream stream)
        (let ((state (cl-pnet-http2:http2-stream-ws-state stream)))
          (when (and state (not (ws-state-closed state)))
            (setf (ws-state-closed state) t)
            (remove-connection-state (ws-state-connection state))
            (when (ws-state-on-close state)
              (ignore-errors (funcall (ws-state-on-close state)
                                      (ws-state-connection state)
                                      1006 "abnormal closure"))))))
      (when (cl-pnet-http2:http2-stream-ws-state stream)
        (let ((state (cl-pnet-http2:http2-stream-ws-state stream)))
          (when (ws-state-closed state)
            (cl-pnet-http2:close-stream conn stream-id))))))
  nil)

(defun h3-websocket-upgrade (env response)
  "Perform the RFC 9220 Extended CONNECT -> WebSocket upgrade for the HTTP/3
request currently being answered. RESPONSE is the application's
(:websocket ...) accept marker. The connection and stream come from the
engine's transaction variables, which the H3 answer path binds around the
dispatch that reached this function."
  (let* ((key (env-header env "sec-websocket-key"))
         (subprotocol (getf (rest response) :subprotocol))
         (accept-key (websocket-accept-key key))
         (h3 (cl-pnet-http3:h3-current-connection))
         (stream-id (cl-pnet-http3:h3-current-stream-id)))
    (when (and h3 stream-id)
      (let* ((handle (or (getf env :connection) (cons h3 stream-id)))
             (state (make-ws-state
                     :connection handle
                     :buffer (make-array 0 :element-type '(unsigned-byte 8))
                     :on-open (getf (rest response) :on-open)
                     :on-message (getf (rest response) :on-message)
                     :on-close (getf (rest response) :on-close)
                     :on-error (getf (rest response) :on-error)
                     :on-ping (getf (rest response) :on-ping)
                     :subprotocol subprotocol
                     :max-message-size (or (getf (rest response) :max-message-size)
                                           (* 16 1024 1024))
                     :send-fn (lambda (bytes)
                                (cl-pnet-http3:h3-ws-send-data h3 stream-id bytes))
                     :close-fn (lambda ()
                                 (cl-pnet-http3:h3-ws-close-stream h3 stream-id)))))
        (set-connection-state handle state)
        (cl-pnet-http3:h3-set-stream-ws-callbacks
         h3 stream-id
         (lambda (data) (handle-websocket-data handle state data))
         ;; The client ended the stream without a WebSocket close frame: the
         ;; tunnel is gone, and the application learns of it the way it does
         ;; for an HTTP/1.1 connection that drops.
         (lambda ()
           (unless (ws-state-closed state)
             (setf (ws-state-closed state) t)
             (remove-connection-state handle)
             (when (ws-state-on-close state)
               (ignore-errors (funcall (ws-state-on-close state)
                                       handle 1006 "abnormal closure"))))))
        (let ((headers (list (cons "sec-websocket-accept" accept-key))))
          (when (and subprotocol (stringp subprotocol) (plusp (length subprotocol)))
            (push (cons "sec-websocket-protocol" subprotocol) headers))
          (cl-pnet-http3:h3-send-headers h3 stream-id 101 headers))
        (when (ws-state-on-open state)
          (handler-case (funcall (ws-state-on-open state) handle)
            (error (e)
              (if (ws-state-on-error state)
                  (ignore-errors (funcall (ws-state-on-error state) handle e))
                  nil))))))))

(defun handle-h2c-request* (send-fn send-target conn stream stream-id
                            &optional app peer-connection)
  "Handle completed HTTP/2 request through Clack app using SEND-FN. APP, when
given, is the listener's application and wins over the process-global
*APP*; the default keeps single-listener and the test harness behaving as
they always did.

PEER-CONNECTION is where the peer address comes from when SEND-TARGET is not
the downstream transport: the TLS path sends through a closure and passes NIL
as SEND-TARGET, so it names the connection here. Without either, the request
env keeps the loopback placeholder."
  (let* ((app (or app *app*))
         (peer-source (or peer-connection send-target)))
    (when *debug*
      (format t "H2C-REQUEST: stream-id=~A app=~A~%" stream-id (if app :set :nil))
      (force-output))
    (handler-case
        (when (and app (not (cl-pnet-http2:http2-stream-responded stream)))
          (setf (cl-pnet-http2:http2-stream-responded stream) t)
          (let* ((env (let ((e (build-http2-request
                               stream peer-source)))
                        (setf (getf e :h2-conn) conn
                              (getf e :h2-stream-id) stream-id
                              (getf e :h2-send-fn) send-fn
                              (getf e :connection) send-target)
                        (let ((protocol (second (find ":protocol" (cl-pnet-http2:http2-stream-headers stream)
                                                      :key #'first :test #'string=))))
                          (when protocol
                            (setf (getf e :protocol) protocol)
                            (let ((headers (getf e :headers)))
                              (when (hash-table-p headers)
                                (setf (gethash ":protocol" headers) protocol)))))
                        e))
                 (response (funcall app env)))
            (cond
              ((eq response :async)
               (return-from handle-h2c-request* nil))
              ((and (h2-websocket-request-p stream) (%websocket-accept-response-p response))
               (h2-websocket-upgrade send-fn send-target conn stream stream-id env response)
               (return-from handle-h2c-request* nil))
              ((h2-websocket-request-p stream)
               ;; App refused the WebSocket upgrade: normal HTTP response.
               (let* ((status (first response))
                      (headers (second response))
                      (body (third response))
                      (header-list (append (list (list ":status" (format nil "~A" status)))
                                           (convert-headers-to-hpack headers)))
                      (body-bytes (body-to-bytes body)))
                 (send-h2c-response* send-fn send-target conn stream-id header-list body-bytes)
                 (return-from handle-h2c-request* nil))))
            (let* ((app-trailers (fourth response))
                   (response
                     (multiple-value-list
                      (serve-pathname-range
                       env (first response) (second response) (third response))))
                   (response-gz (if *gzip-enabled* (gzip-response response env) response))
                   (response (if *gunzip-enabled* (gunzip-response response-gz env) response-gz))
                   (response-br (if *brotli-enabled* (brotli-response response env) response))
                   (response (if *brotli-decompress-enabled* (brotli-decompress-response response-br env) response-br))
                   (response (cors-response response env))
                   (status (first response))
                   (headers (second response))
                   ;; RFC 9110 9.3.2: HEAD gets the headers a GET would
                   ;; produce and no body.  The pathname is still handed to
                   ;; SERVE-PATHNAME-RANGE first so Accept-Ranges, 206 and
                   ;; 416 are computed from the file.
                   (body (if (eq (getf env :request-method) :head)
                             nil
                             (third response)))
                   (trailers app-trailers)
                   (push-list (fifth response))
                   (header-list (append (list (list ":status" (format nil "~A" status)))
                                        (convert-headers-to-hpack headers)))
                   (_ (note-response env status headers (third response)))
                   ;; A pathname or writer is not read here: it is streamed.
                   (streaming (and body (streaming-body-p body)))
                   (body-bytes (unless streaming (body-to-bytes body))))
              (when streaming
                (start-h2-streaming-response conn stream-id status headers body
                                             send-fn send-target)
                (return-from handle-h2c-request* nil))
              (when *debug*
                (format t "H2C-REQUEST: status=~A headers=~A body-len=~A~%"
                        status (length header-list) (if body-bytes (length body-bytes) 0))
                (force-output))
              ;; Push Content-Length only when the app didn't set one.
              (when (and body-bytes
                         (not (member "content-length" header-list
                                      :key (lambda (h) (string-downcase (car h)))
                                      :test #'string=)))
                (push (list "content-length" (format nil "~A" (length body-bytes)))
                      header-list))
              ;; Server push
              (when push-list
                (dolist (push-path push-list)
                  (let* ((promised-id (cl-pnet-http2:next-pushed-stream-id conn))
                         (pushed-stream (cl-pnet-http2:create-pushed-stream conn promised-id)))
                    (when pushed-stream
                      (let ((push-headers (list (list ":method" "GET")
                                                (list ":path" push-path)
                                                (list ":scheme" "https")
                                                (list ":authority" (or (second (find ":authority" header-list :key #'first :test #'string=)) "")))))
                        (funcall send-fn send-target
                                 (h2-encode-frame
                                  (h2-encode-push-promise-frame
                                   stream-id promised-id
                                   (cl-http2-codec:hpack-encode-headers
                                    (cl-pnet-http2:http2-connection-hpack-encode-context conn)
                                    (h2-headers-for-encode
                                     (convert-headers-to-hpack push-headers)))))))
                      (let* ((push-env (let ((e (build-http2-request
                                                stream peer-source)))
                                         (setf (getf e :path-info) push-path
                                               (getf e :h2-conn) conn
                                               (getf e :h2-stream-id) promised-id
                                               (getf e :connection) send-target)
                                         e))
                             (push-response (funcall app push-env))
                             (push-status (first push-response))
                             (push-headers (second push-response))
                             (push-body (third push-response))
                             (push-header-list (append (list (list ":status" (format nil "~A" push-status)))
                                                       (convert-headers-to-hpack push-headers)))
                             (push-body-bytes (body-to-bytes push-body)))
                        (send-h2c-response* send-fn send-target conn promised-id push-header-list push-body-bytes))))))
              (send-h2c-response* send-fn send-target conn stream-id header-list body-bytes trailers))))
      (error (err)
        (when *debug*
          (format t "HTTP/2 error in handle-h2c-request: ~A~%TYPE=~A~%" err (type-of err))
          (force-output))
        ;; GOAWAY debug data is visible to the peer.  Do not put a Lisp
        ;; condition there; the real error is already in debug output.
        (ignore-errors (send-h2c-error send-target stream-id "Internal Server Error"))))))

(defun handle-data (connection data)
  "Handle incoming data from connection, or the end of it when DATA is NIL.

A read that returns nothing is the peer closing, and it has to be answered by
closing our side. Left open, the connection's watcher stays started and readable
forever, the event loop spins on it, and every other listener in the process
stops being dispatched - which is a single server that looks fine and a second
one in the same process that never answers anything at all."
  (when (null connection)
    ;; A read that arrives after the connection was closed: the socket is
    ;; gone, so there is nothing to answer and nothing to close.  Closing
    ;; it would be closing nothing.
    (return-from handle-data nil))
  (let ((tunnel (and *any-tunnel*
                     (cl-cht:cht-gethash connection *connection-tunnels*))))
    (when tunnel
      (if (null data)
          (progn (ignore-errors (cl-pnet:close-connection tunnel)) (cl-cht:cht-remhash connection *connection-tunnels*) (cl-pnet:close-connection connection))
          (ignore-errors (cl-pnet:send-data tunnel data)))
      (return-from handle-data nil)))
  (let ((state (get-connection-state connection)))
    ;; WebSocket connection: switch to frame processing immediately.
    (when (ws-state-p state)
      (handle-websocket-data connection state data)
      (return-from handle-data nil))
    (when (null data)
      (when (h2c-state-p state)
        (h2-abort-all-streaming (h2c-state-connection state)))
      (remove-connection-state connection)
      (cl-pnet:close-connection connection)
      (return-from handle-data nil))
    (when *debug*
      (format t "HANDLE-DATA: ~A bytes~%" (length data))
      (force-output))
    (when *debug*
      (format t "HANDLE-DATA: state=~A data-len=~A~%" (if state :h2c :new) (length data))
      (force-output))
    (cond
      ;; HTTP/2 connection
      ((and state (h2c-state-p state))
       (handler-case (append-to-buffer state data)
         (h2c-frame-size-error ()
           ;; The peer is announcing a frame we would refuse, so say so and
           ;; drop the connection rather than keep buffering for it.
           (send-h2c-goaway connection
                             +h2-error-frame-size-error+
                             "frame larger than the advertised maximum")
           (h2-abort-all-streaming (h2c-state-connection state))
           (remove-connection-state connection)
           (cl-pnet:close-connection connection)
           (return-from handle-data nil)))
       (unless (h2c-state-preface-received state)
         (when (h2c-preface-p (h2c-state-buffer state))
           (setf (h2c-state-preface-received state) t)
           (when *debug*
             (format t "H2C: Sending server preface~%")
             (force-output))
           (let ((server-preface
                  (cl-http2-codec:serialize-frame
                   (cl-http2-codec:make-settings-frame
                    (cl-pnet-http2:http2-connection-local-settings
                     (h2c-state-connection state))))))
             (cl-pnet:send-data connection server-preface))
           (compact-buffer state (length +connection-preface-bytes+))))
       (when (h2c-state-preface-received state)
         (process-h2c-frames connection state)))
      ;; First data - detect protocol
      ((not state)
       (if (h2c-preface-p data)
           (let ((new-state (create-h2c-state)))
             (set-connection-state connection new-state)
             (handle-data connection data))
           (handle-http1-request connection data))))))

(defun drop-listener-connections (listener)
  "Close every connection LISTENER owns and forget their state. A stopped
listener serves nothing afterwards: without this its established connections
stay answered by handlers that no longer belong to anyone."
  (let ((owned nil))
    (cl-cht:cht-maphash (lambda (conn owner)
               (when (eq owner listener)
                 (push conn owned)))
             *connection-listeners*)
    (dolist (conn owned)
      (ignore-errors (cl-pnet:close-connection conn))
      (remove-connection-state conn))))

(defun start-server (&key (address "127.0.0.1") (port 9000) app (reuseport nil) (backlog 4096))
  "Start a web server on ADDRESS:PORT and return its listener. Several may
run at once, each answering through APP - or through the global *APP* when
APP is NIL, which is what a caller that never heard of per-listener apps
gets. The return is the handle STOP-SERVER takes.

Signals SERVER-START-ERROR when the port cannot be bound, rather than
returning NIL: a caller that pushed the NIL claimed a port it did not hold
and served nothing."
  (let ((listener nil)
        (failure nil))
    (setf listener
          (cl-pnet:make-tcp-listener
           address port
           :backlog backlog
           :reuseport reuseport
           ;; A failed bind is reported here and returns NIL. Remember the
           ;; errno so the condition can say why instead of only where.
           :on-error (lambda (status) (setf failure status))
           :read-cb (lambda (conn data)
                      ;; The owner on record, defaulting to this listener:
                      ;; a connection read before the registry below ran is
                      ;; still ours, just not found there yet.
                      (unless (cl-cht:cht-gethash conn *connection-listeners*)
                        (setf (cl-cht:cht-gethash conn *connection-listeners*) listener))
                      (let ((*listener-app* app))
                        (handle-data conn data)))))
    (unless listener
      (error 'server-start-error
             :address address :port port
             :detail (listener-failure-detail failure)))
    (bordeaux-threads:with-lock-held (*listeners-lock*)
      (push listener *listeners*)
      (setf (cl-cht:cht-gethash listener *listener-apps*) app
            *listener* listener))
    listener))

(defvar *stop-loop-with-last-listener* t
  "When T, stopping the last listener also stops the event loop: the server
owns the loop. A program that runs the test server on a loop of its own,
next to its other work, sets it to NIL - closing its HTTP listener must not
stop that.")

(defun graceful-stop-server (&optional listener)
  "Stop accepting new connections on LISTENER (or all), but keep existing
connections alive until they close. The event loop stops when no connections
remain. For zero-downtime upgrades with SO_REUSEPORT."
  (setf *shutting-down* t)
  (let ((targets (if listener (list listener) (copy-list *listeners*))))
    (dolist (l targets)
      (when (member l *listeners* :test #'eq)
        (ignore-errors (cl-pnet:close-listener l))
        (setf *listeners* (remove l *listeners* :test #'eq))
        (cl-cht:cht-remhash l *listener-apps*)))
    (setf *listener* (first *listeners*))
    (when (and (null *listeners*) *stop-loop-with-last-listener*)
      ;; Wait for connections to drain, then stop loop
      (bordeaux-threads:make-thread
       (lambda ()
         ;; Both are hash TABLES: testing them for truth is always true, so
         ;; this thread spun at 10Hz forever and EVENT-LOOP-STOP never ran.
         ;; It is the table CONTENTS that must empty.
         (loop while (or (plusp (cl-cht:cht-hash-table-count *connection-states*))
                         (plusp (cl-cht:cht-hash-table-count *connection-tunnels*)))
               do (sleep 0.1))
         (ignore-errors (cl-pnet:event-loop-stop)))
       :name "graceful-drain"))
    (values)))

(defun stop-server (&optional listener)
  "Stop LISTENER, or every plaintext listener when NIL."
  (dolist (l (if listener (list listener) (copy-list *listeners*)))
    (when (member l *listeners* :test #'eq)
      (drop-listener-connections l)
      (ignore-errors (cl-pnet:close-listener l))
      (setf *listeners* (remove l *listeners* :test #'eq))
      (cl-cht:cht-remhash l *listener-apps*)))
  (setf *listener* (first *listeners*))
  (when (null *listeners*)
    (setf *connection-states* (cl-cht:make-cht :test 'eq :size 65536 :mode :auto))
    (setf *connection-listeners* (cl-cht:make-cht :test 'eq :size 65536 :mode :auto))
    (when (and *stop-loop-with-last-listener*
               (null *listeners*) (null *tls-servers*) (null cl-pnet-quic:*quic-server-sockets*))
      (ignore-errors (cl-pnet:event-loop-stop))))
  (values))

;;; ---- adapted from tls-server.lisp ----
;;; HTTPS serving on the generic TLS layer.
;;;
;;; Termination - accept, handshake, records, close - lives in
;;; CL-PNET-TLS-SERVER; this file is only what HTTP does with the plaintext:
;;; per-connection h2/h1 state, frame handling, and answering through the
;;; application. The layer calls back with decrypted bytes and takes :CLOSE;
;;; per-connection HTTP state lives in *TLS-HTTP-STATES* and dies in ON-CLOSE
;;; with the connection.

;;; *TLS-SERVERS* is shared with STOP-SERVER above.

(defvar *tls-listener* nil
  "Most recently started live TLS server. Compat for callers that only ever
start one; multi-listener code keeps its own handle.")

(defvar *tls-server-apps* (make-hash-table :test 'eq #+sbcl :synchronized #+sbcl t)
  "Application per TLS server, by server object. NIL for a server means the
global *APP* answers its connections.")
(defvar *tls-cert-store-servers* (make-hash-table :test 'eq #+sbcl :synchronized #+sbcl t)
  "Certificate store per TLS server started with :CERTIFICATE-STORE, keyed by
server object. Stores are mutable by design, so listeners only need this for
lookup and for deciding which cert provider is in use.")

(defvar *tls-alt-svc* nil
  "Alt-Svc value advertised on HTTP/1.1 responses, or NIL for none. Set to
e.g. \"h3=\\\":44426\\\"\" when a QUIC server answers on that port: browsers
learn HTTP/3 only through Alt-Svc (or DNS HTTPS records), so without this a
browser never attempts QUIC no matter how ready the QUIC side is.")

(defvar *tls-app* nil
  "Dynamic: the application of the TLS server whose callback is running.
Bound fresh on every plaintext callback, the way the plaintext listener
binds *LISTENER-APP* on every read.")

(defstruct tls-http-state
  (server nil)                         ; owning TLS server, for stop-cleanup
  (h2-state nil)                       ; h2c-state when the protocol is h2
  (h1-buffer (make-array 0 :element-type '(unsigned-byte 8)
                         :adjustable t :fill-pointer t)))

(defvar *tls-http-states* (make-hash-table :test 'eq #+sbcl :synchronized #+sbcl t)
  "Per-connection HTTP state, by cl-pnet connection. Created on the first
plaintext of the connection, dropped in on-close with it.")

(defvar *tls-async-servers* (make-hash-table :test 'eq #+sbcl :synchronized #+sbcl t)
  "TLS server per connection for async responses sent via send-response-for-env.")

(defun tls-http-send (server connection bytes &key on-write on-error)
  "Send BYTES to the peer on CONNECTION as a TLS record. ON-WRITE and
ON-ERROR are the socket write's callbacks, for a caller that paces a body."
  (cl-pnet-tls-server:tls-server-send server connection bytes
                                      :on-write on-write
                                      :on-error on-error))

(defun tls-http-plaintext (server connection alpn plain)
  "One record of decrypted application data. Answers :CLOSE when the
connection is done with - one H1 request answered, or an H2 handler asking.
Runs under the owning server's application: the same handlers serve every
TLS listener, and the binding tells them which one this connection came in
on."
  (let ((*tls-app* (gethash server *tls-server-apps*))
        (hstate (or (gethash connection *tls-http-states*)
                    (let ((fresh (make-tls-http-state :server server)))
                      (setf (gethash connection *tls-http-states*) fresh)
                      fresh))))
    (cond ((string= alpn "h2")
           (when (tls-h2-plaintext server connection hstate plain)
             :close))
          (t
           (when (tls-h1-plaintext server connection hstate plain)
             :close)))))

(defun tls-http-closed (server connection reason)
  "The connection is gone: drop its HTTP state with it."
  (declare (ignore server reason))
  (let ((hstate (gethash connection *tls-http-states*)))
    (when (and hstate (tls-http-state-h2-state hstate))
      (h2-abort-all-streaming (h2c-state-connection (tls-http-state-h2-state hstate)))))
  (remhash connection *tls-http-states*)
  (when (boundp '*tls-async-servers*)
    (remhash connection *tls-async-servers*))
  ;; The parser is per-connection state too. TLS/1 one-request connections
  ;; used to parse through the shared NIL key, so workers overwrote each
  ;; other's HTTP/1 parser state and headers came out as INVALID-HEADER-TOKEN.
  (clear-connection-parser connection))

;;; HTTP/2 over TLS

(defun tls-h2-plaintext (server connection hstate plain)
  "Frames out of one record. Returns T when the connection is done."
  (let ((state (or (tls-http-state-h2-state hstate)
                   (setf (tls-http-state-h2-state hstate) (create-h2c-state)))))
    (handler-case (append-to-buffer state plain)
      (h2c-frame-size-error ()
        ;; Same refusal as the plaintext path: the frame is one we would
        ;; reject, so there is nothing to gain from holding more of it.
        ;; Encrypted, like every other answer on this connection: a plaintext
        ;; GOAWAY here is bytes the peer discards.
        (send-h2c-goaway* (tls-h2-send server connection) nil
                          +h2-error-frame-size-error+
                          "frame larger than the advertised maximum")
        (return-from tls-h2-plaintext :close)))
    (unless (h2c-state-preface-received state)
      (when (h2c-preface-p (h2c-state-buffer state))
        (setf (h2c-state-preface-received state) t)
        (tls-http-send server connection
                       (cl-http2-codec:serialize-frame
                        (cl-http2-codec:make-settings-frame
                         (cl-pnet-http2:http2-connection-local-settings
                          (h2c-state-connection state)))))
        (compact-buffer state (length +connection-preface-bytes+))))
    (if (h2c-state-preface-received state)
        (tls-h2-frames server connection state)
        (values))))

(defun tls-h2-frames (server connection state)
  "Take frames off the front of the buffer while there are whole ones there.
A client puts its preface, its settings and a whole request in one record, so
stopping after one frame would leave the request waiting for a record that is
not coming. A frame that is only part way through stays for the next one."
  (let ((conn (h2c-state-connection state)))
    (block frames
      (loop
        ;; The same refusal as the plaintext path, asked of the 9-byte header so
        ;; it does not wait for a payload we are not going to accept.
        (let ((peek-len (h2-peek-frame-length (h2c-state-buffer state) 0)))
          (when (and peek-len (> peek-len *h2c-max-frame-size*))
            (send-h2c-goaway* (tls-h2-send server connection) nil
                              +h2-error-frame-size-error+
                              "frame larger than the advertised maximum")
            (return-from frames t)))
        (multiple-value-bind (frame consumed)
            (h2-try-decode-frame (h2c-state-buffer state) 0)
          (when (null frame)
            (return-from frames nil))
          (tls-h2-frame server connection conn frame)
          (compact-buffer state consumed)
          (when (eq (tls-http-state-h2-state
                     (gethash connection *tls-http-states*))
                    'done)
            (return-from frames t)))))))

(defun tls-h2-send (server connection)
  "A sender taking (target bytes) that encrypts through the TLS connection.
TARGET is ignored: the plaintext path's senders take a cl-pnet connection
there, and the TLS path always answers on this one. ON-WRITE and ON-ERROR
are accepted for a streamed body's pacing and passed to the socket write."
  (lambda (target bytes &key on-write on-error)
    (declare (ignore target))
    (tls-http-send server connection bytes
                   :on-write on-write :on-error on-error)))

(defun tls-h2-frame (server connection conn frame)
  "One HTTP/2 frame, handled the way the plaintext server handles it, with the
send going through TLS."
  (let ((stream-id (h2-frame-stream-id frame)))
    (case (h2-frame-type frame)
      (#x04 (let ((response (handle-h2c-settings conn frame)))
              (when response
                (tls-http-send server connection response))))
      (#x01 (tls-h2-headers server connection conn frame stream-id))
      (#x09 (tls-h2-continuation server connection conn frame stream-id))
      (#x00 (let ((stream (cl-pnet-http2:get-stream conn stream-id)))
              (if (and stream (cl-pnet-http2:http2-stream-ws-state stream))
                  (handle-h2c-ws-data connection conn frame stream-id)
                  ;; TLS-H2-DATA returns the WINDOW_UPDATE frames crediting
                  ;; the request body just consumed; they have to go out over
                  ;; the TLS connection like every other response frame.
                  (let ((response
                          (tls-h2-data server connection conn frame stream-id)))
                    (when response
                      (tls-http-send server connection response))))))
      (#x08 (let ((resume (handle-h2c-window-update conn frame)))
               (when resume
                 (tls-http-send server connection resume))))
      (#x06 (let ((response (handle-h2c-ping conn frame)))
              (when response
                (tls-http-send server connection response))))
      (#x03 (h2-abort-streaming conn stream-id)
            (cl-pnet-http2:close-stream conn stream-id))
      (#x07 nil)
      (#x02 nil)
      (otherwise nil))))

(defun tls-h2-finish-headers (server connection conn stream stream-id)
  "A header block just completed on STREAM: decode it, and answer when the
peer has finished sending. An Extended CONNECT (RFC 8441 WebSocket) is
answered as soon as its fields are decoded, because its stream stays open for
the tunnelled protocol and never reaches END_STREAM. Shared by HEADERS and
CONTINUATION, which only differ in how the block gets here."
  (h2-decode-header-block conn stream)
  (when (or (cl-pnet-http2:http2-stream-end-stream-received stream)
            (h2-websocket-request-p stream))
    (handle-h2c-request* (tls-h2-send server connection)
                         nil conn stream stream-id *tls-app* connection)))

(defun tls-h2-refuse-stream (server connection stream-id error-code message)
  "Refuse STREAM-ID with an RST_STREAM the peer can read: encrypted, because
a plaintext refusal on a TLS connection is bytes the peer discards."
  (send-h2c-rst-stream* (tls-h2-send server connection)
                        nil stream-id error-code message))

(defun tls-h2-headers (server connection conn frame stream-id)
  "A HEADERS frame: open the stream and buffer the header block, which may
continue across CONTINUATION frames. The request is answered when the block
is complete and the peer has said it has finished sending."
  (let* ((h2 (cl-pnet-http2:get-stream conn stream-id))
         (stream (or h2 (cl-pnet-http2:create-stream conn stream-id))))
    (unless stream
      ;; Past MAX_CONCURRENT_STREAMS, which is in the SETTINGS we sent: refuse
      ;; the stream and keep the connection for the ones that were allowed.
      (tls-h2-refuse-stream server connection stream-id
                            +h2-error-refused-stream+
                            "too many concurrent streams")
      (return-from tls-h2-headers nil))
    (unless (h2-accumulate-header-block
             stream (cl-http2-codec:headers-fragment frame))
      (tls-h2-refuse-stream server connection stream-id
                            +h2-error-compression-error+
                            "header block over the limit")
      (cl-pnet-http2:close-stream conn stream-id)
      (return-from tls-h2-headers nil))
    (when (h2-end-stream-flag-p frame)
      (cl-pnet-http2:stream-receive-end-stream stream))
    (when (h2-end-headers-flag-p frame)
      (tls-h2-finish-headers server connection conn stream stream-id))))

(defun tls-h2-continuation (server connection conn frame stream-id)
  "A CONTINUATION frame: a further fragment of an open header block. One with
no open block answers to nothing, so it is ignored rather than decoded."
  (let ((stream (cl-pnet-http2:get-stream conn stream-id)))
    (when (and stream (cl-pnet-http2:http2-stream-header-block stream))
      (unless (h2-accumulate-header-block
               stream (h2-frame-payload frame))
        (tls-h2-refuse-stream server connection stream-id
                              +h2-error-compression-error+
                              "header block over the limit")
        (cl-pnet-http2:close-stream conn stream-id)
        (return-from tls-h2-continuation nil))
      (when (h2-end-stream-flag-p frame)
        (cl-pnet-http2:stream-receive-end-stream stream))
      (when (h2-end-headers-flag-p frame)
        (tls-h2-finish-headers server connection conn stream stream-id)))))

(defun tls-h2-data (server connection conn frame stream-id)
  "A DATA frame, which may be a piece of a body - or an empty one carrying
END_STREAM, which is how a request with no further body says it is finished.
The request is answered when the peer has finished it."
  (let ((stream (cl-pnet-http2:get-stream conn stream-id)))
    (when stream
      (let ((data (h2-frame-payload frame)))
        (unless (zerop (length data))
          (unless (cl-pnet-http2:append-stream-body stream data *h2-max-stream-body*)
            ;; Same body ceiling as the plaintext path: one stream error, and
            ;; the bytes are not credited back as window.
            (tls-h2-refuse-stream server connection stream-id
                                  +h2-error-enhance-your-calm+
                                  "request body over the limit")
            (cl-pnet-http2:close-stream conn stream-id)
            (return-from tls-h2-data nil))
          (cl-pnet-http2:consume-local-window conn stream-id (length data)))
        ;; Credit the request body before answering.  A stream WINDOW_UPDATE
        ;; sent after the response's END_STREAM makes curl/Chrome treat the
        ;; stream as closed uncleanly.
        (let ((credit (h2-request-window-credit conn stream-id (length data))))
          (when credit
            (tls-http-send server connection credit)))
        (when (h2-end-stream-flag-p frame)
          (cl-pnet-http2:stream-receive-end-stream stream))
        (when (cl-pnet-http2:http2-stream-end-stream-received stream)
          (handle-h2c-request* (tls-h2-send server connection)
                               nil conn stream stream-id *tls-app* connection))
        nil))))

(defun tls-append! (buf data)
  "Append DATA to BUF, which is a fill-pointer vector the stream owns.
Returns the buffer, which ADJUST-ARRAY may replace when BUF is not adjustable."
  (let* ((at (length buf))
         (n (length data))
         (new (+ at n))
         (buf (adjust-array buf new :fill-pointer new)))
    (replace buf data :start1 at)
    buf))

;;; HTTP/1.x over TLS
;;
;; The connection is kept: the head is bounded, the body is measured by
;; Content-Length or by chunked transfer coding, and everything one request
;; occupied is dropped from the buffer before the next one is looked for.
;; One request per connection meant a fresh handshake for every request, and
;; the handshake is nearly all of what an HTTPS request costs.

(defvar +crlf-crlf-bytes+ #(13 10 13 10)
  "The end of an HTTP/1 header block: RFC 9112 3. Octets rather than characters,
because the request is a byte vector and SEARCH compares elements, and a
character is never equal to the octet that encodes it.")

(defvar +crlf-bytes+ #(13 10)
  "One line break, as octets, for the same reason.")

(defconstant +tls-h1-max-head+ 8192
  "Octets of request head allowed before the connection is refused with 431.
The head is searched for its end only within this many octets, so a peer that
never sends one would otherwise grow the buffer without bound.")

(defconstant +tls-h1-max-request+ (* 64 1024 1024)
  "Octets of one request - head plus announced body - that a peer may push
before the connection is refused with 413. A body still arriving is waited
for; one that cannot arrive is not.")

(defun %h1-crlf-at (buf start end)
  "Index of the CR that ends the line beginning at START within BUF[START,END),
or NIL when the line has not arrived."
  (loop for i from start below (1- end)
        when (and (= (aref buf i) 13) (= (aref buf (1+ i)) 10))
          return i))

(defun %h1-down (byte)
  "BYTE as its ASCII lower case, for a case-insensitive field name."
  (if (and (>= byte 65) (<= byte 90)) (+ byte 32) byte))

(defun %h1-name= (buf start end name)
  "True when BUF[START,END) spells NAME, ASCII case-insensitively."
  (let ((n (- end start)))
    (and (= n (length name))
         (loop for i below n
               always (= (%h1-down (aref buf (+ start i)))
                         (%h1-down (char-code (char name i))))))))

(defun %h1-header-field (buf stop name)
  "The value of header NAME in the head whose last line ends at STOP, as
(VALUES START END) into BUF, or (VALUES NIL NIL) when the header is not
there. Reads octets, so a request head costs no string per lookup. STOP is
past that line's CRLF: the last header's line break is the one that begins
the blank line, so stopping at its CR would never let the loop reach it."
  (let ((pos 0))
    (loop
      (let ((nl (%h1-crlf-at buf pos stop)))
        (unless nl (return (values nil nil)))
        (let ((colon (loop for i from pos below nl
                           when (= (aref buf i) 58) return i)))
          (when (and colon (%h1-name= buf pos colon name))
            ;; Trim the optional whitespace either side of the value: RFC 9110
            ;; 5.5 puts it there and Content-Length must not read it as digits.
            (let* ((from (1+ colon))
                   (start (or (loop for i from from below nl
                                    unless (= (aref buf i) 32)
                                      unless (= (aref buf i) 9) return i)
                              nl))
                   (end (or (loop for i downfrom (1- nl) above (1- start)
                                  unless (= (aref buf i) 32)
                                    unless (= (aref buf i) 9) return (1+ i))
                            start)))
              (return (values start end))))
          (setf pos (+ nl 2)))))))

(defun %h1-decimal (buf start end)
  "The number BUF[START,END) spells in decimal, or NIL when they are not all
digits - a Content-Length that is not a number is not a length."
  (when (< start end)
    (let ((value 0))
      (loop for i from start below end
            for byte = (aref buf i)
            do (if (and (>= byte 48) (<= byte 57))
                   (setf value (+ (* value 10) (- byte 48)))
                   (return-from %h1-decimal nil)))
      value)))

(defun %h1-hex (buf start end)
  "The number BUF[START,END) spells in hexadecimal, or NIL."
  (when (< start end)
    (let ((value 0))
      (loop for i from start below end
            for byte = (aref buf i)
            for digit = (cond ((and (>= byte 48) (<= byte 57)) (- byte 48))
                              ((and (>= byte 97) (<= byte 102)) (+ (- byte 97) 10))
                              ((and (>= byte 65) (<= byte 70)) (+ (- byte 65) 10))
                              (t (return-from %h1-hex nil)))
            do (setf value (+ (* value 16) digit)))
      value)))

(defun tls-h1-chunked-end (buf start)
  "Index just past the last-chunk and the trailer terminator beginning at
START, or NIL while they are still arriving."
  (let ((end (length buf))
        (pos start))
    (loop
      (let ((nl (%h1-crlf-at buf pos end)))
        (unless nl (return nil))
        ;; The size runs to the first character that cannot be a hex digit:
        ;; the extension's ";" or the line's end - NL when the whole line is
        ;; digits, which is the common case and used to read as no size at all.
        (let* ((size-end (or (loop for i from pos below nl
                                   for byte = (aref buf i)
                                   unless (or (and (>= byte 48) (<= byte 57))
                                              (and (>= byte 97) (<= byte 102))
                                              (and (>= byte 65) (<= byte 70)))
                                     return i)
                             nl))
               (size (%h1-hex buf pos size-end)))
          (unless size (return nil))
          (setf pos (+ nl 2))
          (if (zerop size)
              ;; Last chunk: no trailers, or trailers closed by an empty line.
              (return
                (if (and (<= (+ pos 2) end)
                         (= (aref buf pos) 13) (= (aref buf (1+ pos)) 10))
                    (+ pos 2)
                    (let ((term (search +crlf-crlf-bytes+ buf
                                        :start2 pos :end2 end)))
                      (and term (+ term 4)))))
              (let ((after (+ pos size)))
                (unless (and (<= (+ after 2) end)
                             (= (aref buf after) 13)
                             (= (aref buf (1+ after)) 10))
                  (return nil))
                (setf pos (+ after 2)))))))))

(defun tls-h1-request-end (buf)
  "Index just past the first complete request in BUF, or (VALUES NIL WHY).
WHY is :HEAD when the head runs past +TLS-H1-MAX-HEAD+, :BAD when the framing
says something this listener will not follow, and NIL while more of the
request is still arriving."
  (let* ((end (length buf))
         (limit (min end (1+ +tls-h1-max-head+)))
         (head (search +crlf-crlf-bytes+ buf :end2 limit)))
    (cond
      ((null head)
       (if (> end +tls-h1-max-head+) (values nil :head) (values nil nil)))
      (t
       (let ((head-end (+ head 4))
             ;; Past the last line's own CRLF; see %H1-HEADER-FIELD.
             (stop (+ head 2)))
         (multiple-value-bind (length-start length-end)
             (%h1-header-field buf stop "content-length")
           (multiple-value-bind (coding-start coding-end)
               (%h1-header-field buf stop "transfer-encoding")
             (cond
               ((and length-start coding-start)
                ;; Both framings on one request is how a proxy and an origin
                ;; are made to disagree about where the request ends.
                (values nil :bad))
               (length-start
                (let ((body (%h1-decimal buf length-start length-end)))
                  (cond ((null body) (values nil :bad))
                        ((<= (+ head-end body) end) (values (+ head-end body) nil))
                        (t (values nil nil)))))
               (coding-start
                ;; Requests are chunked or they are not understood: a transfer
                ;; coding this listener cannot follow would leave its octets in
                ;; the buffer to be read as the next request's head.
                (if (%h1-name= buf coding-start coding-end "chunked")
                    (let ((chunked (tls-h1-chunked-end buf head-end)))
                      (if chunked (values chunked nil) (values nil nil)))
                    (values nil :bad)))
               (t (values head-end nil))))))))))

(defun %h1-consume (buf n)
  "Drop the first N octets of BUF and keep the rest for the next request.
The copy runs forwards, so the octets not yet read are never overwritten."
  (let ((left (- (length buf) n)))
    (when (plusp left)
      (replace buf buf :start1 0 :start2 n))
    (setf (fill-pointer buf) left)))

(defun tls-h1-refuse (server connection status)
  "Answer STATUS and end the connection: the request is one this listener
cannot frame, so there is nothing to keep the connection for."
  (tls-http-send server connection
                 (build-http1-response status nil nil :close t)))

(defun tls-h1-keep-alive-p (request)
  "Whether REQUEST's connection answers another request. The same rule as the
plaintext listener: 1.1 keeps unless the peer said close, 1.0 closes unless
the peer said keep-alive."
  (and (= 1 (http-request-major-version request))
       (let ((conn-hdr (get-header
                        (http-request-headers request)
                        "connection")))
         (if (= 1 (http-request-minor-version request))
             ;; The value can hold several tokens, so this searches rather
             ;; than comparing the whole value.
             (not (and (stringp conn-hdr)
                       (search "close" conn-hdr :test #'char-equal)))
             (and (stringp conn-hdr)
                  (search "keep-alive" conn-hdr :test #'char-equal)
                  t)))))

(defun tls-h1-plaintext (server connection hstate plain)
  "Answer every complete HTTP/1 request PLAIN brought, in order, and hold the
connection for the next one unless something ends it. Returns :CLOSE when the
connection is finished and NIL while it stays open. After a successful
WebSocket upgrade, subsequent plaintext is processed as WebSocket frames."
  (let ((ws-state (get-connection-state connection)))
    (when (ws-state-p ws-state)
      (handle-websocket-data connection ws-state plain)
      (return-from tls-h1-plaintext (if (ws-state-closed ws-state) :close nil))))
  (setf (tls-http-state-h1-buffer hstate)
        (tls-append! (tls-http-state-h1-buffer hstate) plain))
  (let ((buf (tls-http-state-h1-buffer hstate)))
    (loop
      (multiple-value-bind (request-end why)
          (tls-h1-request-end buf)
        (cond
          (request-end
           ;; Exactly one request: the parser resets itself once the message is
           ;; complete, so the octets after it belong to the next parse and must
           ;; not be handed to this one.
           (let ((request (subseq buf 0 request-end)))
             (%h1-consume buf request-end)
             (let ((result (handle-tls-h1-request server connection request)))
               (cond
                 ((eq result :close) (return :close))
                 ;; A streamed body is still going out: leave the rest of the
                 ;; buffer for a later turn rather than starting the next
                 ;; response over it.
                 ((eq result :streaming) (return nil))
                 ((eq result :websocket)
                  ;; Any leftover bytes in h1 buffer after upgrade belong to WS.
                  (let ((ws-state (get-connection-state connection)))
                    (when (and (ws-state-p ws-state) (plusp (length buf)))
                      (let ((leftover (subseq buf 0 (length buf))))
                        (setf (fill-pointer buf) 0)
                        (handle-websocket-data connection ws-state leftover)
                        (when (ws-state-closed ws-state) (return :close)))))
                  (return nil))))))
          ((eq why :head)
           (tls-h1-refuse server connection 431)
           (return :close))
          ((eq why :bad)
           (tls-h1-refuse server connection 400)
           (return :close))
          ((> (length buf) +tls-h1-max-request+)
           (tls-h1-refuse server connection 413)
           (return :close))
          (t (return nil)))))))

(defun handle-tls-h1-request (server connection request-data)
  "Run the request through the application and encrypt the response. Returns
:KEEP when the connection can answer another HTTP/1 request, :CLOSE when it
cannot, or :WEBSOCKET when upgraded to WebSocket."
  (let ((request
          (handler-case (try-parse-request connection request-data)
            ;; A request the parser cannot read ends this connection, not the
            ;; event loop: parsing runs on the loop thread, and the state it
            ;; left behind must not be handed the next request either.
            (error (e)
              (when *debug*
                (format t "TLS h1 parse error: ~A~%" e)
                (force-output))
              (clear-connection-parser connection)
              nil))))
    (unless request
      ;; The head was complete and the body measured, so a parser that never
      ;; finished is a framing mistake rather than a peer still sending.
      (when *debug*
        (format t "TLS h1: request did not parse to completion~%")
        (force-output))
      (return-from handle-tls-h1-request :close))
    (let ((app (or *tls-app* *app*)))
      (unless app
        (return-from handle-tls-h1-request :close))
      (handler-case
          (let* ((env (build-request-env request connection
                                                  :default-port 443))
                 (_ (setf (getf env :scheme) :https))
                 (upgrade-hdr (env-header env "upgrade"))
                 ;; A proxy or other tunnel may forward a WebSocket
                 ;; handshake without the version field; only a request
                 ;; that actually claims a version is ours to validate.
                 (ws-version-hdr (env-header env "sec-websocket-version"))
                 (ws-attempt (and (stringp upgrade-hdr)
                                  (string-equal upgrade-hdr "websocket")
                                  (stringp ws-version-hdr))))
            (if ws-attempt
                (let ((version (env-header env "sec-websocket-version"))
                      (key (env-header env "sec-websocket-key"))
                      (conn-hdr (env-header env "connection"))
                      (method (getf env :request-method))
                      (proto (getf env :server-protocol)))
                  (cond
                    ((not (and (eq method :get)
                               (eq proto :http/1.1)
                               (%header-token-present-p conn-hdr "Upgrade")))
                     (tls-http-send server connection
                                    (websocket-handshake-error-response 400 :reason "Bad Request"))
                     :close)
                    ((not (and (stringp version) (string= version "13")))
                     (tls-http-send server connection
                                    (websocket-handshake-error-response
                                     426 :reason "Upgrade Required"
                                     :headers (list (cons "Sec-WebSocket-Version" "13"))))
                     :close)
                    ((not (websocket-valid-key-p key))
                     (tls-http-send server connection
                                    (websocket-handshake-error-response 400 :reason "Bad Request"))
                     :close)
                    (t
                     (let ((response (progn
                                       (setf (gethash connection *tls-async-servers*) server)
                                       (funcall app env))))
                       (cond
                         ((%websocket-accept-response-p response)
                          (if (perform-websocket-upgrade connection env response
                                                         :send-fn (lambda (bytes) (tls-http-send server connection bytes))
                                                         :close-fn (lambda () nil)
                                                         :tls-server server)
                              :websocket
                              :close))
                         ((eq response :async) :keep)
                         ((and (consp response) (integerp (first response)))
                          (let* ((pairs (header-pairs (second response)))
                                 (headers (if (get-header pairs "connection")
                                              pairs
                                              (cons (cons "Connection" "close") pairs)))
                                 (body (body-to-bytes (third response)))
                                 (bytes (build-http1-response (first response) headers body
                                                              :close t
                                                              :major-version (http-request-major-version request)
                                                              :minor-version (http-request-minor-version request))))
                            (tls-http-send server connection bytes)
                            :close))
                         (t
                          (tls-http-send server connection
                                         (websocket-handshake-error-response 403 :reason "Forbidden"))
                          :close))))))
                (let ((response (progn
                                  (setf (gethash connection *tls-async-servers*) server)
                                  (funcall app env))))
                  (cond
                    ((eq response :async)
                     :keep)
                    ((%websocket-accept-response-p response)
                     ;; Only valid for upgrade requests.
                     :close)
                    ((not (listp response))
                     :close)
                    (t
                     ;; HEADER-PAIRS first: an application answers with a plist, and
                     ;; consing a Connection pair onto a plist makes a list whose
                     ;; elements are half names and half values, which the normalizer
                     ;; then reads as pairs and crashes on.
                     (let* ((response
                              (multiple-value-list
                               (serve-pathname-range
                                env (first response) (second response) (third response))))
                            (pairs (header-pairs (second response)))
                            (pairs (if *tls-alt-svc*
                                       (append pairs (list (cons "Alt-Svc" *tls-alt-svc*)))
                                       pairs))
                            (minor (http-request-minor-version request))
                            (app-connection (get-header pairs "connection"))
                            ;; An application that said close wins over the version's
                            ;; default, or the peer would be told to keep reading a
                            ;; connection we are about to drop.
                            (keep-alive-p
                              (and (tls-h1-keep-alive-p request)
                                   (not (and (stringp app-connection)
                                             (search "close" app-connection
                                                     :test #'char-equal)))))
                            (pairs (if (and keep-alive-p
                                            (= 0 minor)
                                            (null app-connection))
                                       (cons (cons "connection" "keep-alive") pairs)
                                       pairs))
                            ;; RFC 9110 9.3.2: a HEAD request gets the headers the GET
                            ;; would have produced and no body at all.
                            (body (if (eq (getf env :request-method) :head)
                                      nil
                                      (third response))))
                       (note-response env (first response) pairs
                                              (third response))
                       (if (and body (streaming-body-p body))
                           ;; A pathname or a writer: the head goes out now and
                           ;; the body follows piece by piece. The caller must
                           ;; not read the next pipelined request over it.
                           (progn
                             (tls-h1-send-stream
                              server connection (first response) pairs
                              (ensure-body-source body)
                              (not keep-alive-p)
                              (http-request-major-version request)
                              minor)
                             :streaming)
                           (let ((bytes (build-http1-response
                                         (first response) pairs (body-to-bytes body)
                                         :close (not keep-alive-p)
                                         :head (eq (getf env :request-method) :head)
                                         :major-version
                                         (http-request-major-version request)
                                         :minor-version minor)))
                             (tls-http-send server connection bytes)
                             (if keep-alive-p :keep :close)))))))))
        (error (e)
          (when *debug*
            (format t "TLS h1 error: ~A~%" e)
            #+sbcl (ignore-errors (dolist (f (sb-debug:backtrace 25)) (format t "  ~A~%" f)))
            (force-output))
          :close)))))

(defun tls-h1-stream-head (status pairs source close major-version minor-version)
  "The head for a streamed TLS HTTP/1 response, and whether its body is
chunked. The length comes from SOURCE when it knows it; a writer does not,
so HTTP/1.1 gets the chunked coding and HTTP/1.0 closes to end the body."
  (let* ((length (body-source-length source))
         (chunked (and (null length)
                       (= major-version 1) (= minor-version 1)))
         (pairs (ensure-date-header-pairs pairs status))
         (pairs (cond ((and length
                            (not (assoc "content-length" pairs :test #'string=)))
                       (append pairs
                               (list (cons "content-length"
                                           (princ-to-string length)))))
                      (chunked
                       (append pairs (list (cons "transfer-encoding" "chunked"))))
                      (t pairs)))
         (pairs (if close
                    (remove "connection" pairs :test #'string= :key #'car)
                    pairs)))
    (values (header-block status pairs close
                                          major-version minor-version)
            chunked)))

(defun tls-h1-send-stream (server connection status pairs source close
                           major-version minor-version)
  "Send SOURCE (a body-source) over TLS HTTP/1 in pieces. The head goes out
first, then one piece per write, and CLOSE drops the connection from the last
write's callback rather than cutting the body off after 64 KiB."
  (multiple-value-bind (head chunked)
      (tls-h1-stream-head status pairs source close major-version minor-version)
    (tls-http-send server connection head)
    (send-body-source
     (lambda (octets &key on-write on-error last)
       (declare (ignore last))
       (cl-pnet-tls-server:tls-server-send server connection octets
                                           :on-write on-write
                                           :on-error on-error))
     source
     :chunked chunked
     :on-done (lambda ()
                (when close
                  (cl-pnet-tls-server:tls-server-drop-connection
                   server connection "response sent"))))
    t))

(defun build-http1-response (status headers body-bytes &key close head
                                                              (major-version 1)
                                                              (minor-version 1))
  "Build HTTP/1.x response bytes. Defaults Content-Length for a known-length
body when the application did not set one, so a kept-open connection frames
its body: no length, no chunked and no close leaves the body unframed, and a
peer waiting for the next response would read the body as its start.  An
absent body still needs Content-Length: 0 for a kept-open non-HEAD response,
except for 1xx, 204 and 304 which carry no body by definition."
  (let* ((headers (header-pairs headers))
         ;; RFC 9110 6.6.1: the status decides whether Date is owed, and an
         ;; application-set Date is the application's, not ours to double.
         (headers (ensure-date-header-pairs headers status))
         ;; HEADER-PAIRS has already lowercased the names, so this is one
         ;; string comparison rather than a downcase per header.
         ;; ASSOC without :KEY is this codebase's alist idiom: SBCL already
         ;; compares against the car of each pair, and passing :KEY #'CAR on
         ;; top of that applies it twice.
         (headers (cond
                    ((or (assoc "content-length" headers :test #'string=)
                         (assoc "transfer-encoding" headers :test #'string=))
                     headers)
                    (body-bytes
                     (nconc headers
                            (list (cons "content-length"
                                        (princ-to-string (length body-bytes))))))
                    ((and (not head)
                          (not (and (integerp status)
                                    (or (< status 200)
                                        (= status 204)
                                        (= status 304)))))
                     (nconc headers (list (cons "content-length" "0"))))
                    (t headers)))
         ;; The application's own Connection header is not the answer: the
         ;; framing of this response is the caller's decision, and two of
         ;; them on the wire is a peer picking whichever it likes.
         (headers (if close
                      (remove "connection" headers :test #'string= :key #'car)
                      headers))
         ;; One pass over the status line, the headers and the blank line:
 ;; appending a fresh format per header was quadratic in the header
         ;; count and cost three times the bytes of the single-string form.
         (head (header-block status headers close
                                               major-version minor-version)))
    ;; HEADER-BLOCK answers with the octets the record needs: the string it
    ;; used to build had to be encoded again before it could be sent.
    (if body-bytes
        (cl-pnet:concat-octets head body-bytes)
        head)))

;;; Starting and stopping

(defun drop-tls-server-states (server)
  "Forget the HTTP state of SERVER's connections. The TLS layer already
dropped the connections themselves; without this their half-parsed buffers
linger keyed by dead connection objects."
  (let ((dead nil))
    (maphash (lambda (conn hstate)
               (when (eq (tls-http-state-server hstate) server)
                 (push conn dead)))
             *tls-http-states*)
    (dolist (conn dead)
      (remhash conn *tls-http-states*))))

(defun start-tls-server (&key (address "127.0.0.1") (port 8443)
                              cert-path key-path
                              certificate-store
                              certificate-store-selector
                              domain domains
                              (alpn '("h2" "http/1.1"))
                              ocsp-response
                              (verify-mode :none)
                              client-ca
                              (max-early-data *tls-max-early-data*)
                              app
                              (reuseport nil)
                              (backlog 4096))
  "Start a TLS server on ADDRESS:PORT and return it. Several may run at once,
each answering through APP - or through the global *APP* when APP is NIL.
Termination is the generic layer; what the plaintext means is this file,
through the callbacks below. The return is the handle STOP-TLS-SERVER takes.

Signals SERVER-START-ERROR when the port cannot be bound.

CERT-PATH and KEY-PATH remain the simple case. Passing CERTIFICATE-STORE
makes its material lookupable and replaceable at any time afterwards, so a
renewal replaces the next handshake's certificate without a listener
restart. Its hostnames are discovered from DOMAIN or DOMAINS.

CERTIFICATE-STORE-SELECTOR is a function of (SERVER SERVER-NAME) returning
the store that owns the name.  It lets several names share one listening
port under SO_REUSEPORT while each keeps its own certificate store."
  (let* ((all-domains (remove nil
                              (append (if domain (list domain) '())
                                      (if (atom domains)
                                          (list domains)
                                          domains))))
         (provider (when certificate-store
                     (lambda (server)
                       (declare (ignore server))
                       (certificate-store-material certificate-store))))
         ;; A listener on a shared port can receive a connection for any of
         ;; the names it serves.  The selector answers with the store that
         ;; owns the client's SNI name; the listener's own store stays the
         ;; default, so a name that resolves to it needs no file read.
         (servername-provider
           (when certificate-store-selector
             (lambda (server name)
               (let ((store (funcall certificate-store-selector server name)))
                 (when (and store (not (eq store certificate-store)))
                   (certificate-store-material store))))))
         (server (cl-pnet-tls-server:make-tls-server
                  :address address :port port
                  :cert-path (and (null certificate-store) cert-path)
                  :key-path (and (null certificate-store) key-path)
                  :ocsp-response (cond
                                   ((null ocsp-response) nil)
                                   ((stringp ocsp-response)
                                    (let ((data (with-open-file (in ocsp-response :element-type '(unsigned-byte 8))
                   (let ((buf (make-array (file-length in) :element-type '(unsigned-byte 8))))
                     (read-sequence buf in)
                     buf))))
              data))
                                   (t ocsp-response))
                  :certificate-provider provider
                  :servername-provider servername-provider
                  :verify-mode verify-mode
                  :client-ca client-ca
                  :max-early-data max-early-data
                  :alpn alpn
                  :reuseport reuseport
                  :backlog backlog
                  :debug *debug*
                  :on-data #'tls-http-plaintext
                  :on-close #'tls-http-closed)))
    ;; MAKE-TLS-SERVER returns a server even when its listener could not be
    ;; created; the slot is left NIL. Registering that would claim a port this
    ;; process does not hold, and RUN-TLS would then block on a loop with
    ;; nothing to answer.
    (unless (cl-pnet-tls-server::tls-server-listener server)
      (error 'server-start-error
             :address address :port port
             :detail "the TLS listener could not be created"))
    (when certificate-store
      (certificate-store-register-domains certificate-store all-domains)
      (when (and cert-path key-path)
        (certificate-store-update certificate-store
                                           :cert-path cert-path
                                           :key-path key-path
                                           :domains all-domains
                                           :append-domains t))
      (setf (gethash server *tls-cert-store-servers*) certificate-store))
    (bordeaux-threads:with-lock-held (*listeners-lock*)
      (push server *tls-servers*)
      (setf (gethash server *tls-server-apps*) app
            *tls-listener* server))
    (when *debug*
      (format t "TLS server listening on ~A:~A~%" address port)
      (force-output))
    server))


(defun graceful-stop-tls-server (&optional server)
  "Stop accepting new TLS connections on SERVER (or all), but keep existing
connections alive until they close."
  (setf *shutting-down* t)
  (let ((targets (if server (list server) (copy-list *tls-servers*))))
    (dolist (s targets)
      (when (member s *tls-servers* :test #'eq)
        (ignore-errors (cl-pnet-tls-server:close-tls-server s))
        (setf *tls-servers* (remove s *tls-servers* :test #'eq))
        (remhash s *tls-server-apps*)))
    (setf *tls-listener* (first *tls-servers*))
    (when (null *tls-servers*)
      (bordeaux-threads:make-thread
       (lambda ()
         (loop while *tls-http-states*
               do (sleep 0.1))
         (ignore-errors (cl-pnet:event-loop-stop)))
       :name "graceful-tls-drain"))
    (values)))

(defun stop-tls-server (&optional server)
  "Stop SERVER, or every TLS server when NIL. Stopping drops the server's
connections and forgets its application; the event loop keeps running for
whatever else lives on it, and only STOP-SERVER halts that."
  (dolist (s (if server (list server) (copy-list *tls-servers*)))
    (when (member s *tls-servers* :test #'eq)
      (ignore-errors (cl-pnet-tls-server:close-tls-server s))
      (drop-tls-server-states s)
      (setf *tls-servers* (remove s *tls-servers* :test #'eq))
      (remhash s *tls-server-apps*)))
  (setf *tls-listener* (first *tls-servers*))
  (when (null *tls-servers*)
    (clrhash *tls-http-states*)
    (when (and (null *listeners*) (null *tls-servers*) (null cl-pnet-quic:*quic-server-sockets*))
      (ignore-errors (cl-pnet:event-loop-stop))))
  (values))

(defun fetch-ocsp-response (cert-path issuer-path &optional responder-url)
  "Fetch an OCSP response (DER bytes) for CERT-PATH using openssl, or NIL."
  (let ((url responder-url))
    (when (or (null url) (string= url ""))
      (setf url (ignore-errors
                  (string-trim '(#\Newline #\Return #\Space)
                               (with-output-to-string (s)
                                 (uiop:run-program
                                  (list "openssl" "x509" "-in" cert-path "-noout" "-ocsp_uri")
                                  :output s))))))
    (when (and url (not (string= url "")))
      (let ((tmp (namestring
                  (merge-pathnames
                   (format nil "test-server-ocsp-~A-~A.der"
                           (get-universal-time) (random 1000000))
                   (uiop:temporary-directory)))))
        (ignore-errors
          (uiop:run-program
           (list "openssl" "ocsp" "-issuer" issuer-path "-cert" cert-path
                 "-url" url "-respout" tmp)
           :ignore-error-status t))
        (when (probe-file tmp)
          (with-open-file (in tmp :element-type '(unsigned-byte 8))
            (let ((buf (make-array (file-length in) :element-type '(unsigned-byte 8))))
              (read-sequence buf in)
              buf)))))))

;;; ---- adapted from h3server.lisp ----
(defvar *quic-context* nil
  "QUIC connection state for current request (per-thread) when serving HTTP/3.")

(defvar *quic-tls-cert* nil "Path to cert PEM for QUIC/TLS (H3).")
(defvar *quic-tls-key* nil "Path to private key PEM for QUIC/TLS (H3).")

(defvar *quic-app* nil
  "The application bound to the QUIC listener by START-QUIC-SERVER's :APP, or
NIL to fall back to the global *APP*.")

(defun quic-split-path (path)
  "PATH as (values path query), splitting on the first ?."
  (let ((pos (position #\? (or path "/"))))
    (if pos
        (values (subseq path 0 pos) (subseq path (1+ pos)))
        (values (or path "/") nil))))

(defun quic-request-body-bytes (body)
  "Engine request BODY as one octet vector, or NIL when there is none."
  (let ((flat (cond ((null body) nil)
                    ((vectorp body) body)
                    (t (apply #'cl-pnet:concat-octets
                               (mapcar #'cl-pnet:as-ub8-vector body))))))
    (if (and flat (plusp (length flat))) flat nil)))

(defun quic-chunk-bytes (chunk)
  "One streaming response CHUNK as octets."
  (cond ((null chunk) (make-array 0 :element-type '(unsigned-byte 8)))
        ((stringp chunk)
         (string-to-utf8-bytes chunk))
        ((vectorp chunk) chunk)
        (t (string-to-utf8-bytes (princ-to-string chunk)))))

(defun quic-collect-stream-body (function)
  "Call streaming FUNCTION with a collector and return the bytes it produced.
The application streams synchronously here, as it does for the other
servers: the callback runs before this returns."
  (let ((chunks nil))
    (funcall function (lambda (chunk) (push (quic-chunk-bytes chunk) chunks)))
    (apply #'cl-pnet:concat-octets (nreverse chunks))))

(defparameter *quic-body-bytes-cache* (cl-cht:make-cht :test 'equal :size 64 :mode :auto)
  "Response bodies are converted to octets on every request even when the
application returns the same body every time. The conversion is
deterministic, so the result for a given body is cached by value.
Streaming bodies (functions) are never cached.")

(defun quic-response-body-bytes (body)
  "Application response BODY as octets, collecting a streaming function."
  (when (functionp body)
    (return-from quic-response-body-bytes (quic-collect-stream-body body)))
  (multiple-value-bind (cached present-p)
      (cl-cht:cht-gethash body *quic-body-bytes-cache*)
    (when present-p (return-from quic-response-body-bytes cached)))
  (let ((result
          (cond ((null body) nil)
                ((stringp body)
                 (string-to-utf8-bytes body))
                ((vectorp body) body)
                ;; A list body is the Clack idiom for a chunked body. HTTP/1
                ;; flattens one into a single buffer with a Content-Length
                ;; (rev1118); H3 has no chunked coding either, so the same
                ;; flattening applies here, otherwise the body goes out as its
                ;; printed representation.
                ((consp body)
                 (let ((total 0))
                   (dolist (chunk body)
                     (let ((n (typecase chunk
                                (null 0)
                                (string (string-utf8-length chunk))
                                (vector (length chunk))
                                (t (return-from quic-response-body-bytes
                                     (string-to-utf8-bytes
                                      (princ-to-string body)))))))
                       (incf total n)))
                   (let ((out (make-array total :element-type '(unsigned-byte 8)))
                         (pos 0))
                     (declare (type fixnum pos))
                     (dolist (chunk body out)
                       (let ((data (quic-chunk-bytes chunk)))
                         (when (and data (plusp (length data)))
                           (replace out data :start1 pos)
                           (incf pos (length data))))))))
                (t (string-to-utf8-bytes (princ-to-string body))))))
    (setf (cl-cht:cht-gethash body *quic-body-bytes-cache*) result)
    result))

(defparameter *quic-response-headers-cache* (cl-cht:make-cht :test 'equal :size 64 :mode :auto)
  "quic-response-headers converts an application's headers to (name . value)
string pairs on every request. Applications usually return the same headers
object every time, so the converted pairs are cached by the input value.")

(defun quic-response-headers (headers)
  "Application response HEADERS as a list of (name . value) string pairs."
  (multiple-value-bind (cached present-p)
      (cl-cht:cht-gethash headers *quic-response-headers-cache*)
    (when present-p (return-from quic-response-headers cached)))
  (let* ((pairs (cond ((null headers) nil)
                      ((hash-table-p headers)
                       (let ((ps nil))
                         (maphash (lambda (k v)
                                    (push (cons (string-downcase (symbol-name k)) v) ps))
                                  headers)
                         (nreverse ps)))
                      (t (header-pairs headers))))
         (pairs (if (and *server-header*
                         (not (find "server" pairs :key #'car :test #'string-equal)))
                    (append pairs (list (cons "server" *server-header*)))
                    pairs)))
    (setf (cl-cht:cht-gethash headers *quic-response-headers-cache*) pairs)
    pairs))

;;; ---- Streaming response bodies over HTTP/3 ----

(defstruct (h3-body-stream (:constructor %make-h3-body-stream))
  "A response body being produced over one HTTP/3 stream.

The QUIC send path takes what fits the flow-control window and stashes the
rest.  BLOCKED records that the current piece did not go out in full; the
connection's maintenance pass calls H3-RESUME-BODY-STREAMS once the stash has
drained, and only then does the body pump read the next piece."
  h3
  stream-id
  source
  (on-write nil)
  (pending-last nil)
  (ended nil)
  (blocked nil))

(defun h3-body-stream-send (bs octets &key on-write on-error last)
  "Hand one piece of BS to the QUIC send path.

ON-WRITE runs only once the piece has actually left the send queue: when
flow control stashes it, or the congestion window leaves its frames waiting,
maintenance resumes BS and ON-WRITE runs then.  That is the back-pressure
that keeps one piece in memory per response."
  (declare (ignore on-error))
  (let* ((h3 (h3-body-stream-h3 bs))
         (stream-id (h3-body-stream-stream-id bs))
         (qc (cl-pnet-http3:h3-connection-quic-conn h3))
         (sent (if last
                   (cl-pnet-http3:h3-send-body-final h3 stream-id octets)
                   (cl-pnet-http3:h3-send-body-chunk h3 stream-id octets))))
    (cond
      ((null sent)
       (setf (h3-body-stream-on-write bs) on-write
             (h3-body-stream-pending-last bs) last
             (h3-body-stream-blocked bs) t))
      ((cl-pnet-quic:quic-stream-output-pending-p qc stream-id)
       ;; Queued, but behind other packets: wait for the queue to drain so the
       ;; next piece is not read while this one is still in memory.
       (setf (h3-body-stream-on-write bs) on-write
             (h3-body-stream-pending-last bs) last
             (h3-body-stream-blocked bs) t))
      (t
       (when last
         (setf (h3-body-stream-ended bs) t))
       (funcall on-write (length octets)))))
  t)

(defun h3-body-stream-done (bs)
  "The pump has finished BS: end the stream and forget the record.

A writer that closed without a piece still owes the peer a FIN, and an empty
DATA frame carrying it is what says the message ended."
  (let ((h3 (h3-body-stream-h3 bs))
        (stream-id (h3-body-stream-stream-id bs)))
    (unless (h3-body-stream-ended bs)
      (cl-pnet-http3:h3-end-body h3 stream-id)
      (setf (h3-body-stream-ended bs) t))
    (remhash stream-id (cl-pnet-http3:h3-connection-body-streams h3))))

(defun h3-resume-body-streams (h3)
  "Continue every streamed body on H3 whose stalled piece has now drained."
  (let ((qc (cl-pnet-http3:h3-connection-quic-conn h3))
        (ready nil))
    ;; Collect first: ON-WRITE can send the rest of a body and remove its
    ;; record, and modifying a table while MAPHASH walks it is undefined.
    (maphash
     (lambda (stream-id bs)
       (declare (ignore stream-id))
       (when (and (h3-body-stream-blocked bs)
                  (not (find (h3-body-stream-stream-id bs)
                             (cl-pnet-quic:quic-connection-blocked-sends qc)
                             :key #'first))
                  (not (cl-pnet-quic:quic-stream-output-pending-p
                        qc (h3-body-stream-stream-id bs))))
         (push bs ready)))
     (cl-pnet-http3:h3-connection-body-streams h3))
    (dolist (bs ready)
      (setf (h3-body-stream-blocked bs) nil)
      (let ((on-write (h3-body-stream-on-write bs)))
        (setf (h3-body-stream-on-write bs) nil)
        (when (h3-body-stream-pending-last bs)
          (setf (h3-body-stream-pending-last bs) nil
                (h3-body-stream-ended bs) t))
        (when on-write (funcall on-write 0))))))

(defun start-h3-streaming-response (h3 stream-id status headers body)
  "Start a streamed response on H3's STREAM-ID.

BODY is a pathname, a body-source, or NIL for a writer the caller will feed
through the returned writer.  The HEADERS frame goes out now; DATA frames
follow as the body produces pieces, with FIN on the last one."
  (let* ((source (if body
                     (ensure-body-source body)
                     (make-writer-body-source)))
         (length (body-source-length source))
         (pairs (quic-response-headers headers))
         (pairs (ensure-date-header-pairs pairs status))
         (pairs (if (and length
                         (not (find "content-length" pairs
                                    :key #'car :test #'string-equal)))
                    (append pairs
                            (list (cons "content-length"
                                        (princ-to-string length))))
                    pairs))
         (bs (%make-h3-body-stream :h3 h3
                                   :stream-id stream-id
                                   :source source)))
    (cl-pnet-http3:h3-send-headers h3 stream-id status pairs)
    (setf (gethash stream-id (cl-pnet-http3:h3-connection-body-streams h3)) bs
          (cl-pnet-quic:quic-connection-blocked-send-resume-hook
           (cl-pnet-http3:h3-connection-quic-conn h3))
          (lambda (qc)
            (declare (ignore qc))
            (h3-resume-body-streams h3)))
    (send-body-source
     (lambda (octets &key on-write on-error last)
       (h3-body-stream-send bs octets
                            :on-write on-write :on-error on-error :last last))
     source
     :on-done (lambda () (h3-body-stream-done bs)))
    (values source bs)))

(defun quic-h3-serve (app method path headers body &key (server-port 4433))
  "Serve one HTTP/3 request through APP (or the global *APP* when APP is NIL),
for the H3 engine. Returns (values status headers body-bytes), which the engine
frames, or :ASYNC when the application owns the answer - including a
WebSocket upgrade, which sends its own 101 and keeps the stream open.
SERVER-PORT is the UDP port the listener actually bound; it becomes the
request's :SERVER-PORT, so PHP and redirects see 443 rather than the
development default 4433."
  (let ((app (or app *app*)))
    (multiple-value-bind (request-path query) (quic-split-path path)
      (let ((body-bytes (quic-request-body-bytes body)))
        (let* ((protocol (cdr (assoc ":protocol" headers :test #'string=)))
               ;; The engine keeps pseudo-header fields with the request fields
               ;; so :protocol survives; the application's :headers are the
               ;; ordinary HTTP header fields, as on the other servers.
               (regular-headers
                (remove-if (lambda (h)
                             (and (stringp (car h))
                                  (plusp (length (car h)))
                                  (char= (char (car h) 0) #\:)))
                           headers))
               ;; One stream is one connection for WebSocket purposes. The
               ;; handle is what callbacks receive and what websocket-send-text
               ;; looks the per-stream state up by.
               (handle (cons (cl-pnet-http3:h3-current-connection)
                             (cl-pnet-http3:h3-current-stream-id)))
               ;; HTTP/3 carries the host in :authority, not a Host field, so
               ;; a server-name rule would otherwise only ever see "localhost".
               (authority (or (cdr (assoc ":authority" headers :test #'string=))
                              (cdr (assoc "host" regular-headers :test #'string-equal))
                              "localhost"))
               ;; The engine knows the QUIC connection the request arrived on;
               ;; its peer address is the client. Without it every H3 request
               ;; logged as loopback.
               (peer (cl-pnet-http3:h3-current-peer-address))
               (remote-addr (or (getf peer :address) "127.0.0.1"))
               (remote-port (or (getf peer :port) 0))
               (env (list :request-method (intern (string-upcase method) :keyword)
                          :script-name ""
                          :path-info request-path
                          :query-string query
                          :request-uri path
                          :server-name authority
                          :server-port server-port
                          :server-protocol :http/3
                          :remote-addr remote-addr
                          :remote-port remote-port
                          :request-start (get-internal-real-time)
                          :headers (combine-header-pairs
                                    regular-headers)
                          :protocol protocol
                          :connection handle
                          :content-length (and body-bytes (length body-bytes))
                          :content-type (cdr (assoc "content-type" regular-headers
                                                    :test #'string=))
                          :raw-body body-bytes
                          :body body-bytes
                          ;; The async contract: an application that answers
                          ;; later finds the H3 connection and stream here.
                          :h3-conn (cl-pnet-http3:h3-current-connection)
                          :h3-stream-id (cl-pnet-http3:h3-current-stream-id))))
          (if (null app)
              (values 404 nil "no application")
              (let ((result (funcall app env)))
                (cond
                  ((eq result :async) (values :async nil nil))
                  ((and (websocket-request-p env)
                        (websocket-accept-p result))
                   (h3-websocket-upgrade env result)
                   (values :async nil nil))
                  (t
                   (destructuring-bind (status resp-headers resp-body) result
                     (let* ((resp0 (multiple-value-list
                                    (serve-pathname-range
                                     env status resp-headers resp-body)))
                            (resp (if *brotli-enabled*
                                      (brotli-response resp0 env)
                                      resp0))
                            (resp (if *brotli-decompress-enabled*
                                      (brotli-decompress-response resp env)
                                      resp))
                            (resp (if *gzip-enabled*
                                      (gunzip-response
                                       (gzip-response resp env)
                                       env)
                                      resp))
                            (resp (if *cors-allow-origin*
                                      (cors-response resp env)
                                      resp))
                            ;; RFC 9110 9.3.2: HEAD carries the headers a
                            ;; GET would, and no body.  SERVE-PATHNAME-RANGE
                            ;; already ran, so Accept-Ranges and 206/416 are
                            ;; still computed from the file.
                            (resp (if (eq (getf env :request-method) :head)
                                      (list (first resp) (second resp) nil)
                                      resp))
                            (_ (note-response
                                env (first resp) (second resp) (third resp))))
                       (if (and (third resp)
                                (streaming-body-p (third resp)))
                           ;; A pathname or writer: pursue the response
                           ;; ourselves, piece by piece, and let the engine
                           ;; leave the stream alone.
                           (progn
                             (start-h3-streaming-response
                              (cl-pnet-http3:h3-current-connection)
                              (cl-pnet-http3:h3-current-stream-id)
                              (first resp) (second resp) (third resp))
                             (values :async nil nil))
                           (values (first resp)
                                   ;; RFC 9110 6.6.1: 2xx/3xx/4xx MUST carry Date.
                                   ;; H3 responses go out through the engine, not through
                                   ;; SEND-H2C-RESPONSE*, so the choke point for H1/H2
                                   ;; does not cover them and the injection lives here.
                                   (ensure-date-header-pairs
                                    (copy-list (quic-response-headers (second resp)))
                                    (first resp))
                                   (quic-response-body-bytes (third resp)))))))))))))))

(defun start-quic-server (&key (address "127.0.0.1") (port 4433) (cert-path nil)
                              (key-path nil) certificate-store
                              certificate-store-selector
                              domain domains app (max-streams nil)
                              (reuseport nil))
  "Start HTTP/3 (QUIC) server on UDP ADDRESS:PORT. Returns the QUIC server
socket as the first value and the UDP port it actually bound as the second:
a caller that asked for port 0 learns its ephemeral port from the return
rather than asking the socket itself. Signals SERVER-START-ERROR when the
port cannot be bound, so a caller never goes on to serve a listener it does
not have.
APP, when given, is this listener's application and wins over the global
*APP* for its requests. Requests are served through `*app*` via the engine's
dispatch hook, so the application sees the same env shape the other servers
build.
CERTIFICATE-STORE makes this a hot-reloadable H3 listener: DOMAIN or
DOMAINS register into the store, and every handshake asks the store for the
current certificate and key. Static CERT/KEY listeners are unchanged.

CERTIFICATE-STORE-SELECTOR is a function of (SOCK SERVER-NAME) returning the
store that owns the name, so several names can share one UDP port."
  (let ((cert (or cert-path *quic-tls-cert*
                  (test-server-cert "server-cert.pem")))
        (key (or key-path *quic-tls-key*
                 (test-server-cert "server-key.pem")))
        (names (remove nil
                       (append (if domain (list domain) '())
                               (if (atom domains)
                                   (list domains)
                                   domains)))))
    (when certificate-store
      (certificate-store-register-domains certificate-store names))
    (let ((provider (when (or certificate-store certificate-store-selector)
                      (lambda (sock servername)
                        (let ((store (or (and certificate-store-selector
                                              (funcall certificate-store-selector
                                                       sock servername))
                                         certificate-store)))
                          (if store
                              (certificate-store-material store)
                              (values nil nil)))))))
      ;; A store-provided listener never asks for a static fallback certificate;
      ;; passing one here would silently serve somebody else's key while an
      ;; ACME certificate is still being issued.
      (multiple-value-bind (sock bound-port)
          (cl-pnet-quic:quic-server-start
           :address address :port port
           :max-streams max-streams
           :reuseport reuseport
           :cert-path (and (null provider) cert)
           :key-path (and (null provider) key)
           :certificate-provider provider
           :protocols '("h3"))
      (if (null sock)
          (error 'server-start-error
                 :address address :port port
                 :detail "the QUIC listener could not be created")
          (progn
            (cl-pnet-http3:h3-register-server-handler
             sock (let ((server-port bound-port))
                    (lambda (method path headers body)
                      (quic-h3-serve app method path headers body
                                     :server-port server-port))))
            (values sock bound-port)))))))


(defun quic-server-bound-port ()
  "The UDP port the running QUIC server is bound to, or NIL when no server
is up. The answer for a server started with :PORT 0."
  (cl-pnet-quic:quic-server-bound-port))

(defun stop-quic-server (&optional sock)
  "Stop SOCK, or every QUIC socket when NIL."
  (cl-pnet-quic:quic-server-stop sock)
  (setf *quic-context* nil)
  (when (and (null *listeners*)
             (null *tls-servers*)
             (null cl-pnet-quic:*quic-server-sockets*))
    (ignore-errors (cl-pnet:event-loop-stop)))
  (values))
