(in-package #:balkort.url)

;;; URL parsing and proxy selection shared by every client protocol.
;;;
;;; Parsing is deliberately strict about the authority and port, because
;;; those values decide which connection is opened and which Host field is
;;; sent.  The returned HOST never carries IPv6 brackets: connection and
;;; resolver code wants the bare address, while FORMAT-HOST-PORT puts the
;;; brackets back for wire authorities.

(defun %url-error (control &rest arguments)
  (error 'simple-error :format-control control :format-arguments arguments))

(defun default-port (scheme)
  "The default port for SCHEME."
  (let ((s (string-downcase (or scheme "http"))))
    (cond ((or (string= s "https") (string= s "wss")) 443)
          (t 80))))

(defun %parse-port (text)
  (when (or (null text) (zerop (length text)))
    (return-from %parse-port nil))
  (let ((port (handler-case (parse-integer text)
                (error () (%url-error "invalid URL port ~S" text)))))
    (unless (<= 1 port 65535)
      (%url-error "URL port ~D is out of range" port))
    port))

(defun parse-url (url)
  "Parse URL into (values SCHEME HOST PORT PATH USERINFO).

SCHEME is lowercase; HOST has no IPv6 brackets; PORT is an integer; PATH
always starts with \"/\" and includes any query but never a #fragment;
USERINFO is the text before the last @ in the authority, or NIL.

The authority ends at the first slash, question mark or hash, so
\"http://host?q=1\" is host HOST and path \"/?q=1\".  Bracketed IPv6
literals and userinfo are understood: \"http://u:p@[::1]:8993/u\" is
host \"::1\", port 8993, path \"/u\", userinfo \"u:p\"."
  (unless (stringp url)
    (%url-error "URL must be a string, got ~S" url))
  (loop for char across url
        for code = (char-code char)
        when (or (< code 32) (= code 127))
          do (%url-error "URL contains a control byte ~D: ~S" code url))
  (let* ((sep (search "://" url))
         (scheme (if sep
                     (string-downcase (subseq url 0 sep))
                     "http"))
         (rest (if sep (subseq url (+ sep 3)) url)))
    (when (zerop (length scheme))
      (%url-error "URL has an empty scheme: ~S" url))
    (let* ((anchor (or (position-if (lambda (char)
                                      (or (char= char #\/)
                                          (char= char #\?)
                                          (char= char #\#)))
                                    rest)
                       (length rest)))
           (authority (subseq rest 0 anchor))
           (tail (subseq rest anchor))
           (at (position #\@ authority :from-end t))
           (userinfo (when at (subseq authority 0 at)))
           (hostport (if at (subseq authority (1+ at)) authority))
           (host nil)
           (port nil))
      (cond
        ((and (plusp (length hostport)) (char= (char hostport 0) #\[))
         (let ((close (position #\] hostport)))
           (unless close
             (%url-error "unclosed IPv6 bracket in URL host ~S" hostport))
           (setf host (subseq hostport 1 close))
           (when (zerop (length host))
             (%url-error "empty IPv6 host in URL ~S" url))
           (let ((after (subseq hostport (1+ close))))
             (cond
               ((zerop (length after)) nil)
               ((char= (char after 0) #\:)
                (setf port (%parse-port (subseq after 1))))
               (t
                (%url-error "invalid text after IPv6 host in URL ~S" url))))))
        (t
         (let ((colon (position #\: hostport)))
           ;; An unbracketed IPv6 literal (more than one colon) is accepted
           ;; as a bare host; a single colon separates host and port.
           (if (and colon
                    (null (position #\: hostport :start (1+ colon))))
               (let ((port-text (subseq hostport (1+ colon))))
                 (when (zerop (length port-text))
                   (%url-error "URL has an empty port: ~S" url))
                 (setf host (subseq hostport 0 colon)
                       port (%parse-port port-text)))
               (setf host hostport)))))
      (when (or (null host) (zerop (length host)))
        (%url-error "URL has no host: ~S" url))
      (unless port
        (setf port (default-port scheme)))
      ;; Strip the fragment before touching the path.  A query on a URL with
      ;; no path (http://host?q=1) still needs the origin-form leading slash.
      (let* ((hash (position #\# tail))
             (tail (if hash (subseq tail 0 hash) tail))
             (path (cond
                     ((zerop (length tail)) "/")
                     ((char= (char tail 0) #\/) tail)
                     ((char= (char tail 0) #\?) (concatenate 'string "/" tail))
                     (t (concatenate 'string "/" tail)))))
        (values scheme host port path userinfo)))))

(defun format-host (host)
  "HOST as a wire authority host: IPv6 literals get their brackets back."
  (if (and (stringp host)
           (find #\: host)
           (not (and (plusp (length host))
                     (char= (char host 0) #\[))))
      (concatenate 'string "[" host "]")
      host))

(defun format-host-port (host port)
  "HOST:PORT as a wire authority, bracketing IPv6 HOST."
  (if port
      (format nil "~A:~D" (format-host host) port)
      (format-host host)))

(defun host-header-value (host port scheme)
  "The Host field value for HOST:PORT: include PORT unless it is the
scheme's default (RFC 9110 7.2).  This is the target origin's host and
port, never a proxy's."
  (if (= (or port (default-port scheme)) (default-port scheme))
      (format-host host)
      (format-host-port host port)))

(defun url-absolute (scheme host port path)
  "Rebuild an absolute URL from parsed parts.  Explicit PORT is kept so a
non-default port survives resolution; PATH must already start with /."
  (format nil "~A://~A~A"
          (string-downcase (or scheme "http"))
          (format-host-port host port)
          (if (or (null path) (zerop (length path))) "/" path)))

(defun %strip-fragment (string)
  (let ((hash (position #\# string)))
    (if hash (subseq string 0 hash) string)))

(defun %split-string (string delimiter)
  (let ((parts nil) (start 0))
    (loop for i from 0 below (length string)
          when (char= (char string i) delimiter)
            do (push (subseq string start i) parts)
               (setf start (1+ i)))
    (push (subseq string start) parts)
    (nreverse parts)))

(defun %normalize-path (path)
  "Resolve . and .. segments in a path without touching its query string."
  (let* ((qpos (position #\? path))
         (query (when qpos (subseq path qpos)))
         (raw (if qpos (subseq path 0 qpos) path))
         (absolute (and (plusp (length raw)) (char= (char raw 0) #\/)))
         (parts (remove "" (%split-string raw #\/) :test #'string=))
         (out nil))
    (dolist (part parts)
      (cond
        ((string= part ".") nil)
        ((string= part "..")
         (when out (pop out)))
        (t (push part out))))
    (let ((joined (format nil "~{~A~^/~}" (nreverse out))))
      (concatenate 'string
                   (if absolute "/" "")
                   joined
                   (if (and absolute (plusp (length joined))
                            (char= (char raw (1- (length raw))) #\/))
                       "/" "")
                   (or query "")))))

(defun resolve-location (base location)
  "LOCATION from a redirect as an absolute URL, resolved against BASE."
  (let ((base (%strip-fragment base)))
    (when (or (null location) (zerop (length location)))
      (return-from resolve-location base))
    (when (char= (char location 0) #\#)
      (return-from resolve-location base))
    (when (search "://" location)
      (return-from resolve-location (%strip-fragment location)))
    (multiple-value-bind (scheme host port path) (parse-url base)
      (let ((port (unless (= port (default-port scheme)) port))
            (location (%strip-fragment location)))
        (cond
          ((and (>= (length location) 2)
                (char= (char location 0) #\/)
                (char= (char location 1) #\/))
           (format nil "~A:~A" scheme location))
          ((and (plusp (length location)) (char= (char location 0) #\/))
           (url-absolute scheme host port (%normalize-path location)))
          ((and (plusp (length location)) (char= (char location 0) #\?))
           (let* ((base-path (subseq path 0 (or (position #\? path)
                                                (length path)))))
             (url-absolute scheme host port
                           (%normalize-path (concatenate 'string base-path location)))))
          (t
           (let* ((base-path (subseq path 0 (or (position #\? path)
                                                (length path))))
                  (slash (position #\/ base-path :from-end t))
                  (dir (if slash (subseq base-path 0 (1+ slash)) "/")))
             (url-absolute scheme host port
                           (%normalize-path (concatenate 'string dir location))))))))))

(defun same-origin-p (url1 url2)
  "True when URL1 and URL2 have the same scheme, host and port."
  (handler-case
      (multiple-value-bind (s1 h1 p1) (parse-url url1)
        (multiple-value-bind (s2 h2 p2) (parse-url url2)
          (and (string-equal s1 s2)
               (string-equal h1 h2)
               (= p1 p2))))
    (error () nil)))

;;; ---- proxy environment ----

(defun %getenv-any (&rest names)
  (some (lambda (name)
          (let ((value (uiop:getenv name)))
            (when (and value (plusp (length (string-trim '(#\Space #\Tab) value))))
              (string-trim '(#\Space #\Tab) value))))
        names))

(defun env-proxy-for-url (url)
  "The proxy URL from the environment for URL's scheme, or NIL.
For https consult HTTPS_PROXY then ALL_PROXY; for http consult HTTP_PROXY
then ALL_PROXY.  An empty variable is the same as unset."
  (multiple-value-bind (scheme host port) (parse-url url)
    (let ((proxy (if (string-equal scheme "https")
                     (%getenv-any "HTTPS_PROXY" "https_proxy")
                     (%getenv-any "HTTP_PROXY" "http_proxy"))))
      (unless proxy
        (setf proxy (%getenv-any "ALL_PROXY" "all_proxy")))
      (when (and proxy
                 (not (no-proxy-p host port
                                  (%getenv-any "NO_PROXY" "no_proxy"))))
        proxy))))

(defun %parse-no-proxy-entry (entry)
  "Split a no_proxy entry into (values host-pattern port-pattern)."
  (let ((entry (string-trim '(#\Space #\Tab #\Return #\Newline) entry)))
    (when (zerop (length entry))
      (return-from %parse-no-proxy-entry (values nil nil)))
    (cond
      ((char= (char entry 0) #\[)
       (let ((close (position #\] entry)))
         (if close
             (let ((after (subseq entry (1+ close))))
               (values (subseq entry 1 close)
                       (when (and (plusp (length after))
                                  (char= (char after 0) #\:))
                         (subseq after 1))))
             (values entry nil))))
      (t
       (let ((first-colon (position #\: entry))
             (last-colon (position #\: entry :from-end t)))
         (if (and first-colon
                  (= first-colon last-colon)
                  (< (1+ first-colon) (length entry))
                  (every #'digit-char-p (subseq entry (1+ first-colon))))
             (values (subseq entry 0 first-colon)
                     (subseq entry (1+ first-colon)))
             (values entry nil)))))))

(defun %domain-suffix-match-p (host pattern)
  "True when HOST equals PATTERN's domain or is a subdomain of it."
  (let* ((pattern (string-downcase pattern))
         (pattern (if (and (plusp (length pattern))
                           (char= (char pattern 0) #\.))
                      (subseq pattern 1)
                      pattern))
         (pattern (if (and (>= (length pattern) 2)
                           (string= (subseq pattern 0 2) "*."))
                      (subseq pattern 2)
                      pattern))
         (host (string-downcase host)))
    (or (string= host pattern)
        (and (plusp (length host))
             (> (length host) (length pattern))
             (string= (subseq host (- (length host) (length pattern))) pattern)
             (char= (char host (- (length host) (length pattern) 1)) #\.)))))

(defun no-proxy-p (host port &optional (spec (%getenv-any "NO_PROXY" "no_proxy")))
  "True when HOST:PORT matches the comma-separated NO_PROXY specification."
  (when (and spec (stringp spec))
    (loop for raw in (concatenate 'list
                                  (%split-string spec #\,)
                                  (%split-string spec #\Space))
          thereis
          (let ((entry (string-trim '(#\Space #\Tab #\Return #\Newline) raw)))
            (cond
              ((zerop (length entry)) nil)
              ((string= entry "*") t)
              (t
               (multiple-value-bind (pattern pport)
                   (%parse-no-proxy-entry entry)
                 (and pattern
                      (or (null pport) (string= pport (princ-to-string port)))
                      (or (string-equal pattern host)
                          (%domain-suffix-match-p host pattern))))))))))

(defun proxy-for-url (url &optional explicit-proxy)
  "The proxy URL to use for URL, or NIL.

An explicit :PROXY argument is used as given.  Otherwise the environment
is consulted for the URL's scheme (HTTPS_PROXY for https, HTTP_PROXY for
http) and NO_PROXY can bypass it.  An explicit proxy is not overridden by
NO_PROXY."
  (if explicit-proxy
      explicit-proxy
      (env-proxy-for-url url)))

;;; ---- redirect requests ----

(defun %strip-headers (headers names)
  "HEADERS without fields whose name is in NAMES (case-insensitive)."
  (remove-if (lambda (header)
               (member (string-downcase (string (car header)))
                       names :test #'string=))
             headers))

(defun %content-headers-p (name)
  (member name '("content-length" "content-type" "content-encoding"
                 "transfer-encoding" "expect")
          :test #'string=))

(defun next-redirect-request (status method url headers body location)
  "Return (values METHOD URL HEADERS BODY) for the request after a redirect.

303 switches every method except HEAD to GET; 301 and 302 do the same for
POST, matching browsers and curl; 307 and 308 preserve the method and body.
A request that becomes GET drops its body and entity headers.  Fields that
carry credentials for the old origin (Authorization, Cookie and
Proxy-Authorization) are dropped whenever the new URL has a different
scheme, host or port.  Host is always dropped because each request adds the
new authority itself."
  (let* ((next-url (resolve-location url location))
         (method-switch (or (= status 303)
                            (and (member status '(301 302))
                                 (string-equal method "POST"))))
         (next-method (if method-switch
                          (if (and (= status 303)
                                   (string-equal method "HEAD"))
                              "HEAD"
                              "GET")
                          method))
         (next-headers (if method-switch
                           (remove-if (lambda (header)
                                        (%content-headers-p
                                         (string-downcase (string (car header)))))
                                      (%strip-headers headers '("host")))
                           (%strip-headers headers '("host"))))
         (next-body (if method-switch nil body)))
    (unless (same-origin-p url next-url)
      (setf next-headers
            (%strip-headers next-headers
                            '("authorization" "cookie" "proxy-authorization"))))
    (values next-method next-url next-headers next-body)))
