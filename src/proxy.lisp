(in-package #:balkort.http1)

;;; HTTP proxy helpers shared by the HTTP/1.1 and HTTP/2 clients.
;;;
;;; Plain HTTP goes to a proxy as an absolute-form request in the normal
;;; client parser.  HTTPS first sends CONNECT over the TCP connection to the
;;; proxy; once the proxy has answered with a 2xx head the same connection is
;;; handed to the TLS client with MAKE-TLS-CLIENT-ON-CONNECTION.

(defun proxy-authorization-header (userinfo)
  "The Proxy-Authorization value for PROXY-URL's USERINFO, or NIL."
  (when (and userinfo (plusp (length userinfo)))
    (concatenate 'string "Basic "
                 (cl-base64:string-to-base64-string userinfo))))

(defun proxy-header-list (proxy-url)
  "Extra request headers for PROXY-URL's credentials, or NIL."
  (multiple-value-bind (scheme host port path userinfo)
      (balkort.url:parse-url proxy-url)
    (declare (ignore scheme host port path))
    (let ((auth (proxy-authorization-header userinfo)))
      (when auth
        (list (cons "Proxy-Authorization" auth))))))

(defun %proxy-connect-request (proxy-url target-host target-port)
  "The CONNECT request head for TARGET-HOST:TARGET-PORT via PROXY-URL."
  (let ((userinfo (nth-value 4 (balkort.url:parse-url proxy-url)))
        (authority (balkort.url:format-host-port target-host target-port))
        (crlf (format nil "~C~C" #\Return #\Linefeed)))
    (concatenate 'string
                 "CONNECT " authority " HTTP/1.1" crlf
                 "Host: " authority crlf
                 (let ((auth (proxy-authorization-header userinfo)))
                   (if auth
                       (concatenate 'string "Proxy-Authorization: " auth crlf)
                       ""))
                 crlf)))

(defun proxy-connect-on-connection (conn proxy-url target-host target-port
                                         on-connect on-error
                                         &key (header-limit 65536))
  "Send CONNECT over the open TCP CONN and call ON-CONNECT with it once a 2xx
response head arrives.  On any failure CONN is closed and ON-ERROR gets the
reason.  CONN must already be connected to the proxy.

The response head is parsed by the shared streaming HTTP/1 parser, so its
line, header byte, header count and status-line validation are the same as
normal responses; no per-byte buffer growth or rescan takes place here."
  (let ((finished nil)
        (request (%proxy-connect-request proxy-url target-host target-port))
        (status nil)
        (parser nil))
    (labels ((fail (reason)
               (unless finished
                 (setf finished t)
                 (ignore-errors (cl-pnet:close-connection conn))
                 (when on-error (funcall on-error reason))))
             (on-status (major minor code reason)
               (declare (ignore major minor reason))
               (setf status code))
             (on-headers (content-length chunked)
               (declare (ignore content-length chunked))
               (unless finished
                 (cond
                   ((or (null status) (< status 200) (> status 299))
                    (fail (make-condition
                           'simple-error
                           :format-control "proxy refused CONNECT (~D)"
                           :format-arguments (list status))))
                   (t
                    (setf finished t)
                    (when on-connect (funcall on-connect conn))))))
             (on-error (condition)
               (fail condition)))
      (setf parser
            (cl-http1-codec:make-http1-parser
             :kind :response
             :header-limit header-limit
             :on-status-line #'on-status
             :on-headers-complete #'on-headers
             :on-error #'on-error))
      (cl-pnet:tcp-read
       conn
       (lambda (data)
         (unless finished
           (cond
             ((null data)
              (fail "proxy closed the connection during CONNECT"))
             ((plusp (length data))
              ;; FEED copies the octets; the parser owns its buffer.
              (cl-http1-codec:http1-parser-feed parser data))))))
      (cl-pnet:send-data
       conn (map '(vector (unsigned-byte 8)) #'char-code request)
       :on-error (lambda (e) (fail e)))
      conn)))
