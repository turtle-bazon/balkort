(in-package #:balkort)

;;; The unified entry points take a :VERSION argument. There is no ALPN
;;; negotiation here: an HTTP/2-only client and an HTTP/3 client speak
;;; different transports, and quietly falling back would mean sending the
;;; request twice. The caller states which protocol the server speaks:
;;;
;;;   :1.1  HTTP/1.1 over TCP or TLS (the default)
;;;   :2    HTTP/2 over TLS, or h2c (prior knowledge) for http:// URLs
;;;   :3    HTTP/3 over QUIC
;;;
;;; The per-protocol entry points (BALKORT.HTTP1:HTTP1-REQUEST,
;;; BALKORT.HTTP2:HTTP2-REQUEST, BALKORT.HTTP3:HTTP3-REQUEST) remain available
;;; when a caller wants the protocol-specific keywords.

(defun http-request (method url &key headers body on-response on-error
                                   timeout cookie-jar verify on-data proxy
                                   (keep-alive t) (follow-redirects t)
                                   (max-redirects 5) (retries 0)
                                   (version :1.1))
  "Unified async HTTP request. VERSION is :1.1 (default), :2 or :3.

HTTP/3 does not take a cookie jar, proxy, redirect or keep-alive policy in
this client; only the connection-level keywords (:TIMEOUT, :VERIFY) apply."
  (ecase version
    (:1.1
     (balkort.http1:http1-request method url
                                  :headers headers :body body
                                  :on-response on-response :on-error on-error
                                  :timeout timeout :cookie-jar cookie-jar
                                  :verify verify :on-data on-data :proxy proxy
                                  :keep-alive keep-alive
                                  :follow-redirects follow-redirects
                                  :max-redirects max-redirects
                                  :retries retries))
    (:2
     (balkort.http2:http2-request method url
                                  :headers headers :body body
                                  :on-response on-response :on-error on-error
                                  :timeout timeout :cookie-jar cookie-jar
                                  :verify verify :on-data on-data :proxy proxy
                                  :keep-alive keep-alive
                                  :follow-redirects follow-redirects
                                  :max-redirects max-redirects
                                  :retries retries))
    (:3
     (balkort.http3:http3-request method url
                                  :headers headers :body body
                                  :on-response on-response :on-error on-error
                                  :timeout timeout :verify verify))))

(defun http-request-async (method url &rest args)
  "Alias for HTTP-REQUEST. Every balkort request is asynchronous: the call
starts the exchange and returns; the callback delivers the response."
  (apply #'http-request method url args))

(defun http-get (url &key headers on-response on-error timeout cookie-jar verify
                         on-data proxy (keep-alive t) (follow-redirects t)
                         (max-redirects 5) (version :1.1))
  (http-request "GET" url :headers headers :on-response on-response
                :on-error on-error :timeout timeout :cookie-jar cookie-jar
                :verify verify :on-data on-data :proxy proxy
                :keep-alive keep-alive :follow-redirects follow-redirects
                :max-redirects max-redirects :version version))

(defun http-post (url &key headers body on-response on-error timeout cookie-jar
                          verify on-data proxy (keep-alive t) (follow-redirects t)
                          (max-redirects 5) (version :1.1))
  (http-request "POST" url :headers headers :body body
                :on-response on-response :on-error on-error
                :timeout timeout :cookie-jar cookie-jar :verify verify
                :on-data on-data :proxy proxy :keep-alive keep-alive
                :follow-redirects follow-redirects
                :max-redirects max-redirects :version version))

(defun http-head (url &key headers on-response on-error timeout cookie-jar verify
                          on-data proxy (keep-alive t) (follow-redirects t)
                          (max-redirects 5) (version :1.1))
  (http-request "HEAD" url :headers headers :on-response on-response
                :on-error on-error :timeout timeout :cookie-jar cookie-jar
                :verify verify :on-data on-data :proxy proxy
                :keep-alive keep-alive :follow-redirects follow-redirects
                :max-redirects max-redirects :version version))

(defun http-put (url &key headers body on-response on-error timeout cookie-jar
                         verify on-data proxy (keep-alive t) (follow-redirects t)
                         (max-redirects 5) (version :1.1))
  (http-request "PUT" url :headers headers :body body
                :on-response on-response :on-error on-error
                :timeout timeout :cookie-jar cookie-jar :verify verify
                :on-data on-data :proxy proxy :keep-alive keep-alive
                :follow-redirects follow-redirects
                :max-redirects max-redirects :version version))

(defun http-delete (url &key headers body on-response on-error timeout cookie-jar
                            verify on-data proxy (keep-alive t) (follow-redirects t)
                            (max-redirects 5) (version :1.1))
  (http-request "DELETE" url :headers headers :body body
                :on-response on-response :on-error on-error
                :timeout timeout :cookie-jar cookie-jar :verify verify
                :on-data on-data :proxy proxy :keep-alive keep-alive
                :follow-redirects follow-redirects
                :max-redirects max-redirects :version version))
