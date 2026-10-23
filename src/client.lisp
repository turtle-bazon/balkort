(in-package #:balkort)

(defun http-request (method url &key headers body on-response on-error timeout cookie-jar verify on-data proxy (keep-alive t) (follow-redirects t) (max-redirects 5) (retries 0))
  "Unified async HTTP request (HTTP/1 for now, HTTP/2 later)."
  (balkort.http1:http1-request method url :headers headers :body body
                               :on-response on-response :on-error on-error
                               :timeout timeout :cookie-jar cookie-jar :verify verify
                               :on-data on-data :proxy proxy :keep-alive keep-alive
                               :follow-redirects follow-redirects :max-redirects max-redirects
                               :retries retries))

(defun http-get (url &key headers on-response on-error timeout cookie-jar verify on-data proxy (keep-alive t) (follow-redirects t) (max-redirects 5))
  (http-request "GET" url :headers headers :on-response on-response :on-error on-error
                :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :keep-alive keep-alive :follow-redirects follow-redirects :max-redirects max-redirects))

(defun http-post (url &key headers body on-response on-error timeout cookie-jar verify on-data proxy (keep-alive t) (follow-redirects t) (max-redirects 5))
  (http-request "POST" url :headers headers :body body :on-response on-response :on-error on-error
                :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :keep-alive keep-alive :follow-redirects follow-redirects :max-redirects max-redirects))

(defun http-head (url &key headers on-response on-error timeout cookie-jar verify on-data proxy (keep-alive t) (follow-redirects t) (max-redirects 5))
  (http-request "HEAD" url :headers headers :on-response on-response :on-error on-error
                :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :keep-alive keep-alive :follow-redirects follow-redirects :max-redirects max-redirects))

(defun http-put (url &key headers body on-response on-error timeout cookie-jar verify on-data proxy (keep-alive t) (follow-redirects t) (max-redirects 5))
  (http-request "PUT" url :headers headers :body body :on-response on-response :on-error on-error
                :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :keep-alive keep-alive :follow-redirects follow-redirects :max-redirects max-redirects))

(defun http-delete (url &key headers body on-response on-error timeout cookie-jar verify on-data proxy (keep-alive t) (follow-redirects t) (max-redirects 5))
  (http-request "DELETE" url :headers headers :on-response on-response :on-error on-error
                :timeout timeout :cookie-jar cookie-jar :verify verify :on-data on-data :proxy proxy :keep-alive keep-alive :follow-redirects follow-redirects :max-redirects max-redirects))
