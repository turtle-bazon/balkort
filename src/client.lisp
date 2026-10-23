(in-package #:balkort)

(defun http-request (method url &key headers body on-response on-error)
  "Unified async HTTP request (HTTP/1 for now, HTTP/2 later)."
  (balkort.http1:http1-request method url :headers headers :body body
                               :on-response on-response :on-error on-error))

(defun http-get (url &key headers on-response on-error)
  (http-request "GET" url :headers headers :on-response on-response :on-error on-error))

(defun http-post (url &key headers body on-response on-error)
  (http-request "POST" url :headers headers :body body :on-response on-response :on-error on-error))

(defun http-head (url &key headers on-response on-error)
  (http-request "HEAD" url :headers headers :on-response on-response :on-error on-error))

(defun http-put (url &key headers body on-response on-error)
  (http-request "PUT" url :headers headers :body body :on-response on-response :on-error on-error))

(defun http-delete (url &key headers on-response on-error)
  (http-request "DELETE" url :headers headers :on-response on-response :on-error on-error))
