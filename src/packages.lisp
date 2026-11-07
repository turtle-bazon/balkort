(defpackage #:balkort.http2
  (:use #:cl)
  (:import-from #:cl-http2.http2)
  (:export #:http2-request #:http2-get #:http2-post))

(defpackage #:balkort.http1
  (:use #:cl)
  (:export #:http1-request))

(defpackage #:balkort
  (:use #:cl)
  (:import-from #:balkort.http1 #:http1-request)
  (:import-from #:balkort.http2 #:http2-request #:http2-get #:http2-post)
  (:export #:http-request
           #:http-get
           #:http-post
           #:http-head
           #:http-put
           #:http-delete
           #:http-request-async
           #:http1-request
           #:http2-request #:http2-get #:http2-post))
