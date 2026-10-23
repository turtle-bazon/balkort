(defpackage #:balkort.http1
  (:use #:cl)
  (:export #:http1-request))

(defpackage #:balkort
  (:use #:cl)
  (:import-from #:balkort.http1 #:http1-request)
  (:export #:http-request
           #:http-get
           #:http-post
           #:http-head
           #:http-put
           #:http-delete
           #:http-request-async
           #:http1-request))
