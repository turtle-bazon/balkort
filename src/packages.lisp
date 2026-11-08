(defpackage #:balkort
  (:use #:cl)
  (:import-from #:balkort.http1 #:http1-request)
  (:import-from #:balkort.http2 #:http2-request
                #:http2-get #:http2-post #:http2-head #:http2-put #:http2-delete)
  (:import-from #:balkort.http3 #:http3-request)
  (:export #:http-request
           #:http-get
           #:http-post
           #:http-head
           #:http-put
           #:http-delete
           #:http-request-async
           #:http1-request
           #:http2-request #:http2-get #:http2-post
           #:http2-head #:http2-put #:http2-delete
           #:http3-request))
