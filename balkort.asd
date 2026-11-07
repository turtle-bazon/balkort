(defsystem "balkort"
  :description "Async HTTP client library (HTTP/1 + HTTP/2) for pesekey, built on cl-pnet"
  :version "0.0.1.0"
  :author "turtle"
  :license "GPL-3.0"
  :depends-on ("cl-pnet"
               "cl-pnet-sockets"
               "cl-pnet-tls"
               "cl-http2"
               "bordeaux-threads")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "http1-client")
                             (:file "http2-client")
                             (:file "client")))))
