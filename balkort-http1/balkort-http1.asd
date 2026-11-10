(defsystem "balkort-http1"
  :description "Async HTTP/1.1 client over CL-PNET (plain and TLS)."
  :version "0.0.1.0"
  :license "GPL-3.0"
  :depends-on ("cl-pnet" "cl-pnet-tls" "balkort-resolve" "cl-cht" "bordeaux-threads" "cl-http1-codec")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "http1-client")))))
