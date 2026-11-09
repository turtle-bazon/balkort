(defsystem "balkort-http3"
  :description "Async HTTP/3 client for balkort, over balkort-quic / cl-pnet-quic."
  :version "0.0.1.0"
  :license "GPL-3.0"
  :depends-on ("balkort-quic" "cl-pnet-quic" "cl-pnet" "balkort-resolve")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "http3-client")))))
