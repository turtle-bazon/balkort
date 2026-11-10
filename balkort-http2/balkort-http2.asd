(defsystem "balkort-http2"
  :description "HTTP/2 client over CL-PNET for balkort, with legacy
balkort.h2/hpack/h2stream compatibility APIs backed by cl-http2-codec."
  :version "0.0.1.0"
  :license "GPL-3.0"
  :depends-on ("cl-http2-codec" "flexi-streams" "cl-pnet" "cl-pnet-tls" "balkort-resolve" "cl-cht" "bordeaux-threads")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "hpack")
                             (:file "http2-frame")
                             (:file "http2-stream")
                             (:file "http2-client")))))
