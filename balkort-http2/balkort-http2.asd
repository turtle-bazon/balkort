(defsystem "balkort-http2"
  :description "HTTP/2 primitives (HPACK, frame codec, stream state) plus an
async HTTP/2 client over CL-PNET. The primitives are shared with the pesekey
server; the client is the balkort request path."
  :version "0.0.1.0"
  :license "GPL-3.0"
  :depends-on ("flexi-streams" "cl-pnet" "cl-pnet-tls" "balkort-resolve" "cl-cht" "bordeaux-threads")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "hpack")
                             (:file "http2-frame")
                             (:file "http2-stream")
                             (:file "http2-client")))))
