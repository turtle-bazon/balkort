(defsystem "balkort-tests"
  :description "Tests for the balkort HTTP client (HTTP/1, HTTP/2 and HTTP/3)."
  :version "0.0.1.0"
  :license "GPL-3.0-or-later"
  :depends-on ("balkort" "cl-pnet-tls" "cl-pnet-quic" "cl-pnet-http3"
               "cl-pnet-http2" "cl-pnet-sockets" "cl-pnet-dns"
               "cl-http1-codec" "cl-http2-codec" "cl-websocket-codec"
               "cl-cht" "fiveam")
  :serial t
  :components ((:module "tests"
                :serial t
                :components ((:file "packages")
                             (:file "servers")
                             (:file "loop-helpers")
                             (:file "balkort-test")
                             (:file "repro-test")))))
