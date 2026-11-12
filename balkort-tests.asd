(defsystem "balkort-tests"
  :description "Tests for the balkort HTTP client (HTTP/1, HTTP/2 and HTTP/3)."
  :version "0.0.1.0"
  :license "GPL-3.0-or-later"
  :depends-on ("balkort" "pesekey" "cl-pnet-tls" "cl-pnet-quic" "cl-pnet-dns" "fiveam")
  :serial t
  :components ((:module "tests"
                :serial t
                :components ((:file "packages")
                             (:file "balkort-test")
                             (:file "repro-test")))))
