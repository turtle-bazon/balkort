(defsystem "balkort-tests"
  :description "Tests for the balkort HTTP client (HTTP/1 and HTTP/2)."
  :version "0.0.1.0"
  :license "GPL-3.0"
  :depends-on ("balkort" "pesekey" "cl-pnet-tls" "fiveam")
  :serial t
  :components ((:module "tests"
                :serial t
                :components ((:file "packages")
                             (:file "balkort-test")))))
