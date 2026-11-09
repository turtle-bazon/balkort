(defsystem "balkort-quic"
  :description "Async QUIC client transport for balkort, over cl-pnet-quic."
  :version "0.0.1.0"
  :license "GPL-3.0"
  :depends-on ("cl-pnet-quic" "cl-pnet")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "quic")))))
