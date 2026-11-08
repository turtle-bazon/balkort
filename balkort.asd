(defsystem "balkort"
  :description "Unified async HTTP client facade over balkort-http1,
balkort-http2 and balkort-http3."
  :version "0.0.1.0"
  :author "turtle"
  :license "GPL-3.0"
  :depends-on ("balkort-resolve"
               "cl-cht"
               "balkort-http1"
               "balkort-http2"
               "balkort-http3")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "client")))))
