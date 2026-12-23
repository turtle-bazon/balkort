(defsystem "balkort"
  :description "Unified async HTTP client (HTTP/1.1, HTTP/2, HTTP/3) over cl-pnet."
  :version "0.0.1.1"
  :author "turtle"
  :license "GPL-3.0-or-later"
  :depends-on ("burzay"
               "cl-cht"
               "cl-pnet"
               "cl-pnet-tls"
               "cl-pnet-quic"
               "cl-pnet-http3"
               "cl-http1-codec"
               "cl-http2-codec"
               "cl-base64"
               "ironclad-unsafe"
               "cl-websocket-codec"
               "flexi-streams"
               "bordeaux-threads")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "url")
                             ;; HTTP proxy CONNECT helpers
                             (:file "proxy")
                             ;; HTTP/1.1 client
                             (:file "http1-client")
                             ;; HTTP/2 compatibility primitives (cl-http2-codec-backed)
                             (:file "http2-hpack-compat")
                             (:file "http2-frame-compat")
                             (:file "http2-stream-compat")
                             ;; HTTP/2 client
                             (:file "http2-client")
                             ;; HTTP/3 client
                             (:file "http3-client")
                             ;; WebSocket (protocol-agnostic core + transports)
                             (:file "websocket-core")
                             (:file "websocket-h1")
                             (:file "websocket")
                             ;; Unified facade
                             (:file "client")))))
