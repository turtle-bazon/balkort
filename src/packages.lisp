(defpackage #:balkort.url
  (:use #:cl)
  (:export #:parse-url
           #:resolve-location
           #:same-origin-p
           #:default-port
           #:format-host
           #:format-host-port
           #:host-header-value
           #:url-absolute
           #:no-proxy-p
           #:proxy-for-url
           #:next-redirect-request))

;;; Protocol-specific packages (formerly balkort-http1/2/3 systems)

(defpackage #:balkort.http1
  (:use #:cl)
  (:export #:*request-handle*
           #:request-handle
           #:request-handle-p
           #:request-handle-cancelled
           #:note-request-abort
           #:proxy-authorization-header
           #:proxy-header-list
           #:proxy-connect-on-connection
           #:http1-request
           #:http1-request-on-client))

(defpackage #:balkort.h2
  (:use #:cl)
  (:export #:make-frame
           #:make-http2-frame
           #:encode-frame
           #:try-decode-frame
           #:decode-frame-header
           #:http2-frame-length
           #:http2-frame-type
           #:http2-frame-flags
           #:http2-frame-stream-id
           #:http2-frame-payload
           #:encode-settings
           #:decode-settings
           #:encode-goaway
           #:encode-window-update
           #:encode-ping
           #:encode-push-promise-frame
           #:+frame-data+
           #:+frame-settings+
           #:+frame-headers+
           #:+frame-window-update+
           #:+frame-goaway+
           #:+frame-ping+
           #:+frame-continuation+
           #:+frame-rst-stream+
           #:+flag-end-stream+
           #:+flag-end-headers+
           #:+flag-padded+
           #:+flag-priority+
           #:+settings-header-table-size+
           #:+settings-enable-push+
           #:+settings-max-concurrent-streams+
           #:+settings-initial-window-size+
           #:+settings-max-frame-size+
           #:+settings-max-header-list-size+
           #:+error-no-error+
           #:+error-protocol-error+
           #:+error-internal-error+
           #:+error-flow-control-error+
           #:+error-settings-timeout+
           #:+error-stream-closed+
           #:+error-frame-size-error+
           #:+error-refused-stream+
           #:+error-cancel+
           #:+error-compression-error+
           #:+error-connect-error+
           #:+error-enhance-your-calm+
           #:+error-inadequate-security+
           #:+error-http11-required+))

(defpackage #:balkort.hpack
  (:use #:cl)
  (:export #:make-hpack-context
           #:hpack-context-dynamic-table
           #:hpack-encode
           #:hpack-decode
           #:encode-headers
           #:encode-push-promise-frame
           #:decode-headers
           #:hpack-decoding-error
           #:hpack-error-offset
           #:hpack-error-reason
           #:dynamic-table-add
           #:dynamic-table-get
           #:dynamic-table-size
           #:dynamic-table-resize))

(defpackage #:balkort.h2stream
  (:use #:cl)
  (:import-from #:balkort.h2
                #:+frame-settings+
                #:+frame-window-update+
                #:+flag-end-stream+
                #:+settings-header-table-size+
                #:+settings-enable-push+
                #:+settings-max-concurrent-streams+
                #:+settings-initial-window-size+
                #:+settings-max-frame-size+
                #:+settings-max-header-list-size+
                #:encode-frame
                #:encode-settings
                #:encode-window-update
                #:make-frame)
  (:export #:http2-stream
           #:http2-stream-state
           #:http2-stream-headers
           #:http2-stream-data-buffer
           #:http2-stream-header-block
           #:http2-stream-responded
           #:http2-stream-local-window-size
           #:http2-stream-remote-window-size
           #:http2-stream-priority
           #:http2-stream-end-stream-received
           #:http2-stream-pending-data
           #:http2-connection
           #:http2-connection-streams
           #:http2-connection-local-settings
           #:http2-connection-remote-settings
           #:http2-connection-local-window-size
           #:http2-connection-remote-window-size
           #:http2-connection-max-frame-size
           #:peer-initial-window-size
           #:http2-connection-max-concurrent-streams
           #:http2-connection-hpack-encode-context
           #:http2-connection-hpack-decode-context
           #:make-http2-connection
           #:get-stream
           #:create-stream
           #:create-pushed-stream
           #:next-pushed-stream-id
           #:close-stream
           #:close-stream-if-finished
           #:encode-rst-stream-frame
           #:append-stream-body
           #:stream-limit-reached-p
           #:stream-receive-end-stream
           #:update-remote-window-size
           #:consume-local-window
           #:+stream-idle+
           #:+stream-open+
           #:+stream-half-closed-remote+
           #:+stream-half-closed-local+
           #:+stream-closed+
           #:*http2-stream-window-size*
           #:*http2-connection-window-size*
           #:*http2-server-push-enabled*))

(defpackage #:balkort.http2
  (:use #:cl)
  (:import-from #:balkort.h2)
  (:export #:http2-request #:http2-request-on-client
           #:h2-websocket-tunnel #:h2-tunnel-send #:h2-tunnel-close
           #:h2-tunnel-abort
           #:http2-get #:http2-post #:http2-head #:http2-put #:http2-delete))

(defpackage #:balkort.http3
  (:use #:cl)
  (:export #:http3-request))

;;; WebSocket client over HTTP/3 Extended CONNECT (RFC 9220)

(defpackage #:balkort.websocket
  (:use #:cl)
  (:export #:websocket-connect
           #:websocket-send-text
           #:websocket-send-binary
           #:websocket-send-ping
           #:websocket-close
           #:websocket-cancel
           #:websocket-buffered-amount
           #:ws
           #:ws-open
           #:ws-closed
           #:ws-subprotocol
           #:ws-buffered-amount))

;;; Unified client facade

(defpackage #:balkort
  (:use #:cl)
  (:import-from #:balkort.http1 #:http1-request
                #:*request-handle* #:request-handle #:request-handle-p
                #:request-handle-cancelled #:note-request-abort)
  (:import-from #:balkort.http2 #:http2-request
                #:http2-get #:http2-post #:http2-head #:http2-put #:http2-delete)
  (:import-from #:balkort.http3 #:http3-request)
  (:import-from #:balkort.websocket #:websocket-connect
                #:websocket-send-text #:websocket-send-binary
                #:websocket-send-ping #:websocket-close
                #:websocket-cancel #:websocket-buffered-amount)
  (:export #:http-request
           #:loop-of
           #:cancel-request
           #:request-handle
           #:request-handle-p
           #:request-handle-cancelled
           #:http-get
           #:http-post
           #:http-head
           #:http-put
           #:http-delete
           #:http-request-async
           #:http1-request
           #:http2-request #:http2-get #:http2-post
           #:http2-head #:http2-put #:http2-delete
           #:http3-request
           #:websocket-connect
           #:websocket-send-text
           #:websocket-send-binary
           #:websocket-send-ping
           #:websocket-close
           #:websocket-cancel
           #:websocket-buffered-amount))
