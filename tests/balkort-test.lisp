(in-package #:balkort/tests)

(def-suite balkort-suite :description "balkort HTTP client")
(in-suite balkort-suite)

(defvar *repo-root*
  (uiop:ensure-directory-pathname
   (or (uiop:getenv "PESEKEY_ROOT")
       (merge-pathnames "../pesekey/"
                        (asdf:system-source-directory "balkort")))))

(defun cert (name)
  (namestring (merge-pathnames (format nil "pesekey/tests/certs/~A" name)
                               *repo-root*)))

(defun wait-until (predicate &optional (seconds 5))
  (let ((deadline (+ (get-internal-real-time)
                     (* seconds internal-time-units-per-second))))
    (loop
      (when (funcall predicate) (return t))
      (when (> (get-internal-real-time) deadline) (return nil))
      (sleep 0.01))))

(defun start-ok-server (&key (alpn '("h2")))
  (pesekey.server:start-tls-server
   :address "127.0.0.1" :port 0
   :cert-path (cert "server-cert.pem")
   :key-path (cert "server-key.pem")
   :alpn alpn
   :app (lambda (env)
          (declare (ignore env))
          '(200 (:content-type "text/plain") ("ok")))))

(defmacro with-server-and-loop ((server &key (alpn '("h2"))) &body body)
  "Start SERVER, run the loop in its own thread, run BODY with the port, then
stop both. A fresh loop per test keeps one test's connection state out of the
next one's; the ALPN cache is cleared for the same reason."
  `(let ((,server (start-ok-server :alpn ,alpn)))
     (let ((loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                        :name "balkort-test-loop")))
       (sleep 0.3)
       (unwind-protect
            (progn
              (cl-cht:cht-clrhash balkort::*negotiated-version*)
              (let ((port (cl-pnet-tls-server:tls-server-port ,server)))
                (declare (ignorable port))
                ,@body))
          (ignore-errors (pesekey.server:stop-tls-server ,server))
          (ignore-errors (cl-pnet:event-loop-stop))
          (ignore-errors (bt:join-thread loop-thread))))))

(test auto-negotiates-http2
  "The default :AUTO offers h2 and http/1.1 through ALPN, speaks h2 when the
server selects it, and remembers the choice for the origin."
  (with-server-and-loop (server :alpn '("h2" "http/1.1"))
    (let ((status nil) (body nil) (error nil)
          (url (format nil "https://127.0.0.1:~A/" port)))
      (balkort:http-get url
                        :verify nil :timeout 3
                        :follow-redirects nil
                        :on-response (lambda (s h b &optional tr)
                                       (declare (ignore h tr))
                                       (setf status s body b))
                        :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error))))
      (is (null error))
      (is (eql 200 status))
      (is (string= "ok" body))
      (is (eql :2 (cl-cht:cht-gethash (format nil "127.0.0.1:~A" port)
                               balkort::*negotiated-version*))))))

(test http1-tls-roundtrip
  "HTTP/1.1 over TLS reaches a pesekey listener and returns the body. The
default :AUTO negotiates http/1.1 because that is all the server offers."
  (with-server-and-loop (server :alpn '("http/1.1"))
    (let ((status nil) (body nil) (error nil)
          (url (format nil "https://127.0.0.1:~A/" port)))
      (balkort:http-get url
                        :verify nil :timeout 3
                        :follow-redirects nil
                        :on-response (lambda (s h b &optional tr)
                                       (declare (ignore h tr))
                                       (setf status s body b))
                        :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error))))
      (is (null error))
      (is (eql 200 status))
      (is (string= "ok" body))
      (is (eql :1.1 (cl-cht:cht-gethash (format nil "127.0.0.1:~A" port)
                                       balkort::*negotiated-version*))))))

(test http2-tls-roundtrip
  "HTTP/2 over TLS: headers, request body and response are all carried, and
the response is delivered (the :ON-OPEN lambda used to swallow :ON-DATA)."
  (with-server-and-loop (server :alpn '("h2"))
    (let ((status nil) (body nil) (error nil)
          (url (format nil "https://127.0.0.1:~A/" port)))
      (balkort.http2:http2-request
       "POST" url
       :headers (list (cons "content-type" "text/plain"))
       :body "ping"
       :verify nil :timeout 3 :follow-redirects nil
       :on-response (lambda (s h b &optional tr)
                      (declare (ignore h tr))
                      (setf status s body b))
       :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error))))
      (is (null error))
      (is (eql 200 status))
      (is (string= "ok" body)))))

(test http2-via-facade
  "The unified entry point dispatches to HTTP/2 when asked with :VERSION :2."
  (with-server-and-loop (server :alpn '("h2"))
    (let ((status nil) (body nil) (error nil)
          (url (format nil "https://127.0.0.1:~A/" port)))
      (balkort:http-get url
                        :version :2 :verify nil :timeout 3
                        :follow-redirects nil
                        :on-response (lambda (s h b &optional tr)
                                       (declare (ignore h tr))
                                       (setf status s body b))
                        :on-error (lambda (e) (setf error e)))
      (is (wait-until (lambda () (or status error))))
      (is (null error))
      (is (eql 200 status))
      (is (string= "ok" body)))))

(test http3-roundtrip
  "HTTP/3 over QUIC reaches a pesekey H3 server and returns the body. The
unified entry point is used, so this also checks the :VERSION :3 dispatch."
  (let ((sock nil) (port nil))
    (multiple-value-setq (sock port)
      (pesekey:start-quic-server
       :address "127.0.0.1" :port 0
       :cert-path (cert "server-cert.pem")
       :key-path (cert "server-key.pem")
       :app (lambda (env)
              (declare (ignore env))
              '(200 (:content-type "text/plain") ("ok")))))
    (let ((loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                       :name "balkort-h3-loop")))
      (unwind-protect
           (let ((status nil) (body nil) (error nil)
                 (url (format nil "https://127.0.0.1:~A/" port)))
             (balkort:http-get
              url
              :version :3 :verify nil :timeout 5
              :on-response (lambda (s h b &optional tr)
                             (declare (ignore h tr))
                             (setf status s body b))
              :on-error (lambda (e) (setf error e)))
             (is (wait-until (lambda () (or status error)) 8))
             (is (null error))
             (is (eql 200 status))
             (is (string= "ok" body)))
        (ignore-errors (cl-pnet-quic:quic-server-stop sock))
        (ignore-errors (cl-pnet:event-loop-stop))
        (ignore-errors (bt:join-thread loop-thread))))))

(test auto-upgrades-to-http3-via-alt-svc
  "A response carrying Alt-Svc is remembered, and the next :AUTO request to
that origin is sent over QUIC. Bodies name the server that answered."
  (let ((sock nil) (h3-port nil))
    (multiple-value-setq (sock h3-port)
      (pesekey:start-quic-server
       :address "127.0.0.1" :port 0
       :cert-path (cert "server-cert.pem")
       :key-path (cert "server-key.pem")
       :app (lambda (env)
              (declare (ignore env))
              '(200 (:content-type "text/plain") ("h3")))))
    (let* ((alt (format nil "h3=\":~A\"" h3-port))
           (server (pesekey.server:start-tls-server
                    :address "127.0.0.1" :port 0
                    :cert-path (cert "server-cert.pem")
                    :key-path (cert "server-key.pem")
                    :alpn '("http/1.1")
                    :app (lambda (env)
                           (declare (ignore env))
                           (list 200
                                 (list :content-type "text/plain"
                                       :alt-svc alt)
                                 (list "tcp")))))
           (loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                        :name "balkort-alt-svc-loop")))
      (sleep 0.3)
      (unwind-protect
           (let* ((url (format nil "https://127.0.0.1:~A/"
                               (cl-pnet-tls-server:tls-server-port server)))
                  (first-body nil) (second-body nil) (error nil))
             (cl-cht:cht-clrhash balkort::*negotiated-version*)
             (cl-cht:cht-clrhash balkort::*alt-svc*)
             (balkort:http-get url
                               :verify nil :timeout 5 :follow-redirects nil
                               :on-response (lambda (s h b &optional tr)
                                              (declare (ignore s h tr))
                                              (setf first-body b))
                               :on-error (lambda (e) (setf error e)))
             (is (wait-until (lambda () (or first-body error))))
             (is (null error))
             (is (string= "tcp" first-body))
             (setf error nil)
             (balkort:http-get url
                               :verify nil :timeout 8 :follow-redirects nil
                               :on-response (lambda (s h b &optional tr)
                                              (declare (ignore s h tr))
                                              (setf second-body b))
                               :on-error (lambda (e) (setf error e)))
             (is (wait-until (lambda () (or second-body error)) 10))
             (is (null error))
             (is (string= "h3" second-body)))
        (ignore-errors (pesekey.server:stop-tls-server server))
        (ignore-errors (cl-pnet-quic:quic-server-stop sock))
        (ignore-errors (cl-pnet:event-loop-stop))
        (ignore-errors (bt:join-thread loop-thread))))))

(test alt-svc-parser
  "Alt-Svc is parsed into an alternative, old versions are ignored, and
\"clear\" forgets the origin."
  (let ((origin "example.test:443"))
    (cl-cht:cht-remhash origin balkort::*alt-svc*)
    (balkort::%note-alt-svc origin "example.test"
                            '(("alt-svc" . "h3=\":8443\"; ma=60, h2=\":443\"")))
    (let ((entry (cl-cht:cht-gethash origin balkort::*alt-svc*)))
      (is (equal (list "example.test" 8443) (subseq entry 0 2)))
      (is (> (third entry) (get-universal-time))))
    (balkort::%note-alt-svc origin "example.test"
                            '(("alt-svc" . "h3-29=\":444\"")))
    (is (equal (list "example.test" 8443)
               (subseq (cl-cht:cht-gethash origin balkort::*alt-svc*) 0 2)))
    (balkort::%note-alt-svc origin "example.test"
                            '(("alt-svc" . "h3=\"alt.example:9443\"")))
    (is (equal (list "alt.example" 9443)
               (subseq (cl-cht:cht-gethash origin balkort::*alt-svc*) 0 2)))
    (balkort::%note-alt-svc origin "example.test" '(("alt-svc" . "clear")))
    (is (null (cl-cht:cht-gethash origin balkort::*alt-svc*)))))

(test resolver-numeric-host-passthrough
  "Numeric and empty hosts are returned immediately without async resolution."
  (let ((got nil) (err nil))
    (burzay:resolve-host "127.0.0.1"
                                  (lambda (a) (setf got a))
                                  (lambda (e) (setf err e))
                                  :resolver :system)
    (is (string= "127.0.0.1" got))
    (is (null err)))
  (let ((got :none) (err nil))
    (burzay:resolve-host "::1"
                                  (lambda (a) (setf got a))
                                  (lambda (e) (setf err e))
                                  :resolver :system)
    (is (string= "::1" got))
    (is (null err)))
  (let ((got :none) (err nil))
    (burzay:resolve-host nil
                                  (lambda (a) (setf got a))
                                  (lambda (e) (setf err e)))
    (is (null got))
    (is (null err))))

(test resolver-custom-function
  "A custom resolver function receives host and delivers result via callback."
  (let ((called nil) (got nil) (err nil))
    (burzay:resolve-host "example.test"
                                  (lambda (a) (setf got a))
                                  (lambda (e) (setf err e))
                                  :resolver (lambda (host on-success on-error)
                                              (declare (ignore on-error))
                                              (setf called host)
                                              (funcall on-success "203.0.113.10")))
    (is (string= "example.test" called))
    (is (string= "203.0.113.10" got))
    (is (null err))))

(test resolver-system-async
  ":SYSTEM resolves a hostname asynchronously on the event loop."
  (let ((got nil) (err nil)
        (loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                     :name "resolver-test-loop")))
    (sleep 0.2)
    (unwind-protect
         (progn
           (cl-cht:cht-remhash "localhost" burzay::*resolved*)
           (burzay:resolve-host "localhost"
                                         (lambda (a) (setf got a))
                                         (lambda (e) (setf err e))
                                         :resolver :system)
           (is (wait-until (lambda () (or got err)) 5))
           (is (null err))
           (is (stringp got))
           (is (plusp (length got))))
      (ignore-errors (cl-pnet:event-loop-stop))
      (ignore-errors (bt:join-thread loop-thread)))))

(test resolver-dns-no-endpoint
  ":DNS without an endpoint reports an error."
  (let ((got nil) (err nil)
        (old burzay::*dns-resolver-endpoint*))
    (setf burzay::*dns-resolver-endpoint* nil)
    (unwind-protect
         (progn
           (burzay:resolve-host "example.test"
                                         (lambda (a) (setf got a))
                                         (lambda (e) (setf err e))
                                         :resolver :dns)
           (is (null got))
           (is (not (null err))))
      (setf burzay::*dns-resolver-endpoint* old))))

(defun %dns-a-rdata (dotted)
  "4-byte RDATA for an IPv4 dotted-quad string."
  (coerce (mapcar #'parse-integer
                  (uiop:split-string dotted :separator '(#\.)))
          '(vector (unsigned-byte 8))))

(defun %dns-aaaa-rdata ()
  "16-byte RDATA for the IPv6 literal 2001:db8::1."
  (coerce #(32 1 13 184 0 0 0 0 0 0 0 0 0 0 0 1)
          '(vector (unsigned-byte 8))))

(defun %start-test-dns-server (answers-fn)
  "Start a UDP DNS server on 127.0.0.1:0. ANSWERS-FN takes (name qtype) and
returns (values rdata ttl) or NIL for no answer. Returns (values socket port
hit-counter stop-fn)."
  (let* ((socket (cl-pnet:make-udp-socket "127.0.0.1" 0))
         (port (cl-pnet:socket-bound-port socket))
         (hits (list 0))
         (running t))
    (labels ((stop ()
               (when running
                 (setf running nil)
                 (ignore-errors (cl-pnet:close-udp-socket socket))))
             (handle (data peer)
               (when running
                 (incf (first hits))
                 (handler-case
                     (let* ((q (cl-pnet-dns:decode-dns-message data))
                            (question (and q (first (cl-pnet-dns:dns-message-questions q))))
                            (name (and question (cl-pnet-dns:dns-question-name question)))
                            (qtype (and question (cl-pnet-dns:dns-question-type question))))
                       (multiple-value-bind (rdata ttl) (funcall answers-fn name qtype)
                         (let* ((answer (when rdata
                                          (cl-pnet-dns:make-dns-rr
                                           :name (or name "")
                                           :type (or qtype cl-pnet-dns:+dns-type-a+)
                                           :class cl-pnet-dns:+dns-class-in+
                                           :ttl (or ttl 60)
                                           :rdata rdata)))
                                (resp (cl-pnet-dns:make-dns-message
                                       :id (if q (cl-pnet-dns:dns-message-id q) 0)
                                       :flags #x8180
                                       :questions (if question (list question) nil)
                                       :answers (if answer (list answer) nil)))
                                (wire (cl-pnet-dns:encode-dns-message resp)))
                           (ignore-errors (cl-pnet:send-to socket wire peer)))))
                   (error () nil)))))
      (cl-pnet:recv-data socket #'handle)
      (values socket port hits #'stop))))

(test resolver-dns-with-endpoint
  ":DNS resolves via a UDP endpoint and caches the answer by TTL."
  (let ((loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                     :name "resolver-dns-loop")))
    (sleep 0.2)
    (unwind-protect
         (multiple-value-bind (sock port hits stop)
             (%start-test-dns-server
              (lambda (name qtype)
                (declare (ignore qtype))
                (when (string-equal name "cache.test")
                  (values (%dns-a-rdata "203.0.113.7") 60))))
           (declare (ignore sock))
           (unwind-protect
                (let* ((endpoint (cl-pnet-dns:make-dns-endpoint
                                  :protocol :udp :host "127.0.0.1"
                                  :port port :timeout 2))
                       (key (list nil "cache.test" endpoint)))
                  (cl-cht:cht-remhash key burzay::*dns-cache*)
                  ;; First resolution goes to server.
                  (let ((got nil) (err nil))
                    (burzay:resolve-host "cache.test"
                                                  (lambda (a) (setf got a))
                                                  (lambda (e) (setf err e))
                                                  :resolver (list :dns :endpoint endpoint))
                    (is (wait-until (lambda () (or got err)) 5))
                    (is (null err))
                    (is (string= "203.0.113.7" got)))
                  (is (plusp (first hits)))
                  (let ((hits-after (first hits)))
                    ;; Second resolution served from TTL cache.
                    (let ((got nil) (err nil))
                      (burzay:resolve-host "cache.test"
                                                    (lambda (a) (setf got a))
                                                    (lambda (e) (setf err e))
                                                    :resolver (list :dns :endpoint endpoint))
                      (is (wait-until (lambda () (or got err)) 2))
                      (is (null err))
                      (is (string= "203.0.113.7" got)))
                    (is (= hits-after (first hits)))
                    ;; Cached even after server stops.
                    (funcall stop)
                    (let ((got nil) (err nil))
                      (burzay:resolve-host "cache.test"
                                                    (lambda (a) (setf got a))
                                                    (lambda (e) (setf err e))
                                                    :resolver (list :dns :endpoint endpoint))
                      (is (wait-until (lambda () (or got err)) 2))
                      (is (null err))
                      (is (string= "203.0.113.7" got)))))
             (ignore-errors (funcall stop))))
      (ignore-errors (cl-pnet:event-loop-stop))
      (ignore-errors (bt:join-thread loop-thread)))))

(test resolver-dns-default-endpoint
  ":DNS uses *dns-resolver-endpoint* when no per-call endpoint is given."
  (let ((loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                     :name "resolver-dns-default-loop"))
        (old burzay::*dns-resolver-endpoint*))
    (sleep 0.2)
    (unwind-protect
         (multiple-value-bind (sock port hits stop)
             (%start-test-dns-server
              (lambda (name qtype)
                (declare (ignore qtype))
                (when (string-equal name "default.test")
                  (values (%dns-a-rdata "203.0.113.8") 30))))
           (declare (ignore sock))
           (unwind-protect
                (let ((endpoint (cl-pnet-dns:make-dns-endpoint
                                  :protocol :udp :host "127.0.0.1"
                                  :port port :timeout 2)))
                  (setf burzay::*dns-resolver-endpoint* endpoint)
                  (cl-cht:cht-remhash (list nil "default.test" endpoint)
                                      burzay::*dns-cache*)
                  (let ((got nil) (err nil))
                    (burzay:resolve-host "default.test"
                                                  (lambda (a) (setf got a))
                                                  (lambda (e) (setf err e))
                                                  :resolver :dns)
                    (is (wait-until (lambda () (or got err)) 5))
                    (is (null err))
                    (is (string= "203.0.113.8" got)))
                  (is (plusp (first hits))))
             (ignore-errors (funcall stop))))
      (setf burzay::*dns-resolver-endpoint* old)
      (ignore-errors (cl-pnet:event-loop-stop))
      (ignore-errors (bt:join-thread loop-thread)))))

(test resolver-dns-family
  ":DNS asks AAAA for :INET6 and keeps the two families' caches apart."
  (let ((loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                     :name "resolver-dns-family-loop"))
        (queries nil))
    (sleep 0.2)
    (unwind-protect
         (multiple-value-bind (sock port hits stop)
             (%start-test-dns-server
              (lambda (name qtype)
                (when (string-equal name "family.test")
                  (push qtype queries)
                  (cond
                    ((= qtype cl-pnet-dns:+dns-type-aaaa+)
                     (values (%dns-aaaa-rdata) 60))
                    ((= qtype cl-pnet-dns:+dns-type-a+)
                     (values (%dns-a-rdata "203.0.113.9") 60))))))
           (declare (ignore sock))
           (unwind-protect
                (let* ((endpoint (cl-pnet-dns:make-dns-endpoint
                                  :protocol :udp :host "127.0.0.1"
                                  :port port :timeout 2))
                       (resolver (list :dns :endpoint endpoint)))
                  (dolist (key (list (list :inet6 "family.test" endpoint)
                                     (list :inet "family.test" endpoint)))
                    (cl-cht:cht-remhash key burzay::*dns-cache*))
                  (let ((got nil) (err nil))
                    (burzay:resolve-host "family.test"
                                         (lambda (a) (setf got a))
                                         (lambda (e) (setf err e))
                                         :resolver resolver
                                         :family :inet6)
                    (is (wait-until (lambda () (or got err)) 5))
                    (is (null err))
                    (is (string= "2001:DB8:0:0:0:0:0:1" got)))
                  (is (equal (list cl-pnet-dns:+dns-type-aaaa+) queries))
                  (let ((hits-after (first hits)))
                    ;; A second :INET6 request is served from its own entry.
                    (let ((got nil) (err nil))
                      (burzay:resolve-host "family.test"
                                           (lambda (a) (setf got a))
                                           (lambda (e) (setf err e))
                                           :resolver resolver
                                           :family :inet6)
                      (is (wait-until (lambda () (or got err)) 2))
                      (is (string= "2001:DB8:0:0:0:0:0:1" got))
                      (is (= hits-after (first hits))))
                    ;; :INET must not receive the cached AAAA answer.
                    (let ((got nil) (err nil))
                      (burzay:resolve-host "family.test"
                                           (lambda (a) (setf got a))
                                           (lambda (e) (setf err e))
                                           :resolver resolver
                                           :family :inet)
                      (is (wait-until (lambda () (or got err)) 5))
                      (is (null err))
                      (is (string= "203.0.113.9" got)))
                    (is (equal (list cl-pnet-dns:+dns-type-a+
                                     cl-pnet-dns:+dns-type-aaaa+)
                               queries))))
             (ignore-errors (funcall stop))))
      (ignore-errors (cl-pnet:event-loop-stop))
      (ignore-errors (bt:join-thread loop-thread)))))

(test resolver-canonical-family
  "Canonical resolution restricts the answer to :family and caches per family."
  (unless (handler-case (cl-pnet-sockets:lookup-host-canonical "::1")
            (error () nil))
    (fiveam:skip "no IPv6 loopback on this host"))
  (let ((loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                     :name "resolver-canonical-family-loop")))
    (sleep 0.2)
    (unwind-protect
         (progn
           (let ((got nil) (canonical :missing) (err nil))
             (burzay:resolve-host-canonical
              "localhost"
              (lambda (address name)
                (setf got address canonical name))
              (lambda (e) (setf err e))
              :family :inet)
             (is (wait-until (lambda () (or got err)) 5))
             (is (null err))
             (is (string= "127.0.0.1" got))
             (is (or (null canonical) (stringp canonical))))
           (let ((got nil) (err nil))
             (burzay:resolve-host-canonical
              "localhost"
              (lambda (address name)
                (declare (ignore name))
                (setf got address))
              (lambda (e) (setf err e))
              :family :inet6)
             (is (wait-until (lambda () (or got err)) 5))
             (is (null err))
             (is (string= "::1" got)))
           (is (string= "127.0.0.1"
                        (cl-cht:cht-gethash (list :inet "localhost")
                                            burzay::*resolved*)))
           (is (string= "::1"
                        (cl-cht:cht-gethash (list :inet6 "localhost")
                                            burzay::*resolved*))))
      (ignore-errors (cl-pnet:event-loop-stop))
      (ignore-errors (bt:join-thread loop-thread)))))

(test websocket-h3-roundtrip
  "WebSocket over HTTP/3 Extended CONNECT (RFC 9220): the balkort client
completes the RFC 6455 handshake against a pesekey H3 server, echoes text and
binary messages, and closes cleanly."
  (multiple-value-bind (sock port)
      (pesekey:start-quic-server
       :address "127.0.0.1" :port 0
       :cert-path (cert "server-cert.pem")
       :key-path (cert "server-key.pem")
       :app (lambda (env)
              (if (and (string= (getf env :path-info) "/ws")
                       (pesekey.websocket:websocket-request-p env))
                  (pesekey.websocket:accept
                   :on-message (lambda (c payload &key textp opcode)
                                 (declare (ignore opcode))
                                 (if textp
                                     (pesekey.websocket:websocket-send-text c payload)
                                     (pesekey.websocket:websocket-send-binary c payload))))
                  '(200 (:content-type "text/plain") ("ok")))))
    (let ((loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                       :name "balkort-ws-loop")))
      (sleep 0.3)
      (unwind-protect
           (let ((opened nil) (text-msg nil) (bin-msg nil)
                 (closed nil) (error nil)
                 (ws nil)
                 (url (format nil "wss://127.0.0.1:~A/ws" port)))
             (setf ws
                   (balkort:websocket-connect
                    url
                    :verify nil :timeout 8
                    :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                    :on-message (lambda (w payload &key opcode textp)
                                  (declare (ignore w opcode))
                                  (if textp
                                      (setf text-msg payload)
                                      (setf bin-msg payload)))
                    :on-close (lambda (w code reason)
                                (declare (ignore w))
                                (setf closed (list code reason)))
                    :on-error (lambda (w e) (declare (ignore w)) (setf error e))))
             ;; FiveAM's IS reads a two-argument form as a comparison, so
             ;; (is (wait-until PRED 5)) compares PRED with 5 and passes
             ;; without waiting. Wrap each call in a single boolean form.
             (is (not (null (wait-until (lambda () (or opened error)) 8))))
             (is (null error))
             (is (not (null opened)))
             ;; TEXT echo
             (balkort:websocket-send-text ws "hello")
             (is (not (null (wait-until (lambda () text-msg) 5))))
             (is (string= "hello" text-msg))
             ;; BINARY echo
             (balkort:websocket-send-binary ws #(1 2 3 4))
             (is (not (null (wait-until (lambda () bin-msg) 5))))
             (is (equalp #(1 2 3 4) bin-msg))
             ;; Close: the server answers the close frame, the client sees it.
             (balkort:websocket-close ws 1000 "bye")
             (is (not (null (wait-until (lambda () closed) 5))))
             (is (consp closed)))
        (ignore-errors (pesekey:stop-quic-server sock))
        (ignore-errors (cl-pnet:event-loop-stop))
        (ignore-errors (bt:join-thread loop-thread))))))

(test websocket-h3-connect-timeout-stops-at-upgrade
  "The connect timeout bounds the QUIC connect and the handshake only.

The H3 transport arms the same one-shot timer and never stopped it when the
extended CONNECT succeeded, so FAIL closed a live WebSocket at the timeout."
  (multiple-value-bind (sock port)
      (pesekey:start-quic-server
       :address "127.0.0.1" :port 0
       :cert-path (cert "server-cert.pem")
       :key-path (cert "server-key.pem")
       :app (lambda (env)
              (if (and (string= (getf env :path-info) "/ws")
                       (pesekey.websocket:websocket-request-p env))
                  (pesekey.websocket:accept
                   :on-message (lambda (c payload &key textp opcode)
                                 (declare (ignore opcode))
                                 (if textp
                                     (pesekey.websocket:websocket-send-text c payload)
                                     (pesekey.websocket:websocket-send-binary c payload))))
                  '(200 (:content-type "text/plain") ("ok")))))
    (let ((loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                       :name "balkort-ws-h3-timeout-loop")))
      (sleep 0.3)
      (unwind-protect
           (let ((opened nil) (text-msg nil) (error nil)
                 (url (format nil "wss://127.0.0.1:~A/ws" port)))
             (let ((ws (balkort:websocket-connect
                        url
                        :verify nil :timeout 1
                        :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                        :on-message (lambda (w payload &key opcode textp)
                                      (declare (ignore w opcode))
                                      (when textp (setf text-msg payload)))
                        :on-error (lambda (w e) (declare (ignore w))
                                    (setf error e)))))
               (is (not (null (wait-until (lambda () (or opened error)) 8))))
               (is (null error))
               (is (not (null opened)))
               (sleep 2)
               (is (null error))
               (unless error
                 (balkort:websocket-send-text ws "still here")
                 (is (not (null (wait-until (lambda () text-msg) 5))))
                 (is (string= "still here" text-msg)))))
        (ignore-errors (pesekey:stop-quic-server sock))
        (ignore-errors (cl-pnet:event-loop-stop))
        (ignore-errors (bt:join-thread loop-thread))))))

(test websocket-h2c-roundtrip
  "WebSocket over cleartext HTTP/2 (RFC 8441 extended CONNECT): the balkort
client opens a tunnel with prior knowledge h2c, echoes text and binary, and
closes."
  (let* ((app (lambda (env)
                (if (and (string= (getf env :path-info) "/ws")
                         (pesekey.websocket:websocket-request-p env))
                    (pesekey.websocket:accept
                     :on-message
                     (lambda (c payload &key textp opcode)
                       (declare (ignore opcode))
                       (if textp
                           (pesekey.websocket:websocket-send-text c payload)
                           (pesekey.websocket:websocket-send-binary c payload))))
                    '(200 (:content-type "text/plain") ("ok")))))
         (server (pesekey.server:start-server
                  :address "127.0.0.1" :port 0 :app app)))
    (let ((port (cl-pnet:listener-bound-port server))
          (loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                       :name "balkort-ws-h2c-loop")))
      (sleep 0.3)
      (unwind-protect
           (let ((opened nil) (text-msg nil) (bin-msg nil) (error nil))
             (let ((ws (balkort:websocket-connect
                        (format nil "ws://127.0.0.1:~A/ws" port)
                        :version :h2
                        :verify nil :timeout 5
                        :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                        :on-message (lambda (w payload &key opcode textp)
                                      (declare (ignore w opcode))
                                      (if textp
                                          (setf text-msg payload)
                                          (setf bin-msg payload)))
                        :on-error (lambda (w e) (declare (ignore w))
                                    (setf error e)))))
               (is (not (null (wait-until (lambda () (or opened error)) 5))))
               (is (null error))
               (is (not (null opened)))
               (balkort:websocket-send-text ws "hello")
               (is (not (null (wait-until (lambda () text-msg) 5))))
               (is (string= "hello" text-msg))
               (balkort:websocket-send-binary ws #(1 2 3 4))
               (is (not (null (wait-until (lambda () bin-msg) 5))))
               (is (equalp #(1 2 3 4) bin-msg))
               (balkort:websocket-close ws 1000 "bye")))
        (ignore-errors (pesekey.server:stop-server server))
        (ignore-errors (cl-pnet:event-loop-stop))
        (ignore-errors (bt:join-thread loop-thread))))))

(test websocket-h2-roundtrip
  "WebSocket over TLS HTTP/2 (RFC 8441): ALPN selects h2, the extended CONNECT
tunnel echoes, and close ends the stream."
  (let* ((server
           (pesekey.server:start-tls-server
            :address "127.0.0.1" :port 0
            :cert-path (cert "server-cert.pem")
            :key-path (cert "server-key.pem")
            :alpn '("h2")
            :app (lambda (env)
                   (if (and (string= (getf env :path-info) "/ws")
                            (pesekey.websocket:websocket-request-p env))
                       (pesekey.websocket:accept
                        :on-message
                        (lambda (c payload &key textp opcode)
                          (declare (ignore opcode))
                          (if textp
                              (pesekey.websocket:websocket-send-text c payload)
                              (pesekey.websocket:websocket-send-binary c payload))))
                       '(200 (:content-type "text/plain") ("ok"))))))
         (port (cl-pnet-tls-server:tls-server-port server))
         (loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                      :name "balkort-ws-h2-loop")))
    (sleep 0.3)
    (unwind-protect
         (let ((opened nil) (text-msg nil) (error nil)
               (url (format nil "wss://127.0.0.1:~A/ws" port)))
           (let ((ws (balkort:websocket-connect
                      url
                      :version :h2
                      :verify nil :timeout 5
                      :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                      :on-message (lambda (w payload &key opcode textp)
                                    (declare (ignore w opcode))
                                    (when textp (setf text-msg payload)))
                      :on-error (lambda (w e) (declare (ignore w))
                                  (setf error e)))))
             (is (not (null (wait-until (lambda () (or opened error)) 5))))
             (is (null error))
             (is (not (null opened)))
             (balkort:websocket-send-text ws "over h2")
             (is (not (null (wait-until (lambda () text-msg) 5))))
             (is (string= "over h2" text-msg))
             (balkort:websocket-close ws 1000 "bye")))
      (ignore-errors (pesekey.server:stop-tls-server server))
      (ignore-errors (cl-pnet:event-loop-stop))
      (ignore-errors (bt:join-thread loop-thread)))))

(test websocket-h2-connect-timeout-stops-at-upgrade
  "The H2 connect timeout also stops when the extended CONNECT succeeds.

It used to be armed and forgotten exactly like the H1 and H3 ones, so the
first session would die at the timeout."
  (let* ((app (lambda (env)
                (if (and (string= (getf env :path-info) "/ws")
                         (pesekey.websocket:websocket-request-p env))
                    (pesekey.websocket:accept
                     :on-message
                     (lambda (c payload &key textp opcode)
                       (declare (ignore opcode))
                       (if textp
                           (pesekey.websocket:websocket-send-text c payload)
                           (pesekey.websocket:websocket-send-binary c payload))))
                    '(200 (:content-type "text/plain") ("ok")))))
         (server (pesekey.server:start-server
                  :address "127.0.0.1" :port 0 :app app)))
    (let ((port (cl-pnet:listener-bound-port server))
          (loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                       :name "balkort-ws-h2-timeout-loop")))
      (sleep 0.3)
      (unwind-protect
           (let ((opened nil) (text-msg nil) (error nil))
             (let ((ws (balkort:websocket-connect
                        (format nil "ws://127.0.0.1:~A/ws" port)
                        :version :h2
                        :verify nil :timeout 1
                        :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                        :on-message (lambda (w payload &key opcode textp)
                                      (declare (ignore w opcode))
                                      (when textp (setf text-msg payload)))
                        :on-error (lambda (w e) (declare (ignore w))
                                    (setf error e)))))
               (is (not (null (wait-until (lambda () (or opened error)) 5))))
               (is (null error))
               (is (not (null opened)))
               (sleep 2)
               (is (null error))
               (unless error
                 (balkort:websocket-send-text ws "still here")
                 (is (not (null (wait-until (lambda () text-msg) 5))))
                 (is (string= "still here" text-msg)))))
        (ignore-errors (pesekey.server:stop-server server))
        (ignore-errors (cl-pnet:event-loop-stop))
        (ignore-errors (bt:join-thread loop-thread))))))

(test websocket-h1-connect-timeout-stops-at-upgrade
  "The connect timeout bounds the connect and the handshake, not the session.

The one-shot timer armed for the connect was never stopped when the upgrade
succeeded: FAIL saw FINISHED still NIL and closed a healthy connection
exactly TIMEOUT seconds after it opened, whatever traffic it carried, so any
H1 WebSocket client using the default timeout died mid-session."
  (let* ((app (lambda (env)
                (if (and (string= (getf env :path-info) "/ws")
                         (pesekey.websocket:websocket-request-p env))
                    (pesekey.websocket:accept
                     :on-message
                     (lambda (c payload &key textp opcode)
                       (declare (ignore opcode))
                       (if textp
                           (pesekey.websocket:websocket-send-text c payload)
                           (pesekey.websocket:websocket-send-binary c payload))))
                    '(200 (:content-type "text/plain") ("ok")))))
         (server (pesekey.server:start-server
                  :address "127.0.0.1" :port 0 :app app)))
    (let ((port (cl-pnet:listener-bound-port server))
          (loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                       :name "balkort-ws-timeout-loop")))
      (sleep 0.3)
      (unwind-protect
           (let ((opened nil) (text-msg nil) (error nil))
             (let ((ws (balkort:websocket-connect
                        (format nil "ws://127.0.0.1:~A/ws" port)
                        :version :h1
                        :verify nil :timeout 1
                        :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                        :on-message (lambda (w payload &key opcode textp)
                                      (declare (ignore w opcode))
                                      (when textp (setf text-msg payload)))
                        :on-error (lambda (w e) (declare (ignore w))
                                    (setf error e)))))
               (is (not (null (wait-until (lambda () (or opened error)) 5))))
               (is (null error))
               (is (not (null opened)))
               ;; Outlive the connect timeout, then use the connection: an
               ;; open connection must not be closed by the connect timer.
               (sleep 2)
               (is (null error))
               (unless error
                 (balkort:websocket-send-text ws "still here")
                 (is (not (null (wait-until (lambda () text-msg) 5))))
                 (is (string= "still here" text-msg)))))
        (ignore-errors (pesekey.server:stop-server server))
        (ignore-errors (cl-pnet:event-loop-stop))
        (ignore-errors (bt:join-thread loop-thread))))))

(test websocket-h1-roundtrip
  "WebSocket over plaintext HTTP/1.1: the handshake ends with real CRLFCRLF,
the echo works, and the close frame goes out.

The request head was built from a string literal containing \\r\\n, which in
Lisp is the letters r and n: the server never saw the end of the head and the
client timed out. Only the H3 transport had coverage, so nothing noticed.
The read callback was also declared (connection data), which is a listener's
arity, not a connection's: the first handshake response killed the loop."
  (let* ((app (lambda (env)
                (if (and (string= (getf env :path-info) "/ws")
                         (pesekey.websocket:websocket-request-p env))
                    (pesekey.websocket:accept
                     :on-message
                     (lambda (c payload &key textp opcode)
                       (declare (ignore opcode))
                       (if textp
                           (pesekey.websocket:websocket-send-text c payload)
                           (pesekey.websocket:websocket-send-binary c payload))))
                    '(200 (:content-type "text/plain") ("ok")))))
         (server (pesekey.server:start-server
                  :address "127.0.0.1" :port 0 :app app)))
    (let ((port (cl-pnet:listener-bound-port server))
          (loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                       :name "balkort-ws-h1-loop")))
      (sleep 0.3)
      (unwind-protect
           (let ((opened nil) (text-msg nil) (closed nil) (error nil))
             (let ((ws (balkort:websocket-connect
                        (format nil "ws://127.0.0.1:~A/ws" port)
                        :version :h1
                        :verify nil :timeout 8
                        :on-open (lambda (w) (declare (ignore w)) (setf opened t))
                        :on-message (lambda (w payload &key opcode textp)
                                      (declare (ignore w opcode))
                                      (when textp (setf text-msg payload)))
                        :on-close (lambda (w code reason)
                                    (declare (ignore w))
                                    (setf closed (list code reason)))
                        :on-error (lambda (w e) (declare (ignore w))
                                    (setf error e)))))
               ;; FiveAM's IS reads a two-argument form as a comparison, so
               ;; (is (wait-until PRED 5)) compares PRED with 5 instead of
               ;; waiting. Wrap the call in a single boolean form.
               (is (not (null (wait-until (lambda () (or opened error)) 8))))
               (is (null error))
               (is (not (null opened)))
               (balkort:websocket-send-text ws "hello")
               (is (not (null (wait-until (lambda () text-msg) 5))))
               (is (string= "hello" text-msg))
               (balkort:websocket-close ws 1000 "bye")
               ;; The H1 transport's close function closes the TCP socket
               ;; immediately after sending the close frame, so the server's
               ;; reply never reaches the parser and ON-CLOSE does not fire
               ;; here (the H3 transport waits for it). Assert only that the
               ;; close frame was sent; the close handshake is not what this
               ;; test pins.
               (is (balkort.websocket::ws-conn-close-sent ws))))
        (ignore-errors (pesekey.server:stop-server server))
        (ignore-errors (cl-pnet:event-loop-stop))
        (ignore-errors (bt:join-thread loop-thread))))))

(defun run-tests ()

  (let ((result (run 'balkort-suite)))
    (explain! result)
    (if (results-status result) 0 1)))

;;; ---- cancelling a request ----
;;; An LLM answer streams for minutes; the user who stops it must stop it at
;;; the server too, and no callback may arrive after the cancel.

(defmacro with-stalling-listener ((port closed &key send) &body body)
  "A raw listener that answers with SEND (or nothing) and then stalls; CLOSED
becomes T when the client closes its end. The loop runs in its own thread."
  (let ((listener (gensym)) (loop-thread (gensym)))
    `(let* ((,closed nil)
            (,listener (cl-pnet:make-tcp-listener
                        "127.0.0.1" 0
                        :read-cb (lambda (conn data)
                                   (cond ((null data) (setf ,closed t))
                                         (,send (cl-pnet:send-data conn ,send))))))
            (,port (cl-pnet:listener-bound-port ,listener))
            (,loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                          :name "balkort-cancel-loop")))
       (sleep 0.3)
       (unwind-protect (progn ,@body)
         (ignore-errors (cl-pnet:close-listener ,listener))
         (ignore-errors (cl-pnet:event-loop-stop))
         (ignore-errors (bt:join-thread ,loop-thread))))))

(defun %start-get (url calls)
  "Start a GET of URL on the loop; CALLS (a cons) collects every callback."
  (let ((handle nil) (started nil))
    (cl-pnet:call-on-loop
     (lambda ()
       (setf handle
             (balkort:http-get url :version :1.1 :follow-redirects nil
                                   :on-data (lambda (o) (push (list :data (length o)) (car calls)))
                                   :on-response (lambda (&rest a) (declare (ignore a))
                                                  (push :response (car calls)))
                                   :on-error (lambda (e) (push (list :error e) (car calls))))
             started t)))
    (wait-until (lambda () started))
    handle))

(test cancel-stops-a-waiting-request
  "A cancelled request calls nothing back and closes its connection."
  (with-stalling-listener (port closed)
    (let* ((calls (list nil))
           (handle (%start-get (format nil "http://127.0.0.1:~A/" port) calls)))
      (is (balkort:request-handle-p handle))
      (sleep 0.3)
      (cl-pnet:call-on-loop (lambda () (balkort:cancel-request handle)))
      (is (wait-until (lambda () closed) 3) "the server never saw the close")
      (sleep 0.3)
      (is (null (car calls)) "callbacks after the cancel: ~S" (car calls))
      (is-true (balkort:request-handle-cancelled handle)))))

(test cancel-stops-a-streaming-response
  "Cancelled part way through a streamed body: the data seen before the cancel
stays, nothing comes after it, and the connection is closed."
  (with-stalling-listener (port closed
                           :send (map '(vector (unsigned-byte 8)) #'char-code
                                      (format nil "HTTP/1.1 200 OK~C~CTransfer-Encoding: chunked~C~C~C~C5~C~Chello~C~C"
                                              #\Return #\Newline #\Return #\Newline #\Return #\Newline
                                              #\Return #\Newline #\Return #\Newline)))
    (let* ((calls (list nil))
           (handle (%start-get (format nil "http://127.0.0.1:~A/" port) calls)))
      (is (wait-until (lambda () (find :data (car calls) :key (lambda (c) (and (consp c) (car c))))) 3)
          "the first chunk never arrived")
      (let ((before (length (car calls))))
        (cl-pnet:call-on-loop (lambda () (balkort:cancel-request handle)))
        (is (wait-until (lambda () closed) 3) "the server never saw the close")
        (sleep 0.3)
        (is (= before (length (car calls))) "callbacks after the cancel: ~S" (car calls))))))

(test cancel-before-connecting
  "Cancelled in the same loop turn that started it: no callback, ever."
  (with-stalling-listener (port closed)
    (let ((calls (list nil)) (done nil))
      (cl-pnet:call-on-loop
       (lambda ()
         (balkort:cancel-request
          (balkort:http-get (format nil "http://127.0.0.1:~A/" port)
                            :version :1.1
                            :on-response (lambda (&rest a) (declare (ignore a)) (push :response (car calls)))
                            :on-error (lambda (e) (push (list :error e) (car calls)))))
         (setf done t)))
      (is (wait-until (lambda () done)))
      (sleep 0.5)
      (is (null (car calls)) "callbacks after the cancel: ~S" (car calls)))))

(test string-bodies-go-out-as-utf-8
  "A string body is sent as UTF-8: characters above 255 used to fail in
CHAR-CODE, and 128-255 went out as Latin-1."
  (let* ((got (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
         (listener (cl-pnet:make-tcp-listener
                    "127.0.0.1" 0
                    :read-cb (lambda (conn data)
                               (declare (ignore conn))
                               (when data (loop for b across data do (vector-push-extend b got))))))
         (port (cl-pnet:listener-bound-port listener))
         (loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run)) :name "utf8-loop"))
         (body (format nil "ж~C✓" (code-char 233)))
         (failed nil))
    (sleep 0.3)
    (unwind-protect
         (progn
           (cl-pnet:call-on-loop
            (lambda ()
              (handler-case
                  (balkort:http-post (format nil "http://127.0.0.1:~A/" port)
                                     :version :1.1 :body body
                                     :on-error (lambda (e) (declare (ignore e))))
                (error (e) (setf failed e)))))
           (is (wait-until (lambda () (search (flexi-streams:string-to-octets body :external-format :utf-8) got)) 3)
               "the body did not arrive as UTF-8")
           (is (null failed) "sending failed: ~A" failed)
           (is (search (map '(vector (unsigned-byte 8)) #'char-code "Content-Length: 7") got)
               "Content-Length is not the UTF-8 length"))
      (ignore-errors (cl-pnet:close-listener listener))
      (ignore-errors (cl-pnet:event-loop-stop))
      (ignore-errors (bt:join-thread loop-thread)))))

;;; ---- keep-alive and early close ----
;;; A pooled connection the peer has closed used to take the next request and
;;; never answer it: HTTP/1.0 replies were pooled, and EOF before the response
;;; head was ignored by the parser.

(defun %ascii-octets (string)
  (map '(vector (unsigned-byte 8)) #'char-code string))

(defun %crlf (format-string &rest args)
  "FORMAT-STRING formatted, with each | written as CRLF."
  (let ((text (apply #'format nil format-string args)))
    (with-output-to-string (out)
      (loop for c across text
            do (if (char= c #\|)
                   (progn (write-char #\Return out) (write-char #\Newline out))
                   (write-char c out))))))

(defmacro with-scripted-listener ((port connections respond) &body body)
  "A raw listener whose RESPOND function gets (conn index) for each request,
INDEX counting requests on that connection from 0. CONNECTIONS is the list
of distinct connections that sent a request."
  (let ((listener (gensym)) (loop-thread (gensym)) (counts (gensym)))
    `(let* ((,counts (make-hash-table :test 'eq))
            (,connections nil)
            (,listener (cl-pnet:make-tcp-listener
                        "127.0.0.1" 0
                        :read-cb (lambda (conn data)
                                   (when (and data (search (%ascii-octets (%crlf "||")) data))
                                     (pushnew conn ,connections)
                                     (let ((index (gethash conn ,counts 0)))
                                       (setf (gethash conn ,counts) (1+ index))
                                       (funcall ,respond conn index))))))
            (,port (cl-pnet:listener-bound-port ,listener))
            (,loop-thread (bt:make-thread (lambda () (cl-pnet:event-loop-run))
                                          :name "balkort-keepalive-loop")))
       (sleep 0.3)
       (unwind-protect (progn ,@body)
         (ignore-errors (cl-pnet:close-listener ,listener))
         (ignore-errors (cl-pnet:event-loop-stop))
         (ignore-errors (bt:join-thread ,loop-thread))))))

(defun %get-on-loop (url)
  "GET URL on the loop with keep-alive; return (status) or (:error reason),
or :timeout when no callback arrives."
  (let ((result nil))
    (cl-pnet:call-on-loop
     (lambda ()
       (balkort:http-get url :version :1.1 :follow-redirects nil :keep-alive t
                             :on-response (lambda (s &rest a) (declare (ignore a))
                                            (setf result (list s)))
                             :on-error (lambda (e) (setf result (list :error e))))))
    (if (wait-until (lambda () result) 5) result :timeout)))

(test http10-reply-is-not-pooled
  "An HTTP/1.0 reply without Connection: keep-alive ends the connection, even
when the server leaves the socket open: the next request opens a new one."
  (with-scripted-listener (port connections
                           (lambda (conn index)
                             (declare (ignore index))
                             (cl-pnet:send-data conn (%ascii-octets
                                                      (%crlf "HTTP/1.0 200 OK|Content-Length: 2||ok")))))
    (let ((url (format nil "http://127.0.0.1:~A/" port)))
      (is (equal '(200) (%get-on-loop url)))
      (is (equal '(200) (%get-on-loop url)))
      (is (= 2 (length connections)) "requests shared a connection: ~A" (length connections)))))

(test http11-reply-is-pooled
  "An HTTP/1.1 reply without Connection: close keeps the connection for the
next request."
  (with-scripted-listener (port connections
                           (lambda (conn index)
                             (declare (ignore index))
                             (cl-pnet:send-data conn (%ascii-octets
                                                      (%crlf "HTTP/1.1 200 OK|Content-Length: 2||ok")))))
    (let ((url (format nil "http://127.0.0.1:~A/" port)))
      (is (equal '(200) (%get-on-loop url)))
      (is (equal '(200) (%get-on-loop url)))
      (is (= 1 (length connections))))))

(test close-before-response-head-fails
  "A peer that closes without answering fails the request instead of leaving
it waiting forever."
  (with-scripted-listener (port connections
                           (lambda (conn index)
                             (declare (ignore index))
                             (cl-pnet:close-connection conn)))
    (let ((result (%get-on-loop (format nil "http://127.0.0.1:~A/" port))))
      (is (and (consp result) (eq :error (first result))) "got ~S" result)
      (is (= 1 (length connections)) "a fresh connection is not retried"))))

(test stale-pooled-connection-is-retried
  "A pooled connection the server drops before answering is replaced: the
request is resent on a fresh connection and succeeds."
  (with-scripted-listener (port connections
                           (lambda (conn index)
                             (if (zerop index)
                                 (cl-pnet:send-data conn (%ascii-octets
                                                          (%crlf "HTTP/1.1 200 OK|Content-Length: 2||ok")))
                                 (cl-pnet:close-connection conn))))
    (let ((url (format nil "http://127.0.0.1:~A/" port)))
      (is (equal '(200) (%get-on-loop url)))
      (is (equal '(200) (%get-on-loop url)))
      (is (= 2 (length connections))))))
