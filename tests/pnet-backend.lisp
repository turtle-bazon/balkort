;;;; pnet-backend.lisp - choose the cl-pnet backend from the environment.
;;;;
;;;; Loaded by tests before any system is loaded. The backend is a
;;;; compile-time choice in cl-pnet, so it has to be settled before the first
;;;; load or the fasls are built for the wrong one.
;;;;
;;;; Selection is by environment variable:
;;;;
;;;;   PNET_BACKEND=puma  (default)  libev  libuv
;;;;   SSL_BACKEND=lisp   (default)  ffi
;;;;
;;;; An unknown value is an error rather than a silent fallback. Windows has
;;;; no libev, so an explicit libev selection uses libuv there.

(require :asdf)

(defun pnet-test-backend-name ()
  "The backend named by PNET_BACKEND, defaulting to puma."
  (let ((name (or (uiop:getenv "PNET_BACKEND") "puma")))
    (string-downcase name)))

(defun pnet-test-ssl-backend-name ()
  (let ((name (or (uiop:getenv "SSL_BACKEND") "lisp")))
    (string-downcase name)))

(defun pnet-test-windows-p ()
  (or (member :win32 *features*)
      (member :windows *features*)
      (let ((os (uiop:getenv "OS")))
        (and os (string-equal os "Windows_NT")))))

(defun push-pnet-backend-feature ()
  (let* ((name (pnet-test-backend-name))
         (selected (if (and (pnet-test-windows-p) (string= name "libev"))
                       "libuv"
                       name)))
    (cond ((string= selected "libev") (pushnew :pnet-backend-libev *features*))
          ((string= selected "libuv") (pushnew :pnet-backend-libuv *features*))
          ((string= selected "puma")  (pushnew :pnet-backend-puma  *features*))
          (t (error "PNET_BACKEND is ~S; expected one of \"libev\", \"libuv\", \"puma\""
                    name)))
    selected))

(defun push-ssl-backend-feature ()
  (let ((name (pnet-test-ssl-backend-name)))
    (cond ((string= name "lisp") nil)
          ((string= name "ffi")  (pushnew :ssl-backend-ffi *features*))
          (t (error "SSL_BACKEND is ~S; expected one of \"lisp\", \"ffi\"" name)))
    name))

(defparameter *selected-pnet-backend* (push-pnet-backend-feature))
(defparameter *selected-ssl-backend* (push-ssl-backend-feature))

(format t "~&[pnet-backend] backend=~A ssl=~A~%"
        *selected-pnet-backend* *selected-ssl-backend*)

;; Register both checkouts through an ASDF source registry tree rather than
;; Quicklisp local projects, so tests resolve local systems without writing a
;; system-index.txt into either tree. balkort's tests live in this checkout
;; and use the pesekey sibling for the shared cert fixtures and server.
(defun pnet-test-directory (name)
  (let ((dir (uiop:ensure-directory-pathname name)))
    (unless (uiop:directory-exists-p dir)
      (error "~A is not a directory" name))
    dir))

(defparameter *balkort-repo-root*
  (if (uiop:getenv "BALKORT_ROOT")
      (pnet-test-directory (uiop:getenv "BALKORT_ROOT"))
      (truename (merge-pathnames
                 "../" (make-pathname :name nil :type nil
                                      :defaults *load-truename*)))))

(defparameter *pesekey-repo-root*
  (if (uiop:getenv "PESEKEY_ROOT")
      (pnet-test-directory (uiop:getenv "PESEKEY_ROOT"))
      (let ((sibling (merge-pathnames "../pesekey/" *balkort-repo-root*)))
        (unless (uiop:directory-exists-p sibling)
          (error "Cannot locate the pesekey checkout: set PESEKEY_ROOT"))
        (uiop:ensure-directory-pathname sibling))))

(defparameter *pnet-test-certs-dir*
  (uiop:ensure-directory-pathname
   (or (uiop:getenv "PESEKEY_TEST_CERTS")
       (merge-pathnames "pesekey/tests/certs/" *pesekey-repo-root*))))

(let ((trees (remove-duplicates
              (mapcar #'namestring
                      (list *balkort-repo-root* *pesekey-repo-root*))
              :test #'string=)))
  (format t "~&[pnet-backend] source trees: ~{~A~^, ~}~%" trees)
  (asdf:initialize-source-registry
   (append (list :source-registry)
           (mapcar (lambda (tree) (list :tree tree)) trees)
           (list :inherit-configuration))))

;; CCL builds ironclad-unsafe's fixed-base secp256r1 table on first use,
;; which takes about ten seconds. That first handshake would spend the time
;; inside the event loop and trip a client timeout that is meant to measure
;; the server; build the table before any test starts instead. The FFI TLS
;; backend does not use this table.
#+ccl
(unless (member :ssl-backend-ffi *features*)
  (asdf:load-system "cl-ssl")
  (uiop:symbol-call :cl-ssl.crypto :ecdh-generate-key :secp256r1))

(provide 'pnet-backend)
