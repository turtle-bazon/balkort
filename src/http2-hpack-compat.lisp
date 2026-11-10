(in-package #:balkort.hpack)

;;; HPACK compatibility layer over cl-http2-codec.
;;; Preserves legacy balkort.hpack API used by balkort-http2's client.

(defstruct (hpack-context (:constructor %make-hpack-context))
  encoder
  decoder)

(defun make-hpack-context (&optional (max-size 4096))
  (%make-hpack-context
   :encoder (cl-http2-codec:make-hpack-encoder :max-dynamic-table-size max-size)
   :decoder (cl-http2-codec:make-hpack-decoder :max-dynamic-table-size max-size)))

(defun %normalize-headers (headers)
  "Return headers as list of (name . value) alist pairs for cl-http2-codec."
  (mapcar (lambda (h)
            (cond
              ((and (consp h) (consp (cdr h)))
               ;; (name value) two-element list
               (cons (string (first h)) (if (second h) (princ-to-string (second h)) "")))
              ((consp h)
               ;; (name . value) dotted pair
               (cons (string (car h)) (if (cdr h) (princ-to-string (cdr h)) "")))
              (t h)))
          headers))

(defun %denormalize-headers (headers)
  "Return decoded headers as (name value) lists for legacy balkort-http2 client."
  (mapcar (lambda (h)
            (cond
              ((and (consp h) (consp (cdr h))) h)
              ((consp h) (list (car h) (cdr h)))
              (t h)))
          headers))

(defun encode-headers (context headers &optional (indexing :none))
  "Encode HEADERS using CONTEXT's encoder."
  (declare (ignore indexing))
  (cl-http2-codec:hpack-encode (hpack-context-encoder context) (%normalize-headers headers)))

(defun decode-headers (context bytes)
  "Decode HEADERS from BYTES using CONTEXT's decoder. Returns list of (name value)."
  (%denormalize-headers
   (cl-http2-codec:hpack-decode (hpack-context-decoder context) bytes)))

(defun hpack-encode (context headers)
  (encode-headers context headers))

(defun hpack-decode (context bytes)
  (decode-headers context bytes))

;; Stubs for less-used exports (pesekey hpack-frame tests disabled)
(define-condition hpack-encoding-error (error) ())
(define-condition hpack-decoding-error (error)
  ((offset :initarg :offset :reader hpack-error-offset)
   (reason :initarg :reason :reader hpack-error-reason)))
(defun dynamic-table-add (&rest args) (declare (ignore args)) nil)
(defun dynamic-table-get (&rest args) (declare (ignore args)) nil)
(defun dynamic-table-size (&rest args) (declare (ignore args)) 0)
(defun dynamic-table-resize (&rest args) (declare (ignore args)) nil)
