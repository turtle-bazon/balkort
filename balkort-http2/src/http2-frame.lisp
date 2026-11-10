(in-package #:balkort.h2)

;;; HTTP/2 binary framing compatibility layer over cl-http2-codec.
;;; Preserves the legacy balkort.h2 API used by balkort-http2's client.

(defstruct http2-frame
  length type flags stream-id payload)

(defparameter +frame-data+          cl-http2-codec:+frame-data+)
(defparameter +frame-headers+       cl-http2-codec:+frame-headers+)
(defparameter +frame-priority+      cl-http2-codec:+frame-priority+)
(defparameter +frame-rst-stream+    cl-http2-codec:+frame-rst-stream+)
(defparameter +frame-settings+      cl-http2-codec:+frame-settings+)
(defparameter +frame-push-promise+  cl-http2-codec:+frame-push-promise+)
(defparameter +frame-ping+          cl-http2-codec:+frame-ping+)
(defparameter +frame-goaway+        cl-http2-codec:+frame-goaway+)
(defparameter +frame-window-update+ cl-http2-codec:+frame-window-update+)
(defparameter +frame-continuation+  cl-http2-codec:+frame-continuation+)

(defparameter +flag-end-stream+  cl-http2-codec:+flag-end-stream+)
(defparameter +flag-end-headers+ cl-http2-codec:+flag-end-headers+)
(defparameter +flag-padded+      cl-http2-codec:+flag-padded+)
(defparameter +flag-priority+    cl-http2-codec:+flag-priority+)

(defparameter +settings-header-table-size+      cl-http2-codec:+settings-header-table-size+)
(defparameter +settings-enable-push+            cl-http2-codec:+settings-enable-push+)
(defparameter +settings-max-concurrent-streams+ cl-http2-codec:+settings-max-concurrent-streams+)
(defparameter +settings-initial-window-size+    cl-http2-codec:+settings-initial-window-size+)
(defparameter +settings-max-frame-size+         cl-http2-codec:+settings-max-frame-size+)
(defparameter +settings-max-header-list-size+   cl-http2-codec:+settings-max-header-list-size+)

(defparameter +default-header-table-size+    4096)
(defparameter +default-initial-window-size+  65535)
(defparameter +default-max-frame-size+       16384)
(defparameter +default-max-concurrent-streams+ 100)

(defparameter +error-no-error+            cl-http2-codec:+error-no-error+)
(defparameter +error-protocol-error+      cl-http2-codec:+error-protocol-error+)
(defparameter +error-internal-error+      cl-http2-codec:+error-internal-error+)
(defparameter +error-flow-control-error+  cl-http2-codec:+error-flow-control-error+)
(defparameter +error-settings-timeout+    cl-http2-codec:+error-settings-timeout+)
(defparameter +error-stream-closed+       cl-http2-codec:+error-stream-closed+)
(defparameter +error-frame-size-error+    cl-http2-codec:+error-frame-size-error+)
(defparameter +error-refused-stream+      cl-http2-codec:+error-refused-stream+)
(defparameter +error-cancel+              cl-http2-codec:+error-cancel+)
(defparameter +error-compression-error+   cl-http2-codec:+error-compression-error+)
(defparameter +error-connect-error+       cl-http2-codec:+error-connect-error+)
(defparameter +error-enhance-your-calm+   cl-http2-codec:+error-enhance-your-calm+)
(defparameter +error-inadequate-security+ cl-http2-codec:+error-inadequate-security+)
(defparameter +error-http11-required+     cl-http2-codec:+error-http-1-1-required+)

(defun make-frame (type stream-id payload &optional (flags 0))
  (let* ((payload (or payload (make-array 0 :element-type '(unsigned-byte 8))))
         (length (length payload)))
    (make-http2-frame :length length :type type :flags flags
                      :stream-id stream-id :payload payload)))

(defun %compat->codec (frame)
  (cl-http2-codec:make-frame
   :header (cl-http2-codec:make-frame-header
            :length (http2-frame-length frame)
            :type (http2-frame-type frame)
            :flags (http2-frame-flags frame)
            :stream-id (http2-frame-stream-id frame))
   :payload (or (http2-frame-payload frame)
                (make-array 0 :element-type '(unsigned-byte 8)))))

(defun encode-frame (frame)
  (cl-http2-codec:serialize-frame (%compat->codec frame)))

(defun decode-frame-header (bytes &optional (offset 0))
  "Return (values header-plist header-length) or NIL if incomplete."
  (let ((end (length bytes)))
    (when (< (- end offset) cl-http2-codec:+frame-header-size+)
      (return-from decode-frame-header nil))
    (let* ((b0 (aref bytes offset))
           (b1 (aref bytes (+ offset 1)))
           (b2 (aref bytes (+ offset 2)))
           (length (+ (* b0 65536) (* b1 256) b2))
           (type (aref bytes (+ offset 3)))
           (flags (aref bytes (+ offset 4)))
           (sid (+ (* (aref bytes (+ offset 5)) 16777216)
                   (* (aref bytes (+ offset 6)) 65536)
                   (* (aref bytes (+ offset 7)) 256)
                   (aref bytes (+ offset 8))))
           (sid (logand sid #x7FFFFFFF)))
      (values (list :length length :type type :flags flags :stream-id sid) 9))))

(defun try-decode-frame (bytes &optional (offset 0))
  "Return (values frame bytes-consumed) or NIL."
  (multiple-value-bind (header header-len)
      (decode-frame-header bytes offset)
    (when header
      (let* ((length (getf header :length))
             (total (+ header-len length)))
        (when (<= (+ offset total) (length bytes))
          (let ((payload (subseq bytes (+ offset header-len) (+ offset total))))
            (values (make-http2-frame
                     :length length
                     :type (getf header :type)
                     :flags (getf header :flags)
                     :stream-id (getf header :stream-id)
                     :payload payload)
                    total)))))))

(defun encode-settings (settings)
  "SETTINGS is a list of (id value) pairs (legacy form). Returns payload octets."
  (let* ((alist (mapcar (lambda (s) (cons (first s) (second s))) settings))
         (frame (cl-http2-codec:make-settings-frame alist)))
    (cl-http2-codec:frame-payload frame)))

(defun decode-settings (bytes)
  "Return list of (id value) pairs."
  (mapcar (lambda (p) (list (car p) (cdr p)))
          (cl-http2-codec:parse-settings bytes)))

(defun encode-goaway (last-stream-id error-code &optional (debug-data nil))
  (let ((frame (cl-http2-codec:make-goaway-frame
                last-stream-id error-code
                (or debug-data (make-array 0 :element-type '(unsigned-byte 8))))))
    (cl-http2-codec:frame-payload frame)))

(defun encode-window-update (increment)
  (let ((frame (cl-http2-codec:make-window-update-frame 0 increment)))
    (cl-http2-codec:frame-payload frame)))

(defun encode-ping (opaque-data)
  (let ((frame (cl-http2-codec:make-ping-frame opaque-data)))
    (cl-http2-codec:frame-payload frame)))

(defun encode-push-promise-frame (&rest args)
  (declare (ignore args))
  (error "encode-push-promise-frame not implemented in compat layer"))
