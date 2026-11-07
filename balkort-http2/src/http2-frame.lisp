(in-package #:balkort.h2)

;;; HTTP/2 binary framing (RFC 7540 Section 4)

(defstruct http2-frame
  length          ; 24-bit payload length
  type            ; 8-bit frame type
  flags           ; 8-bit flags
  stream-id       ; 31-bit stream identifier
  payload)        ; frame payload bytes

;;; Frame types (RFC 7540 Section 6)
(defparameter +frame-data+          #x00)
(defparameter +frame-headers+       #x01)
(defparameter +frame-priority+      #x02)
(defparameter +frame-rst-stream+    #x03)
(defparameter +frame-settings+      #x04)
(defparameter +frame-push-promise+  #x05)
(defparameter +frame-ping+          #x06)
(defparameter +frame-goaway+        #x07)
(defparameter +frame-window-update+ #x08)
(defparameter +frame-continuation+  #x09)

;;; Frame flags
(defparameter +flag-end-stream+  #x01)
(defparameter +flag-end-headers+ #x04)
(defparameter +flag-padded+      #x08)
(defparameter +flag-priority+    #x20)

;;; Settings identifiers (RFC 7540 Section 6.5.2)
(defparameter +settings-header-table-size+   #x01)
(defparameter +settings-enable-push+         #x02)
(defparameter +settings-max-concurrent-streams+ #x03)
(defparameter +settings-initial-window-size+ #x04)
(defparameter +settings-max-frame-size+      #x05)
(defparameter +settings-max-header-list-size+ #x06)

;;; Default values
(defparameter +default-header-table-size+    4096)
(defparameter +default-initial-window-size+  65535)
(defparameter +default-max-frame-size+       16384)
(defparameter +default-max-concurrent-streams+ 100)

(defun make-frame (type stream-id payload &optional (flags 0))
  "Create an HTTP/2 frame."
  (make-http2-frame
   :length (length payload)
   :type type
   :flags flags
   :stream-id stream-id
   :payload payload))

(defun encode-frame (frame)
  "Encode an HTTP/2 frame to bytes."
  (let ((payload (http2-frame-payload frame))
        (length (http2-frame-length frame)))
    (let ((bytes (make-array (+ 9 length) :element-type '(unsigned-byte 8))))
      ;; Length (24 bits, big-endian)
      (setf (aref bytes 0) (ash length -16))
      (setf (aref bytes 1) (logand (ash length -8) #xFF))
      (setf (aref bytes 2) (logand length #xFF))
      ;; Type (8 bits)
      (setf (aref bytes 3) (http2-frame-type frame))
      ;; Flags (8 bits)
      (setf (aref bytes 4) (http2-frame-flags frame))
      ;; Stream ID (31 bits, big-endian)
      (setf (aref bytes 5) (logand (ash (http2-frame-stream-id frame) -24) #xFF))
      (setf (aref bytes 6) (logand (ash (http2-frame-stream-id frame) -16) #xFF))
      (setf (aref bytes 7) (logand (ash (http2-frame-stream-id frame) -8) #xFF))
      (setf (aref bytes 8) (logand (http2-frame-stream-id frame) #xFF))
      ;; Payload
      (when payload
        (replace bytes payload :start1 9))
      bytes)))

(defun decode-frame-header (bytes &optional (offset 0))
  "Decode the frame header at OFFSET in BYTES.
Returns (values frame-header header-length), or NIL if the header is not all
there. The second value is a count measured from OFFSET, which is what a caller
advancing through a buffer of frames needs; it used to be the position of the
end of the header, which is the same number only for the first frame."
  (when (< (length bytes) (+ offset 9))
    (return-from decode-frame-header nil))
  (let ((length (logior (ash (aref bytes (+ offset 0)) 16)
                        (ash (aref bytes (+ offset 1)) 8)
                        (aref bytes (+ offset 2))))
        (type (aref bytes (+ offset 3)))
        (flags (aref bytes (+ offset 4)))
        (stream-id (logior (ash (aref bytes (+ offset 5)) 24)
                           (ash (aref bytes (+ offset 6)) 16)
                           (ash (aref bytes (+ offset 7)) 8)
                           (aref bytes (+ offset 8)))))
    ;; Mask out reserved bit
    (setf stream-id (logand stream-id #x7FFFFFFF))
    (values (list :length length :type type :flags flags :stream-id stream-id)
            9)))

(defun decode-frame-payload (header bytes &optional (offset 0))
  "Decode frame payload from BYTES at OFFSET. Returns (values frame payload-length),
or NIL if the payload is not all there."
  (let ((length (getf header :length)))
    (when (< (length bytes) (+ offset length))
      (return-from decode-frame-payload nil))
    (let ((payload (make-array length :element-type '(unsigned-byte 8))))
      (when (> length 0)
        (replace payload bytes :start1 0 :start2 offset :end2 (+ offset length)))
      (values (make-http2-frame
               :length length
               :type (getf header :type)
               :flags (getf header :flags)
               :stream-id (getf header :stream-id)
               :payload payload)
              length))))

(defun try-decode-frame (bytes &optional (offset 0))
  "Try to decode a complete frame from BYTES at OFFSET.
Returns (values frame bytes-consumed), or NIL if the frame is not all there.

BYTES-CONSUMED is a count measured from OFFSET, which is what every caller wants
and what this returned before it was the position of the end of the frame
instead: for a frame at the front of the buffer the two are the same number, so
the mistake only showed on the second frame of a connection, where the count
came back too large by the offset and the next frame was skipped."
  (multiple-value-bind (header header-len)
      (decode-frame-header bytes offset)
    (when header
      (multiple-value-bind (frame payload-len)
          (decode-frame-payload header bytes (+ offset header-len))
        (when frame
          (values frame (+ header-len payload-len)))))))

;;; Settings encoding/decoding

(defun encode-settings (settings)
  "Encode settings list to bytes. Settings is a list of (id value) pairs."
  (let ((bytes (make-array (* (length settings) 6) :element-type '(unsigned-byte 8)))
        (pos 0))
    (dolist (setting settings)
      (let ((id (first setting))
            (value (second setting)))
        ;; Setting ID (16 bits)
        (setf (aref bytes pos) (logand (ash id -8) #xFF))
        (setf (aref bytes (+ pos 1)) (logand id #xFF))
        ;; Setting value (32 bits)
        (setf (aref bytes (+ pos 2)) (logand (ash value -24) #xFF))
        (setf (aref bytes (+ pos 3)) (logand (ash value -16) #xFF))
        (setf (aref bytes (+ pos 4)) (logand (ash value -8) #xFF))
        (setf (aref bytes (+ pos 5)) (logand value #xFF))
        (incf pos 6)))
    bytes))

(defun decode-settings (bytes)
  "Decode settings from bytes. Returns list of (id value) pairs.
A payload that is not a whole number of 6-byte settings is a FRAME_SIZE_ERROR
(RFC 7540 6.5): it signals rather than reading past the buffer, and every
dispatch site turns that into a dropped connection, not a dead loop."
  (unless (zerop (mod (length bytes) 6))
    (error "SETTINGS payload length ~D is not a multiple of 6" (length bytes)))
  (let ((settings nil)
        (pos 0))
    (loop while (< pos (length bytes))
      do (let ((id (logior (ash (aref bytes pos) 8)
                           (aref bytes (+ pos 1))))
               (value (logior (ash (aref bytes (+ pos 2)) 24)
                              (ash (aref bytes (+ pos 3)) 16)
                              (ash (aref bytes (+ pos 4)) 8)
                              (aref bytes (+ pos 5)))))
           (push (list id value) settings)
           (incf pos 6)))
    (nreverse settings)))

;;; GOAWAY encoding

(defun encode-goaway (last-stream-id error-code &optional (debug-data nil))
  "Encode GOAWAY frame payload."
  (let ((payload (make-array (+ 8 (length debug-data)) :element-type '(unsigned-byte 8))))
    ;; Last-Stream-ID (32 bits)
    (setf (aref payload 0) (logand (ash last-stream-id -24) #xFF))
    (setf (aref payload 1) (logand (ash last-stream-id -16) #xFF))
    (setf (aref payload 2) (logand (ash last-stream-id -8) #xFF))
    (setf (aref payload 3) (logand last-stream-id #xFF))
    ;; Error Code (32 bits)
    (setf (aref payload 4) (logand (ash error-code -24) #xFF))
    (setf (aref payload 5) (logand (ash error-code -16) #xFF))
    (setf (aref payload 6) (logand (ash error-code -8) #xFF))
    (setf (aref payload 7) (logand error-code #xFF))
    ;; Debug data
    (when debug-data
      (replace payload debug-data :start1 8))
    payload))

;;; WINDOW_UPDATE encoding

(defun encode-window-update (increment)
  "Encode WINDOW_UPDATE frame payload."
  (let ((payload (make-array 4 :element-type '(unsigned-byte 8))))
    (setf (aref payload 0) (logand (ash increment -24) #xFF))
    (setf (aref payload 1) (logand (ash increment -16) #xFF))
    (setf (aref payload 2) (logand (ash increment -8) #xFF))
    (setf (aref payload 3) (logand increment #xFF))
    payload))

;;; PING encoding

(defun encode-ping (opaque-data)
  "Encode PING frame payload (8 bytes)."
  (assert (= (length opaque-data) 8))
  (copy-seq opaque-data))

;;; Error codes (RFC 7540 Section 7)
(defparameter +error-no-error+            #x00)
(defparameter +error-protocol-error+      #x01)
(defparameter +error-internal-error+      #x02)
(defparameter +error-flow-control-error+  #x03)
(defparameter +error-settings-timeout+    #x04)
(defparameter +error-stream-closed+       #x05)
(defparameter +error-frame-size-error+    #x06)
(defparameter +error-refused-stream+      #x07)
(defparameter +error-cancel+              #x08)
(defparameter +error-compression-error+   #x09)
(defparameter +error-connect-error+       #x0A)
(defparameter +error-enhance-your-calm+   #x0B)
(defparameter +error-inadequate-security+ #x0C)
(defparameter +error-http11-required+     #x0D)

(defun encode-push-promise-frame (stream-id promised-stream-id header-block &optional (end-headers t))
  "Encode a PUSH_PROMISE frame for STREAM-ID promising PROMISED-STREAM-ID.
HEADER-BLOCK is the HPACK-encoded headers (octet vector) for the promised
response.  END-HEADERS sets the END_HEADERS flag."
  (let* ((flags (if end-headers +flag-end-headers+ 0))
         (payload (make-array (+ 4 (length header-block))
                             :element-type '(unsigned-byte 8))))
    ;; Promised stream ID (31 bits)
    (setf (aref payload 0) (logand (ash promised-stream-id -24) #xFF))
    (setf (aref payload 1) (logand (ash promised-stream-id -16) #xFF))
    (setf (aref payload 2) (logand (ash promised-stream-id -8) #xFF))
    (setf (aref payload 3) (logand promised-stream-id #xFF))
    (replace payload header-block :start1 4)
    (make-frame +frame-push-promise+ stream-id payload flags)))
