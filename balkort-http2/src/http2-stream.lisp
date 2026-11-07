(in-package #:balkort.h2stream)

;;; HTTP/2 Stream Management (RFC 7540 Section 5)

;;; Stream states
(defparameter +stream-idle+           0)
(defparameter +stream-open+           1)
(defparameter +stream-half-closed-remote+ 2)
(defparameter +stream-half-closed-local+  3)
(defparameter +stream-closed+         4)

(defstruct http2-stream
  state                 ; stream state
  (priority 16 :type integer)      ; priority weight (1-256)
  (depends-on 0 :type integer)     ; stream dependency
  (exclusive nil :type boolean)    ; exclusive dependency
  (headers nil :type list)         ; request headers
  ;; The fill pointer has to be asked for: an :adjustable vector of length zero
  ;; does not get one by default, and SETF FILL-POINTER needs one to exist.
  (data-buffer (make-array 0 :element-type '(unsigned-byte 8)
                          :adjustable t :fill-pointer 0)
   :type (array (unsigned-byte 8)))
  (local-window-size 65535 :type integer)    ; our send window
  (remote-window-size 65535 :type integer)   ; peer's send window
  (end-stream-received nil :type boolean)    ; END_STREAM flag received
  (header-block nil)                       ; HEADERS/CONTINUATION payloads not
                                           ; yet decoded (list of octet vectors,
                                           ; in arrival order); NIL when the
                                           ; header block is complete
  (responded nil :type boolean)            ; T once the request was dispatched
                                           ; to the application: trailers or a
                                           ; retransmit must not invoke it twice
  (pending-data nil)                         ; response octets the send windows
                                             ; would not take yet; a WINDOW_UPDATE
                                             ; resumes them
  id)                                        ; the stream id it was opened with

(defstruct (http2-connection (:constructor %make-http2-connection))
  streams                          ; hash table of stream-id -> stream
  (next-pushed-stream-id 2 :type integer)  ; next even stream id for server push
  (server-push-enabled nil)         ; whether server push is enabled
  (max-concurrent-streams 100 :type integer)
  (local-settings nil :type list)   ; our settings
  (remote-settings nil :type list)  ; peer's settings
  (local-window-size 65535 :type integer)    ; connection-level send window
  (remote-window-size 65535 :type integer)   ; connection-level receive window
  (max-frame-size 16384 :type integer)
   (hpack-encode-context nil)        ; HPACK encoding context
   (hpack-decode-context nil))       ; HPACK decoding context

(defvar *http2-server-push-enabled* nil
  "When non-NIL, advertise SETTINGS_ENABLE_PUSH=1 and allow server push.
Disabled by default for DoH/RFC 9113 6.5.2 compliance.")

(defun make-http2-connection ()
  "Create HTTP/2 connection state."
  (%make-http2-connection
   :streams (make-hash-table)
   :local-settings (if *http2-server-push-enabled*
                       (list (list +settings-header-table-size+ 4096)
                             (list +settings-enable-push+ 1)
                             (list +settings-max-concurrent-streams+ 100)
                             (list +settings-initial-window-size+ 65535)
                             (list +settings-max-frame-size+ 16384)
                             (list +settings-max-header-list-size+ #xFFFFFFFF))
                       (list (list +settings-header-table-size+ 4096)
                             (list +settings-max-concurrent-streams+ 100)
                             (list +settings-initial-window-size+ 65535)
                             (list +settings-max-frame-size+ 16384)
                             (list +settings-max-header-list-size+ #xFFFFFFFF)))
   :hpack-encode-context (balkort.hpack:make-hpack-context)
   :hpack-decode-context (balkort.hpack:make-hpack-context)))

(defun get-stream (connection stream-id)
  "Get stream by ID."
  (gethash stream-id (http2-connection-streams connection)))

(defvar *h2-max-stream-body* 1048576
  "Ceiling on the request body buffered for one stream. Nothing below reads a
body larger than this, and RFC 9113 6.9 would have us send RST_STREAM rather
than keep accepting DATA for a request we are not going to finish.")

(defun peer-initiated-stream-p (stream-id)
  "T when STREAM-ID is a stream the client opened (RFC 9113 5.1.1: odd ids)."
  (oddp stream-id))

(defun stream-limit-reached-p (connection stream-id)
  "T when the peer has opened as many concurrent streams as we advertised.
MAX_CONCURRENT_STREAMS is in the SETTINGS we send; without this it was a number
we told the peer and never held them to, and every HEADERS frame with a new odd
id added an entry that was only removed by a RST_STREAM."
  (and (peer-initiated-stream-p stream-id)
       (let ((open 0))
         (maphash (lambda (key entry)
                    (declare (ignore entry))
                    (when (peer-initiated-stream-p key) (incf open)))
                  (http2-connection-streams connection))
         (>= open (http2-connection-max-concurrent-streams connection)))))

(defun peer-initial-window-size (connection)
  "The send window a new stream opens with: the peer's SETTINGS
INITIAL_WINDOW_SIZE, or the 65535 default when they never sent one.
Read off remote-settings rather than stored, so a SETTINGS that arrives
before the stream opens is already honored."
  (let ((found (assoc balkort.h2:+settings-initial-window-size+
                      (http2-connection-remote-settings connection))))
    (if found (second found) 65535)))

(defun create-stream (connection stream-id &optional (priority 16) (depends-on 0) (exclusive nil))
  "Create a new stream. Returns NIL when the peer has opened as many as we
allow, so the caller can refuse it rather than add an entry it will not answer."
  (when (stream-limit-reached-p connection stream-id)
    (return-from create-stream nil))
  (let ((stream (make-http2-stream
                  :id stream-id
                  :state +stream-open+
                  :priority priority
                  :depends-on depends-on
                  :exclusive exclusive
                  :remote-window-size (peer-initial-window-size connection))))
    (setf (gethash stream-id (http2-connection-streams connection)) stream)
    stream))

(defun encode-rst-stream-frame (stream-id error-code &optional debug-data)
  "RST_STREAM frame bytes: the 4-byte error code and any debug data (RFC 9113
6.4). The length is the error code plus whatever debug text we add."
  (let ((payload (cl-pnet:concat-octets
                  (make-array 4 :element-type '(unsigned-byte 8)
                              :initial-contents
                              (list (ash error-code -24)
                                    (logand (ash error-code -16) #xFF)
                                    (logand (ash error-code -8) #xFF)
                                    (logand error-code #xFF)))
                  (or debug-data
                      (make-array 0 :element-type '(unsigned-byte 8))))))
    (balkort.h2:encode-frame
     (balkort.h2:make-frame balkort.h2:+frame-rst-stream+ stream-id payload))))

(defun append-stream-body (stream data)
  "Append DATA to STREAM's body, or return NIL when that would take it past
*h2-max-stream-body*. The caller turns NIL into a stream refusal: a peer that
keeps sending DATA for a body we will not assemble gets one stream error
rather than a connection full of memory."
  (let* ((buf (http2-stream-data-buffer stream))
         (old-len (length buf))
         (new-len (+ old-len (length data))))
    (when (> new-len *h2-max-stream-body*)
      (return-from append-stream-body nil))
    (adjust-array buf new-len)
    (setf (fill-pointer buf) new-len)
    (replace buf data :start1 old-len)
    t))

(defun stream-body-bytes (stream)
  "The body buffered for STREAM, as a plain byte vector. The stream's own
buffer is adjustable and its length already says what it holds."
  (let ((out (make-array (length (http2-stream-data-buffer stream))
                         :element-type '(unsigned-byte 8))))
    (replace out (http2-stream-data-buffer stream))
    out))

(defun next-pushed-stream-id (connection)
  "Allocate and return the next even stream id for server push."
  (let ((id (http2-connection-next-pushed-stream-id connection)))
    (incf (http2-connection-next-pushed-stream-id connection) 2)
    id))

(defun create-pushed-stream (connection promised-stream-id &optional (priority 16))
  "Register a PUSHed stream (even id) on CONNECTION and return it.
Mirrors create-stream but for server-initiated (pushed) streams, which
must have even identifiers and are created by a PUSH_PROMISE."
  (when (stream-limit-reached-p connection promised-stream-id)
    (return-from create-pushed-stream nil))
  (let ((stream (make-http2-stream :id promised-stream-id
                                   :state +stream-half-closed-local+
                                   :priority priority)))
    (setf (gethash promised-stream-id (http2-connection-streams connection)) stream)
    stream))

(defun close-stream (connection stream-id)
  "Close a stream."
  (remhash stream-id (http2-connection-streams connection)))

(defun close-stream-if-finished (connection stream-id)
  "Drop STREAM-ID's entry when the exchange is over on both sides: the peer's
END_STREAM was received and no response data waits on a window.

Both conditions matter. A response that still has pending-data owes the
stream its entry - WINDOW_UPDATE resumes those bytes through it, and an entry
that vanished would take the data with it. And a stream the peer has not
finished sending is still open whatever we have already sent.

Without this the entry lived until the connection died, so
STREAM-LIMIT-REACHED-P counted finished streams as open and refused every
stream past the advertised limit: on a keep-alive connection the limit was
reached at that many REQUESTS, however few were open at once."
  (let ((stream (get-stream connection stream-id)))
    (when (and stream
               (http2-stream-end-stream-received stream)
               (null (http2-stream-pending-data stream)))
      (close-stream connection stream-id))))

;;; Stream state transitions (RFC 7540 Section 5.1)

(defun stream-receive-end-stream (stream)
  "Transition stream when END_STREAM received."
  (let ((state (http2-stream-state stream)))
    (cond
      ((= state +stream-open+)
       (setf (http2-stream-state stream) +stream-half-closed-local+
             (http2-stream-end-stream-received stream) t))
      ((= state +stream-half-closed-local+)
       (setf (http2-stream-state stream) +stream-closed+
             (http2-stream-end-stream-received stream) t))
      ((= state +stream-half-closed-remote+)
       (setf (http2-stream-state stream) +stream-closed+
             (http2-stream-end-stream-received stream) t)))))

;;; Flow control (RFC 7540 Section 5.2)

(defun update-remote-window-size (connection stream-id increment)
  "Update remote window size for stream."
  (let ((stream (get-stream connection stream-id)))
    (when stream
      (incf (http2-stream-remote-window-size stream) increment))))

(defun consume-local-window (connection stream-id data-length)
  "Consume local window when receiving data."
  (let ((stream (get-stream connection stream-id)))
    (when stream
      (decf (http2-stream-local-window-size stream) data-length))
    (decf (http2-connection-local-window-size connection) data-length)))
