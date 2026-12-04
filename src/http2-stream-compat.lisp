(in-package #:balkort.h2stream)

;;; HTTP/2 connection/stream state compatibility layer over cl-http2-codec.
;;; Provides the legacy balkort.h2stream API used by balkort-http2's client.

(defparameter +stream-idle+           0)
(defparameter +stream-open+           1)
(defparameter +stream-half-closed-remote+ 2)
(defparameter +stream-half-closed-local+  3)
(defparameter +stream-closed+         4)

(defstruct http2-stream
  state (priority 16) (depends-on 0) (exclusive nil) headers
  (data-buffer (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
  (local-window-size 65535) (remote-window-size 65535)
  (end-stream-received nil) header-block (responded nil) pending-data id)

(defstruct (http2-connection (:constructor %make-http2-connection))
  streams
  (next-pushed-stream-id 2)
  (server-push-enabled nil)
  (max-concurrent-streams 100)
  (local-settings nil)
  (remote-settings nil)
  (local-window-size 65535)
  (remote-window-size 65535)
  (max-frame-size 16384)
  (hpack-encode-context nil)
  (hpack-decode-context nil))

(defvar *http2-server-push-enabled* nil)

(defparameter *http2-stream-window-size* 1048576
  "Initial and maximum receive window for one HTTP/2 stream.

The protocol default is 65,535 bytes, which caps a stream at window/RTT:
about 1 MB/s on a 60 ms link. A megabyte gives the sender room to keep a
large response moving without changing the flow-control accounting.")

(defparameter *http2-connection-window-size* 1048576
  "Receive window for the whole HTTP/2 connection.

SETTINGS only covers stream windows. The connection window starts at 65,535
and has to be raised with a WINDOW_UPDATE on stream 0 after the preface.")

(defun make-http2-connection ()
  (%make-http2-connection
   :streams (make-hash-table)
   :local-settings (list (list balkort.h2:+settings-header-table-size+ 4096)
                         (list balkort.h2:+settings-max-concurrent-streams+ 100)
                         (list balkort.h2:+settings-initial-window-size+
                               *http2-stream-window-size*)
                         (list balkort.h2:+settings-max-frame-size+ 16384)
                         (list balkort.h2:+settings-max-header-list-size+ #xFFFFFFFF))
   :local-window-size *http2-stream-window-size*
   :hpack-encode-context (balkort.hpack:make-hpack-context)
   :hpack-decode-context (balkort.hpack:make-hpack-context)))

(defun get-stream (connection stream-id)
  (gethash stream-id (http2-connection-streams connection)))

(defvar *h2-max-stream-body* 1048576)

(defun peer-initiated-stream-p (stream-id) (oddp stream-id))

(defun stream-limit-reached-p (connection stream-id)
  (and (peer-initiated-stream-p stream-id)
       (let ((open 0))
         (maphash (lambda (key entry)
                    (declare (ignore entry))
                    (when (peer-initiated-stream-p key) (incf open)))
                  (http2-connection-streams connection))
         (>= open (http2-connection-max-concurrent-streams connection)))))

(defun peer-initial-window-size (connection)
  (let ((found (assoc balkort.h2:+settings-initial-window-size+
                      (http2-connection-remote-settings connection))))
    (if found (second found) 65535)))

(defun create-stream (connection stream-id &optional (priority 16) (depends-on 0) (exclusive nil))
  (when (stream-limit-reached-p connection stream-id)
    (return-from create-stream nil))
  (let ((stream (make-http2-stream
                 :id stream-id :state +stream-open+
                 :priority priority :depends-on depends-on :exclusive exclusive
                 :remote-window-size (peer-initial-window-size connection))))
    (setf (gethash stream-id (http2-connection-streams connection)) stream)
    stream))

(defun encode-rst-stream-frame (&rest args) (declare (ignore args)) nil)
(defun append-stream-body (&rest args) (declare (ignore args)) nil)
(defun stream-body-bytes (&rest args) (declare (ignore args)) nil)
(defun next-pushed-stream-id (&rest args) (declare (ignore args)) 2)
(defun create-pushed-stream (&rest args) (declare (ignore args)) nil)
(defun close-stream (&rest args) (declare (ignore args)) nil)
(defun close-stream-if-finished (&rest args) (declare (ignore args)) nil)
(defun stream-receive-end-stream (&rest args) (declare (ignore args)) nil)
(defun update-remote-window-size (&rest args) (declare (ignore args)) nil)
(defun consume-local-window (&rest args) (declare (ignore args)) nil)
