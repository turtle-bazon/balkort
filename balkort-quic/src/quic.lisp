(in-package #:balkort.quic)

;;; A thin QUIC client transport over cl-quic. The HTTP/3 layer and anything
;;; else that wants a QUIC connection can share this.

(defun connect (address port &key (alpn '("h3")) server-name (verify nil))
  "Open a QUIC connection to ADDRESS:PORT and return the cl-quic connection.

The handshake runs on the event loop; use READY-P (or a timer) before sending.
VERIFY NIL sets CL-QUIC:*QUIC-CLIENT-ALLOW-UNTRUSTED*, which is process-wide
because cl-quic reads it during the asynchronous handshake; a deployment with
mixed trust settings would need a per-connection flag there."
  (unless verify
    (setf cl-quic:*quic-client-allow-untrusted* t))
  (cl-quic:quic-client-connect address port
                               :alpn alpn
                               :server-name (or server-name address)))

(defun ready-p (connection)
  "True once the QUIC handshake has reached 1-RTT."
  (member (cl-quic:quic-connection-state connection) '(:1rtt :confirmed)))

(defun close-connection (connection)
  (when connection
    (ignore-errors (cl-quic:quic-client-close connection))))

(defun send-stream (connection stream-id data &key fin)
  (cl-quic:quic-client-send-data connection stream-id data :fin fin))

(defun on-stream-complete (connection function)
  "Install FUNCTION as the stream-complete callback for CONNECTION."
  (setf (cl-quic:quic-connection-stream-complete-callback connection) function))
