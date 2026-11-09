(in-package #:balkort.quic)

;;; A thin QUIC client transport over cl-pnet-quic. The HTTP/3 layer and anything
;;; else that wants a QUIC connection can share this.

(defun connect (address port &key (alpn '("h3")) server-name (verify nil)
                               ca-certificates)
  "Open a QUIC connection to ADDRESS:PORT and return the cl-pnet-quic connection.

The handshake runs on the event loop; use READY-P (or a timer) before sending.
Trust is per connection: cl-pnet-quic consults the connection's own policy during
the asynchronous handshake, so an unverified test connection no longer leaks
into a verified one. CA-CERTIFICATES is a PEM file or a list of them."
  (let ((connection (cl-pnet-quic:quic-client-connect
                     address port
                     :alpn alpn
                     :server-name (or server-name address))))
    (setf (cl-pnet-quic:quic-connection-allow-untrusted connection) (not verify))
    (when ca-certificates
      (setf (cl-pnet-quic:quic-connection-trust-store connection)
            (if (listp ca-certificates)
                ca-certificates
                (list ca-certificates))))
    connection))

(defun ready-p (connection)
  "True once the QUIC handshake has reached 1-RTT."
  (member (cl-pnet-quic:quic-connection-state connection) '(:1rtt :confirmed)))

(defun close-connection (connection)
  (when connection
    (ignore-errors (cl-pnet-quic:quic-client-close connection))))

(defun send-stream (connection stream-id data &key fin)
  (cl-pnet-quic:quic-client-send-data connection stream-id data :fin fin))

(defun on-stream-complete (connection function)
  "Install FUNCTION as the stream-complete callback for CONNECTION."
  (setf (cl-pnet-quic:quic-connection-stream-complete-callback connection) function))
