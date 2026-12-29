(in-package #:balkort/tests)

(defun start-callee-loop (state)
  (bt:make-thread
   (lambda ()
     (handler-case (cl-pnet:event-loop-run)
       (error (e)
         (bt:with-lock-held ((first state))
           (push (list (bt:current-thread) e) (third state))))))
   :name "balkort-callee-loop"))

(defun report-once (state thread loop-symbol loop-of)
  (when (bt:thread-alive-p thread)
    (cl-pnet:call-on-loop
     (lambda ()
       (bt:with-lock-held ((first state))
         (push (list (funcall loop-symbol) (funcall loop-of)) (second state))))
     :loop thread)))

(defun wait-for-loop-reports (state count)
  (loop repeat (* count 100)
        until (>= (length (second state)) count)
        do (sleep 0.1))
  (unless (>= (length (second state)) count)
    (bt:with-lock-held ((first state))
      (error "Callee loops did not report (~D of ~D); thread errors: ~S"
             (length (second state)) count (third state)))))

(defun stop-callee-loops (state threads)
  (dolist (pair (second state))
    (cl-pnet:call-on-loop (lambda () (cl-pnet:event-loop-stop)) :loop (first pair)))
  (dolist (thread threads)
    (ignore-errors (bt:join-thread thread))))

(defun observed-loop-bindings (loop-symbol loop-of count)
  "Start COUNT callee loops and return (callee-loop, balkort-loop) pairs."
  (let* ((state (list (bt:make-lock) nil nil))
         (old-per-thread cl-pnet::*per-thread-loops-p*)
         (threads nil))
    (setf cl-pnet::*per-thread-loops-p* t)
    (unwind-protect
         (unwind-protect
              (progn
                (setf threads (loop repeat count collect (start-callee-loop state)))
                (loop repeat (* count 100)
                      until (every (lambda (th)
                                     (report-once state th loop-symbol loop-of))
                                   threads)
                      do (sleep 0.1))
                (wait-for-loop-reports state count)
                (second state))
           (stop-callee-loops state threads))
      (setf cl-pnet::*per-thread-loops-p* old-per-thread))))
