(in-package #:balkort/tests)

(defun start-callee-loop (state)
  (bt:make-thread
   (lambda ()
     (handler-case (cl-pnet:event-loop-run)
       (error (e)
         (bt:with-lock-held ((first state))
           (push (list (bt:current-thread) e) (third state))))))
   :name "balkort-callee-loop"))

(defun call-on-running-loop (state thread thunk)
  "Queue THUNK on THREAD's loop once that loop is running; error if it never is."
  (let ((queued nil)
        (reported nil))
    (loop repeat 300
          until reported
          do (progn
               (unless queued
                 (setf queued (cl-pnet:call-on-loop
                               (lambda ()
                                 (funcall thunk)
                                 (setf reported t))
                               :loop thread)))
               (sleep 0.01)))
    (unless reported
      (bt:with-lock-held ((first state))
        (error "Callee loop ~S never started; thread errors: ~S"
               thread (third state))))))

(defun observe-loop-on (state thread loop-symbol loop-of)
  "Record (CURRENT-LOOP, LOOP-OF) from THREAD's own loop thread."
  (call-on-running-loop
   state thread
   (lambda ()
     (let ((pair (list (funcall loop-symbol) (funcall loop-of))))
       (bt:with-lock-held ((first state))
         (setf (second state)
               (cons (cons thread pair)
                     (remove thread (second state) :key #'car))))))))

(defun observed-loop-bindings (loop-symbol loop-of count)
  "Start COUNT callee loops and return (callee-loop, balkort-loop) pairs."
  (let* ((state (list (bt:make-lock) nil nil))
         (old-per-thread cl-pnet::*per-thread-loops-p*))
    (setf cl-pnet::*per-thread-loops-p* t)
    (unwind-protect
         (let ((threads (loop repeat count collect (start-callee-loop state))))
           (dolist (thread threads)
             (observe-loop-on state thread loop-symbol loop-of))
           ;; Not under STATE's lock: CALL-ON-RUNNING-LOOP takes it to report.
           (dolist (thread threads)
             (call-on-running-loop
              state thread (lambda () (cl-pnet:event-loop-stop))))
           (dolist (thread threads)
             (bt:join-thread thread))
           (bt:with-lock-held ((first state))
             (unless (null (third state))
               (error "Callee loop errors: ~S" (third state)))
             (mapcar #'cdr (reverse (second state)))))
      (setf cl-pnet::*per-thread-loops-p* old-per-thread))))
