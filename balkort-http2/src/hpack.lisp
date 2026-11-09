(in-package #:balkort.hpack)

;;; HPACK Header Compression (RFC 7541)

;;; Static Table (RFC 7541 Section 2.3.1)
;;; Predefined list of common header fields

(defstruct hpack-static-entry
  name
  value)

(defvar *static-table*
  (vector
    ;; Index 1
    (make-hpack-static-entry :name ":authority" :value "")
    ;; Index 2
    (make-hpack-static-entry :name ":method" :value "GET")
    ;; Index 3
    (make-hpack-static-entry :name ":method" :value "POST")
    ;; Index 4
    (make-hpack-static-entry :name ":path" :value "/")
    ;; Index 5
    (make-hpack-static-entry :name ":path" :value "/index.html")
    ;; Index 6
    (make-hpack-static-entry :name ":scheme" :value "http")
    ;; Index 7
    (make-hpack-static-entry :name ":scheme" :value "https")
    ;; Index 8
    (make-hpack-static-entry :name ":status" :value "200")
    ;; Index 9
    (make-hpack-static-entry :name ":status" :value "204")
    ;; Index 10
    (make-hpack-static-entry :name ":status" :value "206")
    ;; Index 11
    (make-hpack-static-entry :name ":status" :value "304")
    ;; Index 12
    (make-hpack-static-entry :name ":status" :value "400")
    ;; Index 13
    (make-hpack-static-entry :name ":status" :value "404")
    ;; Index 14
    (make-hpack-static-entry :name ":status" :value "500")
    ;; Index 15
    (make-hpack-static-entry :name "accept-charset" :value "")
    ;; Index 16
    (make-hpack-static-entry :name "accept-encoding" :value "gzip, deflate")
    ;; Index 17
    (make-hpack-static-entry :name "accept-language" :value "")
    ;; Index 18
    (make-hpack-static-entry :name "accept-ranges" :value "")
    ;; Index 19
    (make-hpack-static-entry :name "accept" :value "")
    ;; Index 20
    (make-hpack-static-entry :name "access-control-allow-origin" :value "")
    ;; Index 21
    (make-hpack-static-entry :name "age" :value "")
    ;; Index 22
    (make-hpack-static-entry :name "allow" :value "")
    ;; Index 23
    (make-hpack-static-entry :name "authorization" :value "")
    ;; Index 24
    (make-hpack-static-entry :name "cache-control" :value "")
    ;; Index 25
    (make-hpack-static-entry :name "content-disposition" :value "")
    ;; Index 26
    (make-hpack-static-entry :name "content-encoding" :value "")
    ;; Index 27
    (make-hpack-static-entry :name "content-language" :value "")
    ;; Index 28
    (make-hpack-static-entry :name "content-length" :value "")
    ;; Index 29
    (make-hpack-static-entry :name "content-location" :value "")
    ;; Index 30
    (make-hpack-static-entry :name "content-range" :value "")
    ;; Index 31
    (make-hpack-static-entry :name "content-type" :value "")
    ;; Index 32
    (make-hpack-static-entry :name "cookie" :value "")
    ;; Index 33
    (make-hpack-static-entry :name "date" :value "")
    ;; Index 34
    (make-hpack-static-entry :name "etag" :value "")
    ;; Index 35
    (make-hpack-static-entry :name "expect" :value "")
    ;; Index 36
    (make-hpack-static-entry :name "expires" :value "")
    ;; Index 37
    (make-hpack-static-entry :name "from" :value "")
    ;; Index 38
    (make-hpack-static-entry :name "host" :value "")
    ;; Index 39
    (make-hpack-static-entry :name "if-match" :value "")
    ;; Index 40
    (make-hpack-static-entry :name "if-modified-since" :value "")
    ;; Index 41
    (make-hpack-static-entry :name "if-none-match" :value "")
    ;; Index 42
    (make-hpack-static-entry :name "if-range" :value "")
    ;; Index 43
    (make-hpack-static-entry :name "if-unmodified-since" :value "")
    ;; Index 44
    (make-hpack-static-entry :name "last-modified" :value "")
    ;; Index 45
    (make-hpack-static-entry :name "link" :value "")
    ;; Index 46
    (make-hpack-static-entry :name "location" :value "")
    ;; Index 47
    (make-hpack-static-entry :name "max-forwards" :value "")
    ;; Index 48
    (make-hpack-static-entry :name "proxy-authenticate" :value "")
    ;; Index 49
    (make-hpack-static-entry :name "proxy-authorization" :value "")
    ;; Index 50
    (make-hpack-static-entry :name "range" :value "")
    ;; Index 51
    (make-hpack-static-entry :name "referer" :value "")
    ;; Index 52
    (make-hpack-static-entry :name "refresh" :value "")
    ;; Index 53
    (make-hpack-static-entry :name "retry-after" :value "")
    ;; Index 54
    (make-hpack-static-entry :name "server" :value "")
    ;; Index 55
    (make-hpack-static-entry :name "set-cookie" :value "")
    ;; Index 56
    (make-hpack-static-entry :name "strict-transport-security" :value "")
    ;; Index 57
    (make-hpack-static-entry :name "transfer-encoding" :value "")
    ;; Index 58
    (make-hpack-static-entry :name "user-agent" :value "")
    ;; Index 59
    (make-hpack-static-entry :name "vary" :value "")
    ;; Index 60
    (make-hpack-static-entry :name "via" :value "")
    ;; Index 61
    (make-hpack-static-entry :name "www-authenticate" :value ""))
  "HPACK static table (RFC 7541 Section 2.3.1)")

(defun static-table-entry (index)
  "Get static table entry by 1-based index."
  (when (and (>= index 1) (<= index (length *static-table*)))
    (aref *static-table* (1- index))))

(defun static-table-find (name value)
  "Find static table entry matching name and value. Returns 1-based index or NIL."
  (loop for i from 1 to (length *static-table*)
        for entry = (aref *static-table* (1- i))
        when (and (string= (hpack-static-entry-name entry) name)
                  (string= (hpack-static-entry-value entry) value))
          return i
        when (and (string= (hpack-static-entry-name entry) name)
                  (null value))
          return i))

(defun static-table-find-name (name)
  "Find first static table entry matching name. Returns index or NIL."
  (loop for i from 1 to (length *static-table*)
        for entry = (aref *static-table* (1- i))
        when (string= (hpack-static-entry-name entry) name)
          return i))

;;; Dynamic Table (RFC 7541 Section 2.3.2)

(defstruct hpack-dynamic-entry
  name
  value)

(defstruct hpack-dynamic-table
  (entries nil :type list)
  (size 0 :type integer)
  (max-size 4096 :type integer))

(defun make-dynamic-table (&optional (max-size 4096))
  "Create a new dynamic table."
  (make-hpack-dynamic-table :max-size max-size))

(defun dynamic-table-evict-oldest (table)
  "Drop the oldest entry and account its 32 bytes of overhead."
  (let ((old (car (last (hpack-dynamic-table-entries table)))))
    (decf (hpack-dynamic-table-size table)
          (+ (length (hpack-dynamic-entry-name old))
             (length (hpack-dynamic-entry-value old))
             32))
    (setf (hpack-dynamic-table-entries table)
          (butlast (hpack-dynamic-table-entries table)))))

(defun dynamic-table-add (table name value)
  "Add entry to dynamic table. Evicts old entries if needed."
  (let ((entry-size (+ (length name) (length value) 32)))
    ;; Evict entries while over max size
    (loop while (and (hpack-dynamic-table-entries table)
                     (> (+ (hpack-dynamic-table-size table) entry-size)
                        (hpack-dynamic-table-max-size table)))
          do (dynamic-table-evict-oldest table))
    ;; Add new entry at beginning
    (push (make-hpack-dynamic-entry :name name :value value)
          (hpack-dynamic-table-entries table))
    (incf (hpack-dynamic-table-size table) entry-size))
  table)

(defun dynamic-table-get (table index)
  "Get entry from dynamic table by index (0-based)."
  (nth index (hpack-dynamic-table-entries table)))

(defun dynamic-table-size (table)
  "Get total size of dynamic table."
  (hpack-dynamic-table-size table))

(defun dynamic-table-resize (table new-max-size)
  "Resize dynamic table, evicting entries if needed."
  (setf (hpack-dynamic-table-max-size table) new-max-size)
  (loop while (and (hpack-dynamic-table-entries table)
                   (> (hpack-dynamic-table-size table) new-max-size))
        do (dynamic-table-evict-oldest table))
  table)

;;; HPACK Context

(defstruct (hpack-context (:constructor %make-hpack-context))
  (dynamic-table (make-dynamic-table) :type hpack-dynamic-table)
  (max-dynamic-size 4096 :type integer))

(defun make-hpack-context (&optional (max-size 4096))
  "Create HPACK encoding/decoding context."
  (%make-hpack-context :dynamic-table (make-dynamic-table max-size)
                       :max-dynamic-size max-size))

;;; Integer encoding (RFC 7541 Section 5.1)

(defun encode-integer (value bits)
  "Encode integer with prefix. BITS is number of prefix bits in first byte (1-8).
   VALUE is placed in the low BITS of first byte, with continuation bytes if needed.
   Returns vector of raw value bytes (caller must OR in prefix bits).
   Per RFC 7541: if value < 2^N-1, single byte; if value >= 2^N-1, use continuation.

   The single-byte case is an octet vector, not a plain VECTOR: the
   buffers these bytes go into are octet vectors, and a plain vector in
   the middle of one makes every later copy walk it element by element."
  (let ((max-prefix (1- (ash 1 bits))))
    (if (< value max-prefix)
        ;; Value fits in prefix
        (make-array 1 :element-type '(unsigned-byte 8) :initial-element value)
        ;; Need continuation bytes
        (let ((remaining (- value max-prefix))
              (result (list max-prefix)))
          (loop while (> remaining 127)
                do (push (logior #x80 (logand remaining #x7F)) result)
                   (setf remaining (ash remaining -7)))
          (push remaining result)
          (let ((bytes (make-array (length result) :element-type '(unsigned-byte 8))))
            (loop for byte in (reverse result)
                  for i from 0
                  do (setf (aref bytes i) byte))
            bytes)))))

(defun decode-integer (bytes offset bits)
  "Decode integer with prefix. Returns (values value bytes-consumed).
Signals HPACK-DECODING-ERROR on truncation rather than reading past the
buffer: these bytes come from the peer."
  (let ((max-prefix (1- (ash 1 bits)))
        (len (length bytes)))
    (unless (< offset len)
      (error 'hpack-decoding-error :offset offset :reason "truncated integer prefix"))
    (let ((first-byte (aref bytes offset)))
      (let ((prefix (logand first-byte max-prefix)))
        (if (< prefix max-prefix)
            ;; Value fits in prefix
            (values prefix 1)
            ;; Read continuation bytes
            (let ((multiplier 1)
                  (value prefix)
                  (pos (1+ offset)))
              (loop
                (unless (< pos len)
                  (error 'hpack-decoding-error :offset offset
                         :reason "truncated integer continuation"))
                (let ((byte (aref bytes pos)))
                  (incf value (* (logand byte #x7F) multiplier))
                  (setf multiplier (* multiplier 128))
                  (incf pos)
                  (when (< byte #x80)
                    (return))))
              (values value (- pos offset))))))))

;;; String encoding (RFC 7541 Section 5.2)

(defvar *huffman-table*
  (let ((v (make-array 256)))
    (setf (aref v 0) (cons #x1ff8 13))
    (setf (aref v 1) (cons #x7fffd8 23))
    (setf (aref v 2) (cons #xfffffe2 28))
    (setf (aref v 3) (cons #xfffffe3 28))
    (setf (aref v 4) (cons #xfffffe4 28))
    (setf (aref v 5) (cons #xfffffe5 28))
    (setf (aref v 6) (cons #xfffffe6 28))
    (setf (aref v 7) (cons #xfffffe7 28))
    (setf (aref v 8) (cons #xfffffe8 28))
    (setf (aref v 9) (cons #xffffea 24))
    (setf (aref v 10) (cons #x3ffffffc 30))
    (setf (aref v 11) (cons #xfffffe9 28))
    (setf (aref v 12) (cons #xfffffea 28))
    (setf (aref v 13) (cons #x3ffffffd 30))
    (setf (aref v 14) (cons #xfffffeb 28))
    (setf (aref v 15) (cons #xfffffec 28))
    (setf (aref v 16) (cons #xfffffed 28))
    (setf (aref v 17) (cons #xfffffee 28))
    (setf (aref v 18) (cons #xfffffef 28))
    (setf (aref v 19) (cons #xffffff0 28))
    (setf (aref v 20) (cons #xffffff1 28))
    (setf (aref v 21) (cons #xffffff2 28))
    (setf (aref v 22) (cons #x3ffffffe 30))
    (setf (aref v 23) (cons #xffffff3 28))
    (setf (aref v 24) (cons #xffffff4 28))
    (setf (aref v 25) (cons #xffffff5 28))
    (setf (aref v 26) (cons #xffffff6 28))
    (setf (aref v 27) (cons #xffffff7 28))
    (setf (aref v 28) (cons #xffffff8 28))
    (setf (aref v 29) (cons #xffffff9 28))
    (setf (aref v 30) (cons #xffffffa 28))
    (setf (aref v 31) (cons #xffffffb 28))
    (setf (aref v 32) (cons #x14 6))
    (setf (aref v 33) (cons #x3f8 10))
    (setf (aref v 34) (cons #x3f9 10))
    (setf (aref v 35) (cons #xffa 12))
    (setf (aref v 36) (cons #x1ff9 13))
    (setf (aref v 37) (cons #x15 6))
    (setf (aref v 38) (cons #xf8 8))
    (setf (aref v 39) (cons #x7fa 11))
    (setf (aref v 40) (cons #x3fa 10))
    (setf (aref v 41) (cons #x3fb 10))
    (setf (aref v 42) (cons #xf9 8))
    (setf (aref v 43) (cons #x7fb 11))
    (setf (aref v 44) (cons #xfa 8))
    (setf (aref v 45) (cons #x16 6))
    (setf (aref v 46) (cons #x17 6))
    (setf (aref v 47) (cons #x18 6))
    (setf (aref v 48) (cons #x0 5))
    (setf (aref v 49) (cons #x1 5))
    (setf (aref v 50) (cons #x2 5))
    (setf (aref v 51) (cons #x19 6))
    (setf (aref v 52) (cons #x1a 6))
    (setf (aref v 53) (cons #x1b 6))
    (setf (aref v 54) (cons #x1c 6))
    (setf (aref v 55) (cons #x1d 6))
    (setf (aref v 56) (cons #x1e 6))
    (setf (aref v 57) (cons #x1f 6))
    (setf (aref v 58) (cons #x5c 7))
    (setf (aref v 59) (cons #xfb 8))
    (setf (aref v 60) (cons #x7ffc 15))
    (setf (aref v 61) (cons #x20 6))
    (setf (aref v 62) (cons #xffb 12))
    (setf (aref v 63) (cons #x3fc 10))
    (setf (aref v 64) (cons #x1ffa 13))
    (setf (aref v 65) (cons #x21 6))
    (setf (aref v 66) (cons #x5d 7))
    (setf (aref v 67) (cons #x5e 7))
    (setf (aref v 68) (cons #x5f 7))
    (setf (aref v 69) (cons #x60 7))
    (setf (aref v 70) (cons #x61 7))
    (setf (aref v 71) (cons #x62 7))
    (setf (aref v 72) (cons #x63 7))
    (setf (aref v 73) (cons #x64 7))
    (setf (aref v 74) (cons #x65 7))
    (setf (aref v 75) (cons #x66 7))
    (setf (aref v 76) (cons #x67 7))
    (setf (aref v 77) (cons #x68 7))
    (setf (aref v 78) (cons #x69 7))
    (setf (aref v 79) (cons #x6a 7))
    (setf (aref v 80) (cons #x6b 7))
    (setf (aref v 81) (cons #x6c 7))
    (setf (aref v 82) (cons #x6d 7))
    (setf (aref v 83) (cons #x6e 7))
    (setf (aref v 84) (cons #x6f 7))
    (setf (aref v 85) (cons #x70 7))
    (setf (aref v 86) (cons #x71 7))
    (setf (aref v 87) (cons #x72 7))
    (setf (aref v 88) (cons #xfc 8))
    (setf (aref v 89) (cons #x73 7))
    (setf (aref v 90) (cons #xfd 8))
    (setf (aref v 91) (cons #x1ffb 13))
    (setf (aref v 92) (cons #x7fff0 19))
    (setf (aref v 93) (cons #x1ffc 13))
    (setf (aref v 94) (cons #x3ffc 14))
    (setf (aref v 95) (cons #x22 6))
    (setf (aref v 96) (cons #x7ffd 15))
    (setf (aref v 97) (cons #x3 5))
    (setf (aref v 98) (cons #x23 6))
    (setf (aref v 99) (cons #x4 5))
    (setf (aref v 100) (cons #x24 6))
    (setf (aref v 101) (cons #x5 5))
    (setf (aref v 102) (cons #x25 6))
    (setf (aref v 103) (cons #x26 6))
    (setf (aref v 104) (cons #x27 6))
    (setf (aref v 105) (cons #x6 5))
    (setf (aref v 106) (cons #x74 7))
    (setf (aref v 107) (cons #x75 7))
    (setf (aref v 108) (cons #x28 6))
    (setf (aref v 109) (cons #x29 6))
    (setf (aref v 110) (cons #x2a 6))
    (setf (aref v 111) (cons #x7 5))
    (setf (aref v 112) (cons #x2b 6))
    (setf (aref v 113) (cons #x76 7))
    (setf (aref v 114) (cons #x2c 6))
    (setf (aref v 115) (cons #x8 5))
    (setf (aref v 116) (cons #x9 5))
    (setf (aref v 117) (cons #x2d 6))
    (setf (aref v 118) (cons #x77 7))
    (setf (aref v 119) (cons #x78 7))
    (setf (aref v 120) (cons #x79 7))
    (setf (aref v 121) (cons #x7a 7))
    (setf (aref v 122) (cons #x7b 7))
    (setf (aref v 123) (cons #x7ffe 15))
    (setf (aref v 124) (cons #x7fc 11))
    (setf (aref v 125) (cons #x3ffd 14))
    (setf (aref v 126) (cons #x1ffd 13))
    (setf (aref v 127) (cons #xffffffc 28))
    (setf (aref v 128) (cons #xfffe6 20))
    (setf (aref v 129) (cons #x3fffd2 22))
    (setf (aref v 130) (cons #xfffe7 20))
    (setf (aref v 131) (cons #xfffe8 20))
    (setf (aref v 132) (cons #x3fffd3 22))
    (setf (aref v 133) (cons #x3fffd4 22))
    (setf (aref v 134) (cons #x3fffd5 22))
    (setf (aref v 135) (cons #x7fffd9 23))
    (setf (aref v 136) (cons #x3fffd6 22))
    (setf (aref v 137) (cons #x7fffda 23))
    (setf (aref v 138) (cons #x7fffdb 23))
    (setf (aref v 139) (cons #x7fffdc 23))
    (setf (aref v 140) (cons #x7fffdd 23))
    (setf (aref v 141) (cons #x7fffde 23))
    (setf (aref v 142) (cons #xffffeb 24))
    (setf (aref v 143) (cons #x7fffdf 23))
    (setf (aref v 144) (cons #xffffec 24))
    (setf (aref v 145) (cons #xffffed 24))
    (setf (aref v 146) (cons #x3fffd7 22))
    (setf (aref v 147) (cons #x7fffe0 23))
    (setf (aref v 148) (cons #xffffee 24))
    (setf (aref v 149) (cons #x7fffe1 23))
    (setf (aref v 150) (cons #x7fffe2 23))
    (setf (aref v 151) (cons #x7fffe3 23))
    (setf (aref v 152) (cons #x7fffe4 23))
    (setf (aref v 153) (cons #x1fffdc 21))
    (setf (aref v 154) (cons #x3fffd8 22))
    (setf (aref v 155) (cons #x7fffe5 23))
    (setf (aref v 156) (cons #x3fffd9 22))
    (setf (aref v 157) (cons #x7fffe6 23))
    (setf (aref v 158) (cons #x7fffe7 23))
    (setf (aref v 159) (cons #xffffef 24))
    (setf (aref v 160) (cons #x3fffda 22))
    (setf (aref v 161) (cons #x1fffdd 21))
    (setf (aref v 162) (cons #xfffe9 20))
    (setf (aref v 163) (cons #x3fffdb 22))
    (setf (aref v 164) (cons #x3fffdc 22))
    (setf (aref v 165) (cons #x7fffe8 23))
    (setf (aref v 166) (cons #x7fffe9 23))
    (setf (aref v 167) (cons #x1fffde 21))
    (setf (aref v 168) (cons #x7fffea 23))
    (setf (aref v 169) (cons #x3fffdd 22))
    (setf (aref v 170) (cons #x3fffde 22))
    (setf (aref v 171) (cons #xfffff0 24))
    (setf (aref v 172) (cons #x1fffdf 21))
    (setf (aref v 173) (cons #x3fffdf 22))
    (setf (aref v 174) (cons #x7fffeb 23))
    (setf (aref v 175) (cons #x7fffec 23))
    (setf (aref v 176) (cons #x1fffe0 21))
    (setf (aref v 177) (cons #x1fffe1 21))
    (setf (aref v 178) (cons #x3fffe0 22))
    (setf (aref v 179) (cons #x1fffe2 21))
    (setf (aref v 180) (cons #x7fffed 23))
    (setf (aref v 181) (cons #x3fffe1 22))
    (setf (aref v 182) (cons #x7fffee 23))
    (setf (aref v 183) (cons #x7fffef 23))
    (setf (aref v 184) (cons #xfffea 20))
    (setf (aref v 185) (cons #x3fffe2 22))
    (setf (aref v 186) (cons #x3fffe3 22))
    (setf (aref v 187) (cons #x3fffe4 22))
    (setf (aref v 188) (cons #x7ffff0 23))
    (setf (aref v 189) (cons #x3fffe5 22))
    (setf (aref v 190) (cons #x3fffe6 22))
    (setf (aref v 191) (cons #x7ffff1 23))
    (setf (aref v 192) (cons #x3ffffe0 26))
    (setf (aref v 193) (cons #x3ffffe1 26))
    (setf (aref v 194) (cons #xfffeb 20))
    (setf (aref v 195) (cons #x7fff1 19))
    (setf (aref v 196) (cons #x3fffe7 22))
    (setf (aref v 197) (cons #x7ffff2 23))
    (setf (aref v 198) (cons #x3fffe8 22))
    (setf (aref v 199) (cons #x1ffffec 25))
    (setf (aref v 200) (cons #x3ffffe2 26))
    (setf (aref v 201) (cons #x3ffffe3 26))
    (setf (aref v 202) (cons #x3ffffe4 26))
    (setf (aref v 203) (cons #x7ffffde 27))
    (setf (aref v 204) (cons #x7ffffdf 27))
    (setf (aref v 205) (cons #x3ffffe5 26))
    (setf (aref v 206) (cons #xfffff1 24))
    (setf (aref v 207) (cons #x1ffffed 25))
    (setf (aref v 208) (cons #x7fff2 19))
    (setf (aref v 209) (cons #x1fffe3 21))
    (setf (aref v 210) (cons #x3ffffe6 26))
    (setf (aref v 211) (cons #x7ffffe0 27))
    (setf (aref v 212) (cons #x7ffffe1 27))
    (setf (aref v 213) (cons #x3ffffe7 26))
    (setf (aref v 214) (cons #x7ffffe2 27))
    (setf (aref v 215) (cons #xfffff2 24))
    (setf (aref v 216) (cons #x1fffe4 21))
    (setf (aref v 217) (cons #x1fffe5 21))
    (setf (aref v 218) (cons #x3ffffe8 26))
    (setf (aref v 219) (cons #x3ffffe9 26))
    (setf (aref v 220) (cons #xffffffd 28))
    (setf (aref v 221) (cons #x7ffffe3 27))
    (setf (aref v 222) (cons #x7ffffe4 27))
    (setf (aref v 223) (cons #x7ffffe5 27))
    (setf (aref v 224) (cons #xfffec 20))
    (setf (aref v 225) (cons #xfffff3 24))
    (setf (aref v 226) (cons #xfffed 20))
    (setf (aref v 227) (cons #x1fffe6 21))
    (setf (aref v 228) (cons #x3fffe9 22))
    (setf (aref v 229) (cons #x1fffe7 21))
    (setf (aref v 230) (cons #x1fffe8 21))
    (setf (aref v 231) (cons #x7ffff3 23))
    (setf (aref v 232) (cons #x3fffea 22))
    (setf (aref v 233) (cons #x3fffeb 22))
    (setf (aref v 234) (cons #x1ffffee 25))
    (setf (aref v 235) (cons #x1ffffef 25))
    (setf (aref v 236) (cons #xfffff4 24))
    (setf (aref v 237) (cons #xfffff5 24))
    (setf (aref v 238) (cons #x3ffffea 26))
    (setf (aref v 239) (cons #x7ffff4 23))
    (setf (aref v 240) (cons #x3ffffeb 26))
    (setf (aref v 241) (cons #x7ffffe6 27))
    (setf (aref v 242) (cons #x3ffffec 26))
    (setf (aref v 243) (cons #x3ffffed 26))
    (setf (aref v 244) (cons #x7ffffe7 27))
    (setf (aref v 245) (cons #x7ffffe8 27))
    (setf (aref v 246) (cons #x7ffffe9 27))
    (setf (aref v 247) (cons #x7ffffea 27))
    (setf (aref v 248) (cons #x7ffffeb 27))
    (setf (aref v 249) (cons #xffffffe 28))
    (setf (aref v 250) (cons #x7ffffec 27))
    (setf (aref v 251) (cons #x7ffffed 27))
    (setf (aref v 252) (cons #x7ffffee 27))
    (setf (aref v 253) (cons #x7ffffef 27))
    (setf (aref v 254) (cons #x7fffff0 27))
    (setf (aref v 255) (cons #x3ffffee 26))
    v))
  "Huffman table (RFC 7541 Appendix B): vector[256] of (code . nbits).
Code is the LSB-aligned integer value of the nbits-bit code. Same data as
the QPACK decoder's table; kept here because pesekey does not depend on
cl-pnet-quic."

(defparameter *huffman-trie*
  (let ((nodes (make-array 32768 :element-type '(unsigned-byte 32)
                                      :initial-element 0))
        (next 2))
    (declare (type fixnum next))
    ;; 32768 cells is 16384 nodes; the codes are prefix-free, so the trie
    ;; cannot need more than the codes' own total bit count.
    (dotimes (sym 256 nodes)
      (let* ((entry (aref *huffman-table* sym))
             (code (car entry))
             (nbits (cdr entry))
             (node 1))
        (declare (type fixnum code nbits node))
        (loop for bit downfrom (1- nbits) to 0
              do (let ((idx (logior (ash node 1) (if (logbitp bit code) 1 0))))
                   (declare (type fixnum idx))
                   (if (zerop bit)
                       ;; The code ends here: this cell is the symbol, marked
                       ;; so a walk can tell a symbol from a node.
                       (setf (aref nodes idx) (logior #x80000000 sym))
                       (let ((child (aref nodes idx)))
                         (declare (type (unsigned-byte 32) child))
                         (when (zerop child)
                           (setf child next
                                 next (1+ next)))
                         (setf (aref nodes idx) child
                               node child))))))))
  "A trie over the RFC 7541 Appendix B codes, built once from *HUFFMAN-TABLE*.

Node 1 is the root; node i's two children live at 2i (bit 0) and 2i+1 (bit 1).
0 means no code has that prefix - the codes are prefix-free, so nothing under
it can ever decode. Bit 31 set marks a leaf and holds the symbol.

DECODING used to ask, for every single bit of the input, whether the bits seen
so far named a code: an ACC re-derived from the stream, then an ASSOC down an
alist for that length. On a 64-byte browser header that is 94 microseconds.
One trie walk is one array read per bit instead, and the input's bit order is
already the trie's edge order.")

(defun huffman-decode-table (data)
  "Decode Huffman-coded DATA to an octet vector (RFC 7541 section 5.2).
Stops at end of input, or where no code continues; trailing all-ones padding
(up to 7 bits) is accepted, as before."
  (declare (type (vector (unsigned-byte 8)) data)
           (optimize (speed 3) (safety 1) (debug 0)))
  (let ((nodes *huffman-trie*)
        (out (make-array (ceiling (* 8 (length data)) 5)
                         :element-type '(unsigned-byte 8)
                         :adjustable t :fill-pointer 0))
        (node 1))
    (declare (type (simple-array (unsigned-byte 32) (*)) nodes)
             (type fixnum node))
    (dotimes (byte-index (length data) out)
      (let ((byte (aref data byte-index)))
        (declare (type (unsigned-byte 8) byte))
        (dotimes (bit 8)
          (declare (type fixnum bit))
          (let ((child (aref nodes (logior (ash node 1)
                                           (if (logbitp (- 7 bit) byte) 1 0)))))
            (declare (type (unsigned-byte 32) child))
            (cond
              ((zerop child)
               ;; No code starts with these bits. The codes are prefix-free,
               ;; so nothing later in the stream can match either - the old
               ;; decoder kept shifting bits in until 30 and gave up there,
               ;; emitting nothing more. Stopping now gives the same output.
               (return out))
              ((logbitp 31 child)
               ;; A symbol: leaf, or the padding the peer is allowed to send.
               (let ((sym (logand child #x1FF)))
                 (declare (type (unsigned-byte 8) sym))
                 (vector-push-extend sym out))
               (setf node 1))
              (t (setf node child)))))))))

(defun huffman-encode (data)
  "Huffman encode DATA (an octet vector) per RFC 7541 Appendix B. Returns an
octet vector. Senders may skip Huffman, but smaller headers waste less of the
peer's window, and ours go to strict peers."
  (let ((out (make-array 0 :element-type '(unsigned-byte 8)
                            :adjustable t :fill-pointer 0))
        (acc 0)
        (acc-len 0))
    (flet ((push-bits (code nbits)
             (dotimes (i nbits)
               (setf acc (logior (ash acc 1)
                                 (if (logbitp (- nbits 1 i) code) 1 0)))
               (incf acc-len)
               (when (= acc-len 8)
                 (vector-push-extend acc out)
                 (setf acc 0 acc-len 0)))))
      (loop for sym across data do
        (destructuring-bind (code . nbits) (aref *huffman-table* sym)
          (push-bits code nbits)))
      ;; EOS padding: the unused low bits of the last byte are all ones
      ;; (RFC 7541 5.2).
      (unless (zerop acc-len)
        (setf acc (logior (ash acc (- 8 acc-len))
                          (1- (ash 1 (- 8 acc-len)))))
        (vector-push-extend acc out)))
    out))

(defun huffman-decode (data)
  "Huffman decode data (RFC 7541 section 5.2). Identity encoding was a stub
here, so any peer sending Huffman-coded strings - curl, browsers, nghttp2,
all of them - had its headers die in UTF-8 decoding instead."
  (huffman-decode-table data))

(defun encode-string (string &optional (huffman nil))
  "Encode string literal with optional Huffman coding."
  (let* ((string-bytes (flexi-streams:string-to-octets string :external-format :utf-8))
         (payload (if huffman (huffman-encode string-bytes) string-bytes))
         ;; The 7-bit length prefix is itself a varint: a value that fits in
         ;; one byte keeps the high bit clear (plain) by construction.
         (len-bytes (encode-integer (length payload) 7)))
    (when huffman
      (setf (aref len-bytes 0) (logior (aref len-bytes 0) #x80)))
    (let ((result (make-array (+ (length len-bytes) (length payload))
                              :element-type '(unsigned-byte 8))))
      (replace result len-bytes)
      (replace result payload :start1 (length len-bytes))
      result)))

(defun decode-string (bytes offset)
  "Decode string literal. Returns (values string bytes-consumed).
The 7-bit length prefix is itself a varint (RFC 7541 5.2), so lengths past
127 span continuation bytes; decode-integer reads the whole prefix and the
high bit of its first byte is the Huffman flag. Signals
HPACK-DECODING-ERROR when the claimed length runs past the buffer."
  (let ((len (length bytes)))
    (unless (< offset len)
      (error 'hpack-decoding-error :offset offset :reason "truncated string prefix"))
    (let ((huffman-p (logbitp 7 (aref bytes offset))))
      (multiple-value-bind (claimed length-consumed)
          (decode-integer bytes offset 7)
        (unless (<= (+ offset length-consumed claimed) len)
          (error 'hpack-decoding-error :offset offset
                 :reason "string claims more bytes than remain"))
        (let ((data (subseq bytes (+ offset length-consumed)
                            (+ offset length-consumed claimed))))
          (values (flexi-streams:octets-to-string
                   (if huffman-p (huffman-decode data) data)
                   :external-format :utf-8)
                  (+ length-consumed claimed)))))))

;;; Header encoding (RFC 7541 Section 6)

(defun encode-incremental (context name value)
  "Encode literal header with incremental indexing."
  (let ((name-index (or (static-table-find-name name)
                        (progn
                          (dynamic-table-add (hpack-context-dynamic-table context) name value)
                          (+ (length *static-table*)
                             (length (hpack-dynamic-table-entries
                                      (hpack-context-dynamic-table context))))))))
    (cl-pnet:concat-octets
     (let ((bytes (encode-integer name-index 6)))
       (setf (aref bytes 0) (logior (aref bytes 0) #x40))
       bytes)
     (encode-string value nil))))

(defun encode-indexed (context name value)
  "Encode indexed header field representation."
  (let ((index (or (static-table-find name value)
                   (progn
                     (dynamic-table-add (hpack-context-dynamic-table context) name value)
                     (+ (length *static-table*)
                        (length (hpack-dynamic-table-entries
                                 (hpack-context-dynamic-table context))))))))
    (let ((bytes (encode-integer index 7)))
      (setf (aref bytes 0) (logior (aref bytes 0) #x80))
      bytes)))

(defun encode-literal-no-index (name value)
  "Encode literal header without indexing."
  (let ((name-index (static-table-find-name name)))
    (if (and name-index (<= name-index 15))
        (cl-pnet:concat-octets
         (make-array 1 :element-type '(unsigned-byte 8)
                     :initial-element (logior #x00 (logand name-index #x0F)))
         (encode-string value nil))
        (cl-pnet:concat-octets
         (make-array 1 :element-type '(unsigned-byte 8) :initial-element #x00)
         (encode-string name nil)
         (encode-string value nil)))))

(defun encode-never-indexed (name value)
  "Encode literal header never indexed."
  (let ((name-index (static-table-find-name name)))
    (if name-index
        (let ((bytes (encode-integer name-index 4)))
          (setf (aref bytes 0) (logior (aref bytes 0) #x10))
          (cl-pnet:concat-octets bytes (encode-string value nil)))
        (cl-pnet:concat-octets
         (make-array 1 :element-type '(unsigned-byte 8) :initial-element #x10)
         (encode-string name nil)
         (encode-string value nil)))))

(defun encode-header-field (context name value &optional (indexing :all))
  "Encode a header field.
   INDEXING: :NONE, :INCREMENTAL, :NEVER, :ALL (indexed)"
  (ecase indexing
    (:incremental (encode-incremental context name value))
    (:all (encode-indexed context name value))
    (:none (encode-literal-no-index name value))
    (:never (encode-never-indexed name value))))

(defun encode-headers (context headers &optional (indexing :none))
  "Encode headers list. HEADERS is a list of (name value) pairs.
   INDEXING: :none (default, literal without indexing), :incremental, :always, :never.

   The fields are encoded first and then joined in one buffer.  Building
   it a field at a time copied everything encoded so far for every field,
   so a request with twenty headers copied the block nineteen times over."
  (let ((fields (mapcar (lambda (header)
                          (encode-header-field context (first header) (second header)
                                               indexing))
                        headers)))
    (if (null fields)
        (make-array 0 :element-type '(unsigned-byte 8))
        (apply #'cl-pnet:concat-octets fields))))

;;; Header decoding (RFC 7541 Section 6.2)

(define-condition hpack-decoding-error (error)
  ((offset :initarg :offset :reader hpack-error-offset)
   (reason :initarg :reason :reader hpack-error-reason))
  (:report (lambda (c s)
             (format s "HPACK decoding error at offset ~A: ~A"
                     (hpack-error-offset c) (hpack-error-reason c)))))

(defun decode-indexed-header (context bytes offset)
  "Decode indexed header field representation. Index 0 is forbidden by RFC
7541 6.1 and a dangling dynamic reference is a compression error, not a crash:
both signal HPACK-DECODING-ERROR."
  (multiple-value-bind (index consumed)
      (decode-integer bytes offset 7)
    (let ((real-index (logand index #x7F)))
      (cond ((zerop real-index)
             (error 'hpack-decoding-error :offset offset
                    :reason "indexed header with index 0"))
            ((<= real-index (length *static-table*))
             (let ((entry (static-table-entry real-index)))
               (values (hpack-static-entry-name entry)
                       (hpack-static-entry-value entry)
                       consumed)))
            (t
             (let* ((dyn-index (- real-index (length *static-table*) 1))
                    (entry (dynamic-table-get (hpack-context-dynamic-table context)
                                              dyn-index)))
               (unless entry
                 (error 'hpack-decoding-error :offset offset
                        :reason "indexed header past the dynamic table"))
               (values (hpack-dynamic-entry-name entry)
                       (hpack-dynamic-entry-value entry)
                       consumed)))))))

(defun decode-literal-incremental (context bytes offset)
  "Decode literal header field with incremental indexing. A new name's bytes
are consumed before the value starts: the value offset is past the name, not
at it, and the total counts both."
  (multiple-value-bind (index name-consumed)
      (decode-integer bytes offset 6)
    (multiple-value-bind (name name-total)
        (if (zerop index)
            (decode-string bytes (+ offset name-consumed))
            (let* ((static-p (<= index (length *static-table*)))
                   (entry (if static-p
                              (static-table-entry index)
                              (dynamic-table-get (hpack-context-dynamic-table context)
                                                 (- index (length *static-table*) 1)))))
              (unless entry
                (error 'hpack-decoding-error :offset offset
                       :reason "literal name past the tables"))
              (values (if static-p
                          (hpack-static-entry-name entry)
                          (hpack-dynamic-entry-name entry))
                      0)))
      (multiple-value-bind (value value-consumed)
          (decode-string bytes (+ offset name-consumed name-total))
        (dynamic-table-add (hpack-context-dynamic-table context) name value)
        (values name value (+ name-consumed name-total value-consumed))))))

(defun decode-literal-no-index (bytes offset first-byte)
  "Decode literal header field without indexing. The 4-bit name index is a
varint like any other prefix, so multi-byte indexes land the value right."
  (declare (ignore first-byte))
  (multiple-value-bind (name-index index-consumed)
      (decode-integer bytes offset 4)
    (if (zerop name-index)
        (multiple-value-bind (name name-consumed)
            (decode-string bytes (+ offset index-consumed))
          (multiple-value-bind (value value-consumed)
              (decode-string bytes (+ offset index-consumed name-consumed))
            (values name value (+ index-consumed name-consumed value-consumed))))
        (multiple-value-bind (value value-consumed)
            (decode-string bytes (+ offset index-consumed))
          (let ((entry (static-table-entry name-index)))
            (unless entry
              (error 'hpack-decoding-error :offset offset
                     :reason "literal name index out of range"))
            (values (hpack-static-entry-name entry) value
                    (+ index-consumed value-consumed)))))))

(defun decode-table-size-update (context bytes offset)
  "Apply a dynamic table size update (RFC 7541 6.3). Returns (values nil nil
bytes-consumed): an update carries no header, so decode-headers skips it.
Eviction is the existing resize - a peer shrinking the table only drops what
the table rules say to drop."
  (multiple-value-bind (new-size consumed)
      (decode-integer bytes offset 5)
    ;; Clamped to what this endpoint allows: the context max existed but was
    ;; never enforced, and an unclamped peer update is unbounded table memory.
    ;; A peer that negotiated larger gets evictions instead - fail-closed, and
    ;; a dangling reference after one is a compression error, not corruption.
    (dynamic-table-resize (hpack-context-dynamic-table context)
                          (min new-size (hpack-context-max-dynamic-size context)))
    (values nil nil consumed)))

(defun decode-header-field (context bytes offset)
  "Decode a header field from bytes. Returns (values name value bytes-consumed).
The never-indexed form (0001) decodes as a plain literal: the wire layout is
identical and this endpoint never re-indexes a no-index field, so nothing is
downgraded - while rejecting it would drop real clients, which send sensitive
headers exactly this way. The table-size update (001) is applied, not
ignored: skipping it would desynchronize every later dynamic reference."
  (let ((first-byte (aref bytes offset)))
    (cond
      ((logbitp 7 first-byte)
       (decode-indexed-header context bytes offset))
      ((logbitp 6 first-byte)
       (decode-literal-incremental context bytes offset))
      ((logbitp 5 first-byte)
       (decode-table-size-update context bytes offset))
      (t
       (decode-literal-no-index bytes offset first-byte)))))

(defun decode-headers (context bytes)
  "Decode headers from bytes. Returns list of (name value) pairs. A table
size update carries no header and is skipped, not listed."
  (let ((headers nil)
        (offset 0))
    (loop while (< offset (length bytes))
          do (multiple-value-bind (name value consumed)
                 (decode-header-field context bytes offset)
               (unless (null name)
                 (push (list name value) headers))
               (incf offset consumed)))
    (nreverse headers)))

;;; HPACK encoding/decoding (combines context management)

(defun hpack-encode (context headers)
  "Encode headers with HPACK compression."
  (encode-headers context headers))

(defun hpack-decode (context bytes)
  "Decode HPACK-encoded headers."
  (decode-headers context bytes))
