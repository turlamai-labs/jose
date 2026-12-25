#lang racket/base

;; Pure-Racket SHA-2 family (FIPS 180-4): SHA-256, SHA-384, SHA-512.
;; Round constants and initial hash values are derived in code from
;; the fractional parts of square/cube roots of the first primes
;; (FIPS 180-4 sections 4.2.2, 4.2.3, 5.3.3, 5.3.5) instead of being
;; transcribed — the same discipline as the family ed25519 package.
;; Not constant time; intended for verification of public data.

(require racket/contract racket/vector racket/list)

(provide
 (contract-out
  [sha256 (-> bytes? bytes?)]
  [sha384 (-> bytes? bytes?)]
  [sha512 (-> bytes? bytes?)]))

;; --- constant derivation -------------------------------------------

(define (first-primes n)
  ;; seen is newest-first (descending); the order-independent trial
  ;; division below is correct either way.
  (define (prime?/seen c seen)
    (for/and ([p (in-list seen)])
      (or (> (* p p) c) (not (zero? (remainder c p))))))
  (let loop ([seen (list 2)] [c 3])
    (if (= (length seen) n)
        (reverse seen)
        (loop (if (prime?/seen c seen) (cons c seen) seen) (add1 c)))))

;; Floor of the cube root via binary search on exact integers.
(define (icbrt n)
  (let loop ([lo 0] [hi (expt 2 (add1 (quotient (integer-length n) 3)))])
    (if (= (- hi lo) 1)
        lo
        (let ([mid (quotient (+ lo hi) 2)])
          (if (<= (* mid mid mid) n) (loop mid hi) (loop lo mid))))))

;; Fractional part of the n-th prime's root, scaled to `bits` bits.
(define (frac-sqrt-bits p bits)
  (- (integer-sqrt (* p (expt 2 (* 2 bits)))) (* (integer-sqrt p) (expt 2 bits))))
(define (frac-cbrt-bits p bits)
  (- (icbrt (* p (expt 2 (* 3 bits)))) (* (icbrt p) (expt 2 bits))))

(define p32 (first-primes 64))
(define p64 (first-primes 80))

(define K256 (for/vector ([p (in-list p32)]) (frac-cbrt-bits p 32)))
(define H256 (for/vector ([p (in-list p32)]) (frac-sqrt-bits p 32)))
(define K512 (for/vector ([p (in-list p64)]) (frac-cbrt-bits p 64)))
(define H512 (for/vector ([p (in-list p64)]) (frac-sqrt-bits p 64)))
;; SHA-384 initial values: 9th through 16th primes (FIPS 180-4 5.3.4).
(define H384
  (for/vector ([p (in-list (list-tail p64 8))]) (frac-sqrt-bits p 64)))

;; --- shared helpers ------------------------------------------------

(define (chunks bs n)
  (define len (bytes-length bs))
  (let loop ([i 0] [acc '()])
    (if (>= i len)
        (reverse acc)
        (loop (+ i n) (cons (subbytes bs i (min (+ i n) len)) acc)))))

(define (u32 x) (bitwise-and x #xffffffff))
(define (u64 x) (bitwise-and x #xffffffffffffffff))

;; --- SHA-256 -------------------------------------------------------

(define (pad64 msg)
  (define bit-len (* 8 (bytes-length msg)))
  (define zero-len (modulo (- 56 (add1 (modulo (bytes-length msg) 64))) 64))
  (bytes-append msg (bytes 128) (make-bytes zero-len)
                (integer->integer-bytes bit-len 8 #f #t)))

(define (sha256-block h block)
  (define w (make-vector 64))
  (for ([i (in-range 16)])
    (vector-set! w i (+ (arithmetic-shift (bytes-ref block (* 4 i)) 24)
                        (arithmetic-shift (bytes-ref block (+ 1 (* 4 i))) 16)
                        (arithmetic-shift (bytes-ref block (+ 2 (* 4 i))) 8)
                        (bytes-ref block (+ 3 (* 4 i))))))
  (define (rotr x n)
    (bitwise-ior (arithmetic-shift x (- n))
                 (bitwise-and #xffffffff (arithmetic-shift x (- 32 n)))))
  (for ([t (in-range 16 64)])
    (define x2 (vector-ref w (- t 2)))
    (define x15 (vector-ref w (- t 15)))
    (define s1 (bitwise-xor (rotr x2 17)
                            (bitwise-xor (rotr x2 19)
                                         (arithmetic-shift x2 -10))))
    (define s0 (bitwise-xor (rotr x15 7)
                            (bitwise-xor (rotr x15 18)
                                         (arithmetic-shift x15 -3))))
    (vector-set! w t (u32 (+ s1 (vector-ref w (- t 7))
                             s0 (vector-ref w (- t 16))))))
  (define a (vector-ref h 0)) (define b (vector-ref h 1))
  (define c (vector-ref h 2)) (define d (vector-ref h 3))
  (define e (vector-ref h 4)) (define f (vector-ref h 5))
  (define g (vector-ref h 6)) (define hh (vector-ref h 7))
  (for ([t (in-range 64)])
    (define S1 (bitwise-xor (rotr e 6) (bitwise-xor (rotr e 11) (rotr e 25))))
    (define ch (bitwise-xor (bitwise-and e f) (bitwise-and (bitwise-not e) g)))
    (define t1 (u32 (+ hh S1 ch (vector-ref K256 t) (vector-ref w t))))
    (define S0 (bitwise-xor (rotr a 2) (bitwise-xor (rotr a 13) (rotr a 22))))
    (define maj (bitwise-xor (bitwise-and a b) (bitwise-xor (bitwise-and a c)
                                                            (bitwise-and b c))))
    (define t2 (u32 (+ S0 maj)))
    (set! hh g) (set! g f) (set! f e) (set! e (u32 (+ d t1)))
    (set! d c) (set! c b) (set! b a) (set! a (u32 (+ t1 t2))))
  (for ([i (in-range 8)])
    (vector-set! h i (u32 (+ (vector-ref h i)
                             (list-ref (list a b c d e f g hh) i))))))

(define (sha256 msg)
  (define h (vector-copy H256))
  (for ([block (in-list (chunks (pad64 msg) 64))]) (sha256-block h block))
  (apply bytes (append*
                (for/list ([i (in-range 8)])
                  (define x (vector-ref h i))
                  (list (bitwise-bit-field x 24 32) (bitwise-bit-field x 16 24)
                        (bitwise-bit-field x 8 16) (bitwise-bit-field x 0 8))))))

;; --- SHA-384 / SHA-512 ---------------------------------------------

(define (pad128 msg)
  (define bit-len (* 8 (bytes-length msg)))
  (define zero-len (modulo (- 112 (add1 (modulo (bytes-length msg) 128))) 128))
  (bytes-append msg (bytes 128) (make-bytes zero-len)
                (integer->integer-bytes (quotient bit-len (expt 2 64)) 8 #f #t)
                (integer->integer-bytes (remainder bit-len (expt 2 64)) 8 #f #t)))

(define (sha512-block h block)
  (define w (make-vector 80))
  (for ([i (in-range 16)])
    (vector-set! w i
      (for/fold ([acc 0]) ([j (in-range 8)])
        (+ (* acc 256) (bytes-ref block (+ (* 8 i) j))))))
  (define (rotr x n)
    (bitwise-ior (arithmetic-shift x (- n))
                 (bitwise-and #xffffffffffffffff (arithmetic-shift x (- 64 n)))))
  (for ([t (in-range 16 80)])
    (define x2 (vector-ref w (- t 2)))
    (define x15 (vector-ref w (- t 15)))
    (define s1 (bitwise-xor (rotr x2 19)
                            (bitwise-xor (rotr x2 61)
                                         (arithmetic-shift x2 -6))))
    (define s0 (bitwise-xor (rotr x15 1)
                            (bitwise-xor (rotr x15 8)
                                         (arithmetic-shift x15 -7))))
    (vector-set! w t (u64 (+ s1 (vector-ref w (- t 7))
                             s0 (vector-ref w (- t 16))))))
  (define a (vector-ref h 0)) (define b (vector-ref h 1))
  (define c (vector-ref h 2)) (define d (vector-ref h 3))
  (define e (vector-ref h 4)) (define f (vector-ref h 5))
  (define g (vector-ref h 6)) (define hh (vector-ref h 7))
  (for ([t (in-range 80)])
    (define S1 (bitwise-xor (rotr e 14) (bitwise-xor (rotr e 18) (rotr e 41))))
    (define ch (bitwise-xor (bitwise-and e f) (bitwise-and (bitwise-not e) g)))
    (define t1 (u64 (+ hh S1 ch (vector-ref K512 t) (vector-ref w t))))
    (define S0 (bitwise-xor (rotr a 28) (bitwise-xor (rotr a 34) (rotr a 39))))
    (define maj (bitwise-xor (bitwise-and a b) (bitwise-xor (bitwise-and a c)
                                                            (bitwise-and b c))))
    (define t2 (u64 (+ S0 maj)))
    (set! hh g) (set! g f) (set! f e) (set! e (u64 (+ d t1)))
    (set! d c) (set! c b) (set! b a) (set! a (u64 (+ t1 t2))))
  (for ([i (in-range 8)])
    (vector-set! h i (u64 (+ (vector-ref h i)
                             (list-ref (list a b c d e f g hh) i))))))

(define (sha512* msg init words-out)
  (define h (vector-copy init))
  (for ([block (in-list (chunks (pad128 msg) 128))]) (sha512-block h block))
  (apply bytes (append*
                (for/list ([i (in-range words-out)])
                  (define x (vector-ref h i))
                  (for/list ([j (in-range 8)])
                    (bitwise-bit-field x (- 64 (* 8 (add1 j))) (- 64 (* 8 j))))))))

(define (sha384 msg) (sha512* msg H384 6))
(define (sha512 msg) (sha512* msg H512 8))

;; Exposed only for cross-check tests, not part of the package surface.
(module+ internal
  (provide K256 H256 K512 H512 H384 first-primes))
