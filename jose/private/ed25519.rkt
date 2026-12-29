#lang racket/base

;; Pure-Racket Ed25519 (RFC 8032). Curve constants are derived in
;; code, not transcribed: the field prime is 2^255-19, the group
;; order constant is the defining value from the curve specification,
;; d is -121665/121666 reduced modulo p, and the base point x is
;; recovered from y = 4/5 by choosing the even root, per RFC 8032
;; section 5.1. Point arithmetic runs on exact integers in extended
;; homogeneous coordinates (X:Y:Z:T with x = X/Z, y = Y/Z, T = XY/Z)
;; using the complete addition law for a = 1 twisted Edwards curves
;; (RFC 8032 section 5.1.4; doubling reuses the unified formula).
;; Verification enforces canonical encodings on both points and the
;; scalar S, and compares public-key bytes rather than timing-leaking
;; intermediate values.

(require racket/contract)

(provide
 (contract-out
  [ed25519-keypair
   (-> (and/c bytes? (lambda (b) (= (bytes-length b) 32)))
       (values (and/c bytes? (lambda (b) (= (bytes-length b) 32)))
               (and/c bytes? (lambda (b) (= (bytes-length b) 32)))))]
  [ed25519-public-key-of
   (-> (and/c bytes? (lambda (b) (= (bytes-length b) 32)))
       (and/c bytes? (lambda (b) (= (bytes-length b) 32))))]
  [ed25519-sign
   (-> (and/c bytes? (lambda (b) (= (bytes-length b) 32)))
       bytes?
       (and/c bytes? (lambda (b) (= (bytes-length b) 64))))]
  [ed25519-verify?
   ;; Input lengths are checked in the body so oversized or short
   ;; inputs answer #f instead of raising past the contract.
   (-> bytes? bytes? bytes? boolean?)]))

(require "sha2.rkt")

;; --- field and group constants (derived) -----------------------------

;; Square-and-multiply modular exponentiation on exact integers
;; (Racket's expt takes two arguments; jws.rkt follows the same
;; helper shape for RSA).
(define (pow-mod b e m)
  (let loop ([b (modulo b m)] [e e] [acc 1])
    (cond
      [(zero? e) acc]
      [(odd? e)
       (loop (modulo (* b b) m) (quotient e 2) (modulo (* acc b) m))]
      [else (loop (modulo (* b b) m) (quotient e 2) acc)])))

(define p (- (expt 2 255) 19))
(define L (+ (expt 2 252) 27742317777372353535851937790883648493))
(define d
  (modulo (- (* 121665 (pow-mod 121666 (- p 2) p))) p))
(define sqrt-m1 (pow-mod 2 (quotient (- p 1) 4) p))
(define base-y (modulo (* 4 (pow-mod 5 (- p 2) p)) p))

;; Recover a square root of (y^2-1)/(d*y^2+1); raises when y admits
;; no point on the curve. Either root is valid; callers pick the
;; parity they need (RFC 8032 section 5.1.3).
(define (recover-x y)
  (define xx (modulo (* (- (* y y) 1) (pow-mod (+ (* d y y) 1) (- p 2) p)) p))
  (define x (pow-mod xx (quotient (+ p 3) 8) p))
  (if (= (modulo (* x x) p) xx)
      x
      (let ([scaled (modulo (* x sqrt-m1) p)])
        (unless (= (modulo (* scaled scaled) p) xx)
          (raise-arguments-error
           'recover-x "y does not correspond to a curve point" "y" y))
        scaled)))

;; The base point keeps the even root (RFC 8032 section 5.1).
(define base-x
  (let ([x (recover-x base-y)]) (if (even? x) x (- p x))))

;; --- extended-coordinates point arithmetic ----------------------------

(struct pt (x y z t) #:transparent)

(define identity-pt (pt 0 1 1 0))
(define base-pt (pt base-x base-y 1 (modulo (* base-x base-y) p)))

(define (pt+ P Q)
  (define x1 (pt-x P)) (define y1 (pt-y P))
  (define z1 (pt-z P)) (define t1 (pt-t P))
  (define x2 (pt-x Q)) (define y2 (pt-y Q))
  (define z2 (pt-z Q)) (define t2 (pt-t Q))
  (define a (modulo (* (- y1 x1) (- y2 x2)) p))
  (define b (modulo (* (+ y1 x1) (+ y2 x2)) p))
  (define c (modulo (* 2 t1 t2 d) p))
  (define e (modulo (* 2 z1 z2) p))
  (define E (modulo (- b a) p))
  (define F (modulo (- e c) p))
  (define G (modulo (+ e c) p))
  (define H (modulo (+ b a) p))
  (pt (modulo (* E F) p)
      (modulo (* G H) p)
      (modulo (* F G) p)
      (modulo (* E H) p)))

(define (pt* k P)
  (let loop ([k k] [acc identity-pt] [doub P])
    (if (zero? k)
        acc
        (loop (quotient k 2)
              (if (odd? k) (pt+ acc doub) acc)
              (pt+ doub doub)))))

;; --- encodings ---------------------------------------------------------

(define (bytes->uint-le bs)
  (for/fold ([acc 0]) ([i (in-range (bytes-length bs))])
    (+ acc (* (bytes-ref bs i) (expt 256 i)))))

(define (uint->bytes-le x width)
  (define out (make-bytes width))
  (for ([i (in-range width)])
    (bytes-set! out i (bitwise-and x 255))
    (set! x (arithmetic-shift x -8)))
  out)

(define (point->bytes P)
  (define zi (pow-mod (pt-z P) (- p 2) p))
  (define x (modulo (* (pt-x P) zi) p))
  (define y (modulo (* (pt-y P) zi) p))
  (define out (uint->bytes-le y 32))
  (when (odd? x)
    (bytes-set! out 31 (bitwise-ior (bytes-ref out 31) 128)))
  out)

;; Returns the point or #f (non-canonical y, y >= p, off-curve,
;; inconsistent sign bit).
(define (bytes->point bs)
  (and (= (bytes-length bs) 32)
       (let* ([y (bytes->uint-le bs)]
              [sign (bitwise-and (arithmetic-shift y -255) 1)]
              [y (bitwise-and y (- (expt 2 255) 1))])
         (and (< y p)
              (with-handlers ([exn:fail:contract? (lambda (e) #f)])
                (define x (recover-x y))
                ;; Negating x (p - x) flips parity; x = 0 must carry
                ;; sign 0 (RFC 8032 section 5.1.3 decoding rule).
                (and (or (not (zero? x)) (zero? sign))
                     (let ([x* (if (= sign (if (odd? x) 1 0)) x (- p x))])
                       (pt x* y 1 (modulo (* x* y) p)))))))))

;; --- scalars -----------------------------------------------------------

(define (clamp b32)
  ;; Clear the low three bits and bit 255, set bit 254 (RFC 8032
  ;; section 5.1.5). 2^255-8 alone clears bits 0-2 and 255; a second
  ;; mask is unnecessary (and a negative mask operand corrupts the
  ;; result under Racket's exact-integer bitwise semantics).
  (bitwise-ior (bitwise-and (bytes->uint-le b32) (- (expt 2 255) 8))
               (expt 2 254)))

;; --- public API --------------------------------------------------------

(define (ed25519-keypair seed)
  (define h (sha512 seed))
  (define a (clamp (subbytes h 0 32)))
  (values (point->bytes (pt* a base-pt)) seed))

(define (ed25519-public-key-of seed)
  (define-values (pub _) (ed25519-keypair seed))
  pub)

(define (ed25519-sign seed message)
  (define h (sha512 seed))
  (define a (clamp (subbytes h 0 32)))
  (define prefix (subbytes h 32 64))
  (define A (point->bytes (pt* a base-pt)))
  (define r (modulo (bytes->uint-le (sha512 (bytes-append prefix message))) L))
  (define R (point->bytes (pt* r base-pt)))
  (define k
    (modulo (bytes->uint-le (sha512 (bytes-append R A message))) L))
  (bytes-append R (uint->bytes-le (modulo (+ r (* k a)) L) 32)))

(define (ed25519-verify? public message sig)
  (and (= (bytes-length public) 32)
       (= (bytes-length sig) 64)
       (let ([A (bytes->point public)]
             [R (bytes->point (subbytes sig 0 32))]
             [S (bytes->uint-le (subbytes sig 32 64))])
         (and A R
              ;; Canonical scalar: malleable S >= L encodings rejected.
              (< S L)
              (let ([k (modulo
                        (bytes->uint-le
                         (sha512 (bytes-append (subbytes sig 0 32)
                                               public
                                               message)))
                        L)])
                ;; [S]B == R + [k]A, compared through the canonical
                ;; affine encoding of both sides.
                (equal? (point->bytes (pt* S base-pt))
                        (point->bytes (pt+ R (pt* k A)))))))))
