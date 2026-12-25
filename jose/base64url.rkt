#lang racket/base

;; Base64url codec per RFC 4648 section 5 as constrained by RFC 7515
;; section 2: URL-safe alphabet, no "=" padding on encoded output, and
;; strict canonical decoding (leftover bits must be zero; one or two
;; trailing "=" characters are tolerated on decode).

(require racket/contract racket/list)

(provide
 (contract-out
  [base64url-encode (-> bytes? string?)]
  [base64url-decode (-> string? bytes?)]))

(define alphabet
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")

(define alphabet-vector
  (for/vector #:length 64 ([v (in-range 64)])
    (string-ref alphabet v)))

(define reverse-table
  (for/hash ([v (in-range 64)])
    (values (string-ref alphabet v) v)))

(define (six-bits v shift)
  (vector-ref alphabet-vector (bitwise-bit-field v shift (+ shift 6))))

(define (sextet c)
  (hash-ref
   reverse-table c
   (lambda ()
     (raise-arguments-error
      'base64url-decode "not a base64url character" "character" (string c)))))

;; Split a list into chunks of at most 4 elements (take/drop are safe
;; here because every chunk but the last has exactly 4 elements).
(define (chunks-of-4 lst)
  (let loop ([rest lst] [acc '()])
    (if (null? rest)
        (reverse acc)
        (let ([size (min 4 (length rest))])
          (loop (drop rest size) (cons (take rest size) acc))))))

(define (base64url-encode in)
  (define n (bytes-length in))
  (define full (quotient n 3))
  (define rest (remainder n 3))
  (define head
    (apply
     string
     (for*/list ([i (in-range full)]
                 [shift (in-list '(18 12 6 0))])
       (define v
         (+ (arithmetic-shift (bytes-ref in (* 3 i)) 16)
            (arithmetic-shift (bytes-ref in (+ 1 (* 3 i))) 8)
            (bytes-ref in (+ 2 (* 3 i)))))
       (six-bits v shift))))
  (define tail
    (cond
      [(= rest 1)
       (define v (arithmetic-shift (bytes-ref in (- n 1)) 16))
       (list (six-bits v 18) (six-bits v 12))]
      [(= rest 2)
       (define v
         (+ (arithmetic-shift (bytes-ref in (- n 2)) 16)
            (arithmetic-shift (bytes-ref in (- n 1)) 8)))
       (list (six-bits v 18) (six-bits v 12) (six-bits v 6))]
      [else '()]))
  (string-append head (apply string tail)))

(define (base64url-decode in)
  (define chars (string->list in))
  ;; Tolerate one or two trailing "=" (RFC 4648 section 3.2); padding
  ;; anywhere else is rejected, directly or by the length check below.
  (define-values (body padding)
    (let find-padding ([rest chars])
      (cond
        [(null? rest) (values chars 0)]
        [(eq? #\= (car rest))
         (for ([c (in-list rest)])
           (unless (eq? c #\=)
             (raise-arguments-error
              'base64url-decode
              "padding character inside base64url payload" "input" in)))
         (values (take chars (- (length chars) (length rest)))
                 (length rest))]
        [else (find-padding (cdr rest))])))
  (unless (<= padding 2)
    (raise-arguments-error
     'base64url-decode "more than two padding characters" "input" in))
  (unless (memv (remainder (length body) 4) '(0 2 3))
    (raise-arguments-error
     'base64url-decode
     "invalid base64url length (a final chunk of one character cannot decode)"
     "input" in))
  (define out
    (for/list ([chunk (in-list (chunks-of-4 body))])
      (define vs (map sextet chunk))
      (define (low-bits-zero? v count)
        (= 0 (bitwise-bit-field v 0 count)))
      (case (length vs)
        [(4)
         (define v
           (+ (arithmetic-shift (first vs) 18)
              (arithmetic-shift (second vs) 12)
              (arithmetic-shift (third vs) 6)
              (fourth vs)))
         (list (bitwise-bit-field v 16 24)
               (bitwise-bit-field v 8 16)
               (bitwise-bit-field v 0 8))]
        [(3)
         (unless (low-bits-zero? (third vs) 2)
           (raise-arguments-error
            'base64url-decode "non-canonical base64url (low bits set)"
            "input" in))
         (define v
           (+ (arithmetic-shift (first vs) 18)
              (arithmetic-shift (second vs) 12)
              (arithmetic-shift (third vs) 6)))
         (list (bitwise-bit-field v 16 24) (bitwise-bit-field v 8 16))]
        [(2)
         (unless (low-bits-zero? (second vs) 4)
           (raise-arguments-error
            'base64url-decode "non-canonical base64url (low bits set)"
            "input" in))
         (define v
           (+ (arithmetic-shift (first vs) 18)
              (arithmetic-shift (second vs) 12)))
         (list (bitwise-bit-field v 16 24))]
        [else
         (raise-arguments-error
          'base64url-decode "invalid final base64url chunk" "input" in)])))
  (apply bytes (append* out)))
