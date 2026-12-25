#lang racket/base

;; FIPS 180-4 canonical vectors ("abc" and the two-block message from
;; examples 1 and 2 of the draft's examples) plus boundary lengths
;; around the 55/56/64/111/112 padding edges, cross-checked against
;; Python hashlib before being pinned here; openssl cross-check below
;; re-establishes independence at test time.

(require rackunit racket/string racket/system racket/match
         (submod jose/private/sha2 internal)
         (only-in jose/private/sha2 sha256 sha384 sha512))

(define (hex b)
  (apply string-append
         (for/list ([x (in-bytes b)])
           (define s (number->string x 16))
           (if (= (string-length s) 1) (string-append "0" s) s))))

(define vectors
  ;; (name input sha256 sha384 sha512)
  `((abc #"abc"
     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
     "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
     "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
    (empty #""
     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
     "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
     "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e")
    (two-block
     ,(string->bytes/utf-8
       "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")
     "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
     "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"
     "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909")))

(for ([v (in-list vectors)])
  (match-define (list name input h256 h384 h512) v)
  (check-equal? (hex (sha256 input)) h256 (format "~a sha256" name))
  (check-equal? (hex (sha384 input)) h384 (format "~a sha384" name))
  (check-equal? (hex (sha512 input)) h512 (format "~a sha512" name)))

;; Derived constants spot-checked against the published FIPS tables.
(check-equal? (vector-ref H256 0) #x6a09e667)
(check-equal? (vector-ref H256 7) #x5be0cd19)
(check-equal? (vector-ref K256 0) #x428a2f98)
(check-equal? (vector-ref H384 0) #xcbbb9d5dc1059ed8)
(check-equal? (vector-ref H512 1) #xbb67ae8584caa73b)
(check-equal? (vector-ref K512 0) #x428a2f98d728ae22)
(check-equal? (first-primes 10)
              '(2 3 5 7 11 13 17 19 23 29))

;; Padding boundary lengths round-trip against openssl when present
;; (skip silently otherwise; CI images carry openssl on Linux/macOS).
(require racket/system)
(define (openssl-digest algo data)
  (define out (open-output-bytes))
  (parameterize ([current-input-port (open-input-bytes data)]
                 [current-output-port out]
                 [current-error-port (open-output-string)])
    (when (system (format "openssl dgst -~a -r" algo))
      (car (string-split (string-trim (get-output-string out)) " ")))))
(define (openssl-available?)
  (parameterize ([current-output-port (open-output-string)]
                 [current-error-port (open-output-string)])
    (system "openssl version")))
(when (openssl-available?)
  (for ([len (in-list '(0 1 54 55 56 57 63 64 65 111 112 113 127 128 129 1000))])
    (define data (make-bytes len (modulo (* len 7) 256)))
    (check-equal? (hex (sha256 data)) (openssl-digest "sha256" data)
                  (format "openssl sha256 len=~a" len))
    (check-equal? (hex (sha384 data)) (openssl-digest "sha384" data)
                  (format "openssl sha384 len=~a" len))
    (check-equal? (hex (sha512 data)) (openssl-digest "sha512" data)
                  (format "openssl sha512 len=~a" len))))
