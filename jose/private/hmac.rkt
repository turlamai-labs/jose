#lang racket/base

;; HMAC construction (RFC 2104) over the SHA-2 family from
;; private/sha2.rkt. Block sizes per FIPS 180-4 / RFC 4231: 64 bytes
;; for SHA-256, 128 bytes for SHA-384 and SHA-512.

(require racket/contract)

(provide
 (contract-out
  [hmac-sha256 (-> bytes? bytes? bytes?)]
  [hmac-sha384 (-> bytes? bytes? bytes?)]
  [hmac-sha512 (-> bytes? bytes? bytes?)]))

(require "sha2.rkt")

(define (xor-mask bs mask)
  (define out (make-bytes (bytes-length bs)))
  (for ([i (in-range (bytes-length bs))])
    (bytes-set! out i (bitwise-xor (bytes-ref bs i) mask)))
  out)

(define (hmac hash block-size key msg)
  (define k (if (> (bytes-length key) block-size) (hash key) key))
  (define padded (bytes-append k (make-bytes (- block-size (bytes-length k)))))
  (define ipad (xor-mask padded #x36))
  (define opad (xor-mask padded #x5c))
  (hash (bytes-append opad (hash (bytes-append ipad msg)))))

(define (hmac-sha256 key msg) (hmac sha256 64 key msg))
(define (hmac-sha384 key msg) (hmac sha384 128 key msg))
(define (hmac-sha512 key msg) (hmac sha512 128 key msg))
