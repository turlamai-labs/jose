#lang racket/base

;; SHA-256 through the public jose/sha2 module: the RFC 7636 appendix B
;; PKCE challenge (the family consumer) and the contract.

(require rackunit
         jose/base64url
         jose/sha2)

;; RFC 7636 appendix B: verifier -> S256 challenge.
(define verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
(check-equal? (base64url-encode (sha256 (string->bytes/utf-8 verifier)))
              "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")

;; Output is a fresh byte string each time.
(check-false (eq? (sha256 #"x") (sha256 #"x")))
(check-equal? (bytes-length (sha256 #"")) 32)
(check-exn exn:fail:contract? (lambda () (sha256 "not bytes")))
