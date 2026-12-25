#lang racket/base

;; Committed quickstart; CI runs this file verbatim.

(require jose)

;; base64url (RFC 7515 section 2)
(define payload #"{\"sub\":\"2026\",\"iss\":\"https://id.example\"}")
(define segment (base64url-encode payload))
(printf "segment: ~a\n" segment)
(unless (equal? (base64url-decode segment) payload)
  (error 'quickstart "round-trip mismatch"))
(unless (string=? (base64url-encode #"foobar") "Zm9vYmFy")
  (error 'quickstart "RFC 4648 vector mismatch"))

;; JWS (RFC 7515): HS256 sign, then verify
(define key (make-hmac-key #"an-example-symmetric-key-not-for-production"))
(define token (jws-sign #"hello, jws" (hasheq 'typ "JWT") key #:alg 'HS256))
(printf "token: ~a\n" token)
(define verified (jws-verify token key #:algorithms '(HS256)))
(printf "verified payload: ~a\n" (jws-payload verified))
(unless (equal? (jws-payload verified) #"hello, jws")
  (error 'quickstart "sign/verify round-trip mismatch"))
(displayln "quickstart ok")
