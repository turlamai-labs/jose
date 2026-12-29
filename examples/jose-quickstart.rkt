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

;; EdDSA (RFC 8037): Ed25519 keypair, sign, verify
(define-values (ed-pk ed-sk)
  (make-ed25519-keypair
   (base64url-decode
    "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A")))
(define ed-token (jws-sign #"hello, eddsa" (hasheq 'typ "JWT")
                           ed-sk #:alg 'EdDSA))
(define ed-verified (jws-verify ed-token ed-pk #:algorithms '(EdDSA)))
(printf "eddsa payload: ~a\n" (jws-payload ed-verified))
(unless (equal? (jws-payload ed-verified) #"hello, eddsa")
  (error 'quickstart "EdDSA round-trip mismatch"))
(displayln "quickstart ok")
