#lang racket/base

;; Committed quickstart; CI runs this file verbatim.

(require jose)

(define payload #"{\"sub\":\"2026\",\"iss\":\"https://id.example\"}")

(define segment (base64url-encode payload))
(printf "segment: ~a\n" segment)
(printf "decoded: ~a\n" (base64url-decode segment))

(unless (equal? (base64url-decode segment) payload)
  (error 'quickstart "round-trip mismatch"))
(unless (string=? (base64url-encode #"foobar") "Zm9vYmFy")
  (error 'quickstart "RFC 4648 vector mismatch"))
(displayln "quickstart ok")
