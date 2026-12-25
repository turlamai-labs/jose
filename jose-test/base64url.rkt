#lang racket/base

;; Reference vectors: RFC 4648 section 11 (base64, shown here unpadded
;; base64url) and the RFC 7515 appendix A.1 protected header, plus
;; negative and canonicality checks.

(require rackunit racket/list
         jose)

(define rfc4648-vectors
  '(("" "")
    ("f" "Zg")
    ("fo" "Zm8")
    ("foo" "Zm9v")
    ("foob" "Zm9vYg")
    ("fooba" "Zm9vYmE")
    ("foobar" "Zm9vYmFy")))

(for ([pair (in-list rfc4648-vectors)])
  (define plain (first pair))
  (define encoded (second pair))
  (define in (string->bytes/utf-8 plain))
  (check-equal? (base64url-encode in) encoded
                (format "encode ~s" plain))
  (check-equal? (base64url-decode encoded) in
                (format "decode ~s" encoded)))

;; RFC 7515 appendix A.1: the JWS protected header
;;   {"typ":"JWT",\r\n "alg":"HS256"}
;; encodes to eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.
(check-equal?
 (base64url-encode #"{\"typ\":\"JWT\",\r\n \"alg\":\"HS256\"}")
 "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9")
(check-equal?
 (base64url-decode "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9")
 #"{\"typ\":\"JWT\",\r\n \"alg\":\"HS256\"}")

;; Tolerated padded forms decode to the same bytes (RFC 4648 3.2).
(check-equal? (base64url-decode "Zm8=") #"fo")
(check-equal? (base64url-decode "Zm9vYg==") #"foob")

;; Long input round-trip (crosses many chunks).
(define long-input (apply bytes (for/list ([i (in-range 1000)]) (modulo (* i 7) 256))))
(check-equal? (base64url-decode (base64url-encode long-input)) long-input)

;; Negative cases.
(check-exn exn:fail:contract? (lambda () (base64url-decode "Zm9v*")))   ; bad char
(check-exn exn:fail:contract? (lambda () (base64url-decode "Z")))       ; 1-char chunk
(check-exn exn:fail:contract? (lambda () (base64url-decode "Zm9vY")))   ; 1-char chunk
(check-exn exn:fail:contract? (lambda () (base64url-decode "Zm9=v")))   ; padding inside
(check-exn exn:fail:contract? (lambda () (base64url-decode "Zg===")))   ; too much padding
(check-exn exn:fail:contract? (lambda () (base64url-decode "Zh")))      ; non-canonical low bits
(check-exn exn:fail:contract? (lambda () (base64url-decode "Zm9")))     ; non-canonical tail
