#lang racket/base

;; RFC 7515 appendix A.1 (HS256) and A.2 (RS256) end-to-end vectors
;; from data/rfc7515.rkt, plus the negative matrix for the safety
;; defaults (alg allow-list, alg:none, crit, tampering, key type,
;; structure).

(require rackunit racket/list racket/dict
         jose
         (prefix-in v: "data/rfc7515.rkt"))

(define a1 v:a1-hs256)
(define a2 v:a2-rs256)
(define (field case key) (dict-ref case key))

(define a1-compact
  (string-append (field a1 'header) "." (field a1 'payload) "." (field a1 'signature)))
(define a1-key
  (jwk->key (jwk-parse (format "{\"kty\":\"oct\",\"k\":\"~a\"}" (field a1 'oct-k)))))

;; A.1: verify with the RFC key, reproduce the exact serialization,
;; and confirm the payload bytes decode to the documented claim set.
(define a1-verified
  (jws-verify a1-compact a1-key #:algorithms '(HS256)))
(check-equal? (bytes->string/utf-8 (jws-payload a1-verified))
              "{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}")
(check-equal?
 (jws-sign (base64url-decode (field a1 'payload))
           (base64url-decode (field a1 'header))
           a1-key #:alg 'HS256)
 a1-compact)

;; A.2: RS256 verification with the RFC's RSA public JWK.
(define a2-compact
  (string-append (field a2 'header) "." (field a2 'payload) "." (field a2 'signature)))
(define a2-key
  (jwk->key (jwk-parse
             (format "{\"kty\":\"RSA\",\"n\":\"~a\",\"e\":\"~a\"}"
                     (field a2 'rsa-n) (field a2 'rsa-e)))))
(define a2-verified
  (jws-verify a2-compact a2-key #:algorithms '(RS256)))
(check-equal? (hash-ref (jws-header-jsexpr a2-verified) 'alg) "RS256")
(check-equal? (jws-payload a2-verified) (jws-payload a1-verified))

;; Sign/verify round trip for all HS algorithms.
(for ([alg (in-list '(HS256 HS384 HS512))])
  (define key (make-hmac-key (make-bytes 32 7)))
  (define token (jws-sign #"round-trip" (hasheq 'typ "JWT") key #:alg alg))
  (check-equal? (jws-payload
                 (jws-verify token key #:algorithms (list alg)))
                #"round-trip"))

;; --- negative matrix -------------------------------------------------

(define (reason-of thunk)
  (with-handlers ([exn:fail:jws? exn:fail:jws-reason])
    (thunk)
    'no-failure))

;; alg not in allow-list.
(check-equal?
 (reason-of (lambda () (jws-verify a1-compact a1-key #:algorithms '(HS512))))
 'alg-not-allowed)
;; alg:none.
(check-equal?
 (reason-of
  (lambda ()
    (jws-verify
     (string-append "eyJhbGciOiJub25lIn0." (field a1 'payload) ".") a1-key
     #:algorithms '(none))))
 'alg-none)
;; 'none can never be allowed.
(check-equal?
 (reason-of (lambda () (jws-verify a1-compact a1-key #:algorithms '(none HS256))))
 'alg-none)
;; tampered payload (one character replaced, length preserved).
(check-equal?
 (reason-of
  (lambda ()
    (define p (field a1 'payload))
    (define swapped
      (string-append (substring p 0 5)
                     (if (string=? (substring p 5 6) "a") "b" "a")
                     (substring p 6)))
    (jws-verify
     (string-append (field a1 'header) "." swapped "." (field a1 'signature))
     a1-key #:algorithms '(HS256))))
 'signature-mismatch)
;; tampered signature.
(check-equal?
 (reason-of
  (lambda ()
    (jws-verify
     (string-append (field a1 'header) "." (field a1 'payload) ".dBjftJeZ4CVP")
     a1-key #:algorithms '(HS256))))
 'signature-mismatch)
;; key type mismatch: RSA token with an HMAC key.
(check-equal?
 (reason-of (lambda () (jws-verify a2-compact a1-key #:algorithms '(RS256))))
 'key-type-mismatch)
;; key type mismatch: HMAC token with an RSA key.
(check-equal?
 (reason-of (lambda () (jws-verify a1-compact a2-key #:algorithms '(HS256))))
 'key-type-mismatch)
;; unrecognized crit extension.
(check-equal?
 (reason-of
  (lambda ()
    (define crit-header
      (base64url-encode #"{\"alg\":\"HS256\",\"crit\":[\"x5u\"]}"))
    (jws-verify (string-append crit-header "." (field a1 'payload) "."
                               (field a1 'signature))
                a1-key #:algorithms '(HS256))))
 'unsupported-crit)
;; structure: wrong segment count; missing alg; non-JSON header.
(check-equal?
 (reason-of (lambda () (jws-parse "a.b")))
 'structure)
(check-equal?
 (reason-of
  (lambda ()
    (jws-verify
     (string-append (base64url-encode #"{}") "." (field a1 'payload) "."
                    (field a1 'signature))
     a1-key #:algorithms '(HS256))))
 'header)
(check-equal?
 (reason-of
  (lambda ()
    (jws-verify
     (string-append (base64url-encode #"not json") "."
                    (field a1 'payload) "." (field a1 'signature))
     a1-key #:algorithms '(HS256))))
 'header)
;; sign refuses conflicting alg in pre-encoded headers.
(check-equal?
 (reason-of
  (lambda ()
    (jws-sign #"x" (base64url-decode (field a1 'header)) a1-key #:alg 'HS512)))
 'alg-conflict)

;; --- JWK parsing negatives ------------------------------------------

(define (jwk-error-of thunk)
  (with-handlers ([exn:fail:contract? (lambda (e) 'contract)])
    (thunk)
    'no-failure))

(check-equal? (jwk-error-of (lambda () (jwk-parse "{\"kty\":\"oct\"}")))
              'contract)                       ; missing k
(check-equal? (jwk-error-of (lambda () (jwk-parse "{\"kty\":\"EC\"}")))
              'contract)                       ; unsupported kty
(check-equal? (jwk-error-of (lambda () (jwk-parse "{\"kty\":\"RSA\",\"n\":\"AQAB\"}")))
              'contract)                       ; missing e
(check-equal? (jwk-error-of (lambda () (jwks-parse "{\"keys\":7}")))
              'contract)                       ; keys not an array
(check-true (pair? (jwks-parse "{\"keys\":[{\"kty\":\"oct\",\"k\":\"AA\"}]}")))
