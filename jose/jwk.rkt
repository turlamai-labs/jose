#lang racket/base

;; JWK (RFC 7517) parsing with key material decoded per JWA (RFC 7518
;; sections 6.2 and 6.3) and RFC 8037 (OKP/Ed25519), restricted to
;; the key types usable by the JWS algorithms this package supports:
;; "oct" symmetric keys, "RSA" public keys and Ed25519 "OKP" keys.
;; Private RSA parameters are accepted on input and ignored; only n
;; and e are retained for verification. OKP keys carry the optional
;; private member "d" (the 32-byte seed).

(require racket/contract json)

(provide
 (contract-out
  [jwk? (-> any/c boolean?)]
  [jwk-oct? (-> any/c boolean?)]
  [jwk-rsa? (-> any/c boolean?)]
  [jwk-okp? (-> any/c boolean?)]
  [jwk-kty (-> jwk? string?)]
  [jwk-kid (-> jwk? (or/c string? #f))]
  [jwk-alg (-> jwk? (or/c string? #f))]
  [jwk-use (-> jwk? (or/c string? #f))]
  [jwk-oct-k (-> jwk-oct? bytes?)]
  [jwk-rsa-n (-> jwk-rsa? exact-positive-integer?)]
  [jwk-rsa-e (-> jwk-rsa? exact-positive-integer?)]
  [jwk-okp-crv (-> jwk-okp? string?)]
  [jwk-okp-x (-> jwk-okp? bytes?)]
  [jwk-okp-d (-> jwk-okp? (or/c bytes? #f))]
  [jwk-parse (-> (or/c string? hash?) jwk?)]
  [jwks-parse (-> (or/c string? hash?) (listof jwk?))]))

(require "base64url.rkt")

(struct jwk (kty kid alg use))
(struct jwk-oct jwk (k))
(struct jwk-rsa jwk (n e))
(struct jwk-okp jwk (crv x d))

(define (jsexpr-object? x) (hash? x))

;; Unsigned big-endian conversions for arbitrary widths (RSA moduli
;; exceed the 8-byte limit of integer-bytes->integer).
(define (bytes->uint bs)
  (for/fold ([acc 0]) ([b (in-bytes bs)]) (+ (* acc 256) b)))

(define (decode-member who obj name)
  (define raw (hash-ref obj (string->symbol name) #f))
  (cond
    [(not raw)
     (raise-arguments-error who (format "missing \"~a\" member" name)
                            "jwk" obj)]
    [(not (string? raw))
     (raise-arguments-error who (format "\"~a\" member must be a string" name)
                            "jwk" obj)]
    [else
     (with-handlers
         ([exn:fail:contract?
           (lambda (e)
             (raise-arguments-error
              who (format "\"~a\" member is not valid base64url" name)
              "jwk" obj))])
       (base64url-decode raw))]))

(define (parse-one obj)
  (define who 'jwk-parse)
  (unless (jsexpr-object? obj)
    (raise-arguments-error who "JWK must be a JSON object" "jwk" obj))
  (define kty (hash-ref obj 'kty #f))
  (define (member name)
    (define v (hash-ref obj (string->symbol name) #f))
    (and (string? v) v))
  (define kid (member "kid"))
  (define alg (member "alg"))
  (define use (member "use"))
  (cond
    [(not (string? kty))
     (raise-arguments-error who "missing or non-string \"kty\" member"
                            "jwk" obj)]
    [(string=? kty "oct")
     (jwk-oct kty kid alg use (decode-member who obj "k"))]
    [(string=? kty "RSA")
     (define n (bytes->uint (decode-member who obj "n")))
     (define e (bytes->uint (decode-member who obj "e")))
     (cond
       [(not (exact-positive-integer? n))
        (raise-arguments-error who "\"n\" must encode a positive integer"
                               "jwk" obj)]
       [(not (exact-positive-integer? e))
        (raise-arguments-error who "\"e\" must encode a positive integer"
                               "jwk" obj)]
       [else (jwk-rsa kty kid alg use n e)])]
    [(string=? kty "OKP")
     (define crv (member "crv"))
     (unless (and crv (string=? crv "Ed25519"))
       (raise-arguments-error
        who "unsupported \"crv\" (this package supports Ed25519)"
        "jwk" obj "crv" crv))
     (define x (decode-member who obj "x"))
     (define d-raw (hash-ref obj 'd #f))
     (define d
       (cond
         [(not d-raw) #f]
         [(not (string? d-raw))
          (raise-arguments-error who "\"d\" member must be a string"
                                 "jwk" obj)]
         [else
          (with-handlers
              ([exn:fail:contract?
                (lambda (e)
                  (raise-arguments-error
                   who "\"d\" member is not valid base64url" "jwk" obj))])
            (base64url-decode d-raw))]))
     (jwk-okp kty kid alg use crv x d)]
    [else
     (raise-arguments-error
      who "unsupported \"kty\" (this package supports \"oct\", \"RSA\" and \"OKP\")"
      "jwk" obj "kty" kty)]))

(define (parse-json who input)
  (with-handlers
      ([exn:fail:read?
        (lambda (e)
          (raise-arguments-error who "input is not valid JSON" "input" input))])
    (string->jsexpr input #:null (quote null))))

(define (jwk-parse input)
  (parse-one (if (string? input) (parse-json 'jwk-parse input) input)))

(define (jwks-parse input)
  (define who 'jwks-parse)
  (define obj (if (string? input) (parse-json who input) input))
  (unless (jsexpr-object? obj)
    (raise-arguments-error who "JWKS must be a JSON object" "input" obj))
  (define keys (hash-ref obj 'keys #f))
  (unless (and (list? keys) (andmap jsexpr-object? keys))
    (raise-arguments-error who "\"keys\" must be an array of JSON objects"
                            "input" obj))
  (map parse-one keys))
