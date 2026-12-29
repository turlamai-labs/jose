#lang racket/base

;; JWS compact serialization (RFC 7515): parsing, HS256/384/512
;; signing and verification, RS256/384/512 verification (RSASSA-
;; PKCS1-v1_5, RFC 7518 section 3.3, verification only), and
;; EdDSA/Ed25519 signing and verification over the raw signing input
;; (PureEdDSA, RFC 8037 section 3.1, RFC 8032). Safe defaults
;; throughout: a non-empty algorithm allow-list is required,
;; "alg":"none" is never accepted, unrecognized "crit" extensions and
;; the RFC 7797 "b64" parameter are rejected, and signature
;; comparison reduces over all bytes rather than short-circuiting.

(require racket/contract json racket/list racket/string)

(provide
 (contract-out
  [jws-parse (-> string? jws?)]
  [jws-verify
   (->* (string? (or/c hmac-key? rsa-public-key? ed25519-public-key?))
        (#:algorithms (non-empty-listof symbol?))
        verified-jws?)]
  [jws-sign
   (->* (bytes? (or/c bytes? hash?) (or/c hmac-key? ed25519-private-key?))
        (#:alg (or/c 'HS256 'HS384 'HS512 'EdDSA))
        string?)]
  [hmac-key? (-> any/c boolean?)]
  [rsa-public-key? (-> any/c boolean?)]
  [ed25519-public-key? (-> any/c boolean?)]
  [ed25519-private-key? (-> any/c boolean?)]
  [make-hmac-key (-> bytes? hmac-key?)]
  [make-rsa-public-key
   (-> exact-positive-integer? exact-positive-integer? rsa-public-key?)]
  [make-ed25519-public-key
   (-> (and/c bytes? (lambda (b) (= (bytes-length b) 32)))
       ed25519-public-key?)]
  [make-ed25519-private-key
   (-> (and/c bytes? (lambda (b) (= (bytes-length b) 32)))
       ed25519-private-key?)]
  [make-ed25519-keypair
   (-> (and/c bytes? (lambda (b) (= (bytes-length b) 32)))
       (values ed25519-public-key? ed25519-private-key?))]
  [ed25519-keypair-seed
   (-> ed25519-private-key? (and/c bytes? (lambda (b) (= (bytes-length b) 32))))]
  [ed25519-public-key-a
   (-> ed25519-public-key? (and/c bytes? (lambda (b) (= (bytes-length b) 32))))]
  [exn:fail:jws? (-> any/c boolean?)]
  [exn:fail:jws-reason (-> exn:fail:jws? symbol?)]
  [jws? (-> any/c boolean?)]
  [jws-header-jsexpr (-> jws? hash?)]
  [jws-header-bytes (-> jws? bytes?)]
  [jws-payload (-> jws? bytes?)]
  [jws-signature (-> jws? bytes?)]
  [verified-jws? (-> any/c boolean?)]
  [jwk->key (-> (or/c jwk-oct? jwk-rsa? jwk-okp?)
                (or/c hmac-key? rsa-public-key?
                     ed25519-public-key? ed25519-private-key?))]
  [jwk->verification-key (-> (or/c jwk-oct? jwk-rsa? jwk-okp?)
                             (or/c hmac-key? rsa-public-key?
                                  ed25519-public-key?))]))

(require "base64url.rkt"
         "jwk.rkt"
         "private/ed25519.rkt"
         "private/hmac.rkt"
         "private/sha2.rkt")

(struct exn:fail:jws exn:fail (reason))
(struct jws (header-bytes payload signature header-jsexpr))
(struct verified-jws jws ())
(struct hmac-key (secret))
(struct rsa-public-key (n e))
(struct ed25519-public-key (a))
(struct ed25519-private-key (seed))

(define (make-hmac-key secret-bytes)
  (unless (bytes? secret-bytes)
    (raise-argument-error 'make-hmac-key "bytes?" secret-bytes))
  (hmac-key secret-bytes))

(define (make-rsa-public-key n e)
  (rsa-public-key n e))

(define (check-32 who b)
  (unless (and (bytes? b) (= (bytes-length b) 32))
    (raise-argument-error who "32-byte bytes?" b))
  b)

(define (make-ed25519-public-key a)
  (ed25519-public-key (check-32 'make-ed25519-public-key a)))

(define (make-ed25519-private-key seed)
  (ed25519-private-key (check-32 'make-ed25519-private-key seed)))

(define (make-ed25519-keypair seed)
  (check-32 'make-ed25519-keypair seed)
  (define-values (pub _) (ed25519-keypair seed))
  (values (ed25519-public-key pub) (ed25519-private-key seed)))

(define (ed25519-keypair-seed key)
  (ed25519-private-key-seed key))

(define (fail reason message)
  (raise (exn:fail:jws message (current-continuation-marks) reason)))

;; Comparison that reduces over every byte instead of short-circuiting
;; (best-effort in a non-constant-time runtime).
(define (bytes=-safe? a b)
  (and (= (bytes-length a) (bytes-length b))
       (= 0 (for/fold ([acc 0]) ([x (in-bytes a)] [y (in-bytes b)])
              (bitwise-ior acc (bitwise-xor x y))))))

;; --- parsing -------------------------------------------------------

(define (jws-parse compact)
  (define parts (string-split compact "." #:trim? #f))
  (unless (= 3 (length parts))
    (fail 'structure "JWS compact serialization must have three dot-separated segments"))
  (define header-b64 (first parts))
  (define payload-b64 (second parts))
  (define sig-b64 (third parts))
  (define header-bytes
    (with-handlers ([exn:fail:contract?
                     (lambda (e) (fail 'encoding "protected header is not valid base64url"))])
      (base64url-decode header-b64)))
  (define payload
    (with-handlers ([exn:fail:contract?
                     (lambda (e) (fail 'encoding "payload is not valid base64url"))])
      (base64url-decode payload-b64)))
  (define signature
    (with-handlers ([exn:fail:contract?
                     (lambda (e) (fail 'encoding "signature is not valid base64url"))])
      (base64url-decode sig-b64)))
  (define header-jsexpr
    (with-handlers
        ([exn:fail:read?
          (lambda (e) (fail 'header "protected header is not valid JSON"))])
      (string->jsexpr (bytes->string/utf-8 header-bytes) #:null (quote null))))
  (unless (hash? header-jsexpr)
    (fail 'header "protected header must be a JSON object"))
  (define alg (hash-ref header-jsexpr 'alg #f))
  (unless (string? alg)
    (fail 'header "protected header must carry a string \"alg\""))
  (jws header-bytes payload signature header-jsexpr))

;; --- header safety --------------------------------------------------

(define (check-header-safe! j)
  (define header (jws-header-jsexpr j))
  (define alg (string->symbol (hash-ref header 'alg)))
  (when (eq? alg 'none)
    (fail 'alg-none "\"alg\":\"none\" is never accepted"))
  (define crit (hash-ref header 'crit #f))
  (when (and crit (pair? crit))
    (fail 'unsupported-crit "unsupported \"crit\" extensions present"))
  (when (hash-ref header 'b64 #f)
    (fail 'unsupported-crit "the RFC 7797 \"b64\" parameter is not supported"))
  alg)

;; --- signing ---------------------------------------------------------

(define (jws-sign payload header key #:alg [alg 'HS256])
  (define header-bytes
    (cond
      [(bytes? header)
       (define parsed
         (with-handlers
             ([exn:fail:read?
               (lambda (e) (fail 'header "header bytes are not valid JSON"))])
           (string->jsexpr (bytes->string/utf-8 header) #:null (quote null))))
       (unless (hash? parsed)
         (fail 'header "header bytes must encode a JSON object"))
       (define found (hash-ref parsed 'alg #f))
       (cond
         [(not found)
          (fail 'header "pre-encoded header must carry \"alg\"")]
         [(not (equal? (string->symbol found) alg))
          (fail 'alg-conflict "header \"alg\" does not match the requested algorithm")])
       header]
      [(hash? header)
       (when (hash-ref header 'alg #f)
         (fail 'alg-conflict "pass \"alg\" via #:alg, not inside the header"))
       (bytes-append
        (string->bytes/utf-8
         (jsexpr->string (hash-set header 'alg (symbol->string alg)))))]
      [else (raise-argument-error 'jws-sign "(or/c bytes? hash?)" header)]))
  (define header-b64 (base64url-encode header-bytes))
  (define payload-b64 (base64url-encode payload))
  (define signing-input
    (string->bytes/utf-8 (string-append header-b64 "." payload-b64)))
  (define mac
    (case alg
      [(HS256) (hmac-sha256 (hmac-key-secret key) signing-input)]
      [(HS384) (hmac-sha384 (hmac-key-secret key) signing-input)]
      [(HS512) (hmac-sha512 (hmac-key-secret key) signing-input)]
      [(EdDSA)
       (unless (ed25519-private-key? key)
         (fail 'key-type-mismatch
               "EdDSA signing requires an ed25519-private-key"))
       (ed25519-sign (ed25519-private-key-seed key) signing-input)]
      [else (fail 'unsupported-alg
                  "jws-sign supports HS256/HS384/HS512/EdDSA only")]))
  (string-append header-b64 "." payload-b64 "." (base64url-encode mac)))

;; --- RSA verification (RFC 8017 section 8.2.2 simplified) -----------

;; DER helpers: encode DigestInfo as
;; SEQUENCE(SEQUENCE(OID, NULL), OCTET STRING digest) with short-form
;; lengths (every component here is well under 128 bytes).
;; Groups accumulate MSB-first (higher groups are consed in front),
;; so the loop result needs no final reverse.
(define (base128 v)
  (let loop ([v v] [acc (list (bitwise-and v 127))])
    (define next (arithmetic-shift v -7))
    (if (zero? next)
        acc
        (loop next (cons (bitwise-ior 128 (bitwise-and next 127)) acc)))))

(define (der-oid arcs)
  ;; First two arcs combine as 40*a + b (X.690 8.19.4).
  (define values (cons (+ (* 40 (first arcs)) (second arcs)) (drop arcs 2)))
  (define content (apply bytes (append* (map base128 values))))
  (bytes-append (bytes 6 (bytes-length content)) content))

(define (der-seq content)
  (bytes-append (bytes 48 (bytes-length content)) content))

(define (digest-info oid-arcs digest)
  (der-seq
   (bytes-append
    (der-seq (bytes-append (der-oid oid-arcs) (bytes 5 0)))
    (bytes-append (bytes 4 (bytes-length digest)) digest))))

;; Unsigned big-endian conversions for arbitrary widths (RSA moduli
;; exceed the 8-byte limit of integer-bytes->integer).
(define (bytes->uint bs)
  (for/fold ([acc 0]) ([b (in-bytes bs)]) (+ (* acc 256) b)))

(define (uint->bytes x width)
  (define out (make-bytes width))
  (for ([i (in-range width)])
    (bytes-set! out (- width 1 i) (bitwise-and x 255))
    (set! x (arithmetic-shift x -8)))
  out)

;; Square-and-multiply modular exponentiation on exact integers.
(define (pow-mod b e m)
  (let loop ([b (modulo b m)] [e e] [acc 1])
    (cond
      [(zero? e) acc]
      [(odd? e)
       (loop (modulo (* b b) m) (quotient e 2) (modulo (* acc b) m))]
      [else (loop (modulo (* b b) m) (quotient e 2) acc)])))

;; DigestInfo OIDs (NIST SHA-2 family, X.690 encoded in der-oid).
(define digest-oids
  '((RS256 2 16 840 1 101 3 4 2 1)
    (RS384 2 16 840 1 101 3 4 2 2)
    (RS512 2 16 840 1 101 3 4 2 3)))

(define (rsa-verify alg n e digest sig)
  (define k (quotient (+ (integer-length n) 7) 8))
  (unless (= (bytes-length sig) k)
    (fail 'signature-length "signature length does not match the modulus"))
  (define s (bytes->uint sig))
  (when (>= s n)
    (fail 'signature-out-of-range "signature integer is not below the modulus"))
  (define m (pow-mod s e n))
  (define em (uint->bytes m k))
  (define t (bytes-append (digest-info (rest (assq alg digest-oids)) digest)))
  (define ps-len (- k 3 (bytes-length t)))
  (when (< ps-len 8)
    (fail 'key-too-small "RSA modulus is too small for the digest"))
  (define expected
    (bytes-append (bytes 0 1) (make-bytes ps-len #xff) (bytes 0) t))
  (unless (bytes=-safe? em expected)
    (fail 'signature-mismatch "RSA signature does not verify")))

;; --- verification ----------------------------------------------------

(define (jws-verify compact key #:algorithms [allowed '(HS256)])
  (unless (and (list? allowed) (pair? allowed)
               (andmap symbol? allowed))
    (raise-arguments-error 'jws-verify
                           "#:algorithms must be a non-empty list of symbols"
                           "algorithms" allowed))
  (when (memq 'none allowed)
    (fail 'alg-none "\"alg\":\"none\" can never be allowed"))
  (define j (jws-parse compact))
  (define alg (check-header-safe! j))
  (unless (memq alg allowed)
    (fail 'alg-not-allowed
          (format "algorithm ~a is not in the allow-list" alg)))
  (define header-b64 (base64url-encode (jws-header-bytes j)))
  (define payload-b64 (base64url-encode (jws-payload j)))
  (define signing-input
    (string->bytes/utf-8 (string-append header-b64 "." payload-b64)))
  (case alg
    [(HS256 HS384 HS512)
     (unless (hmac-key? key)
       (fail 'key-type-mismatch "HMAC algorithms require an hmac-key"))
     (define mac
       (case alg
         [(HS256) (hmac-sha256 (hmac-key-secret key) signing-input)]
         [(HS384) (hmac-sha384 (hmac-key-secret key) signing-input)]
         [(HS512) (hmac-sha512 (hmac-key-secret key) signing-input)]))
     (unless (bytes=-safe? mac (jws-signature j))
       (fail 'signature-mismatch "HMAC does not match"))]
    [(RS256 RS384 RS512)
     (unless (rsa-public-key? key)
       (fail 'key-type-mismatch "RSA algorithms require an rsa-public-key"))
     (define digest
       (case alg
         [(RS256) (sha256 signing-input)]
         [(RS384) (sha384 signing-input)]
         [(RS512) (sha512 signing-input)]))
     (rsa-verify alg (rsa-public-key-n key) (rsa-public-key-e key)
                 digest (jws-signature j))]
    [(EdDSA)
     (unless (ed25519-public-key? key)
       (fail 'key-type-mismatch
             "EdDSA verification requires an ed25519-public-key"))
     (unless (ed25519-verify? (ed25519-public-key-a key)
                              signing-input (jws-signature j))
       (fail 'signature-mismatch "EdDSA signature does not verify"))]
    [else (fail 'unsupported-alg
                (format "algorithm ~a is not supported" alg))])
  (verified-jws (jws-header-bytes j) (jws-payload j)
                (jws-signature j) (jws-header-jsexpr j)))

;; --- JWK bridging -----------------------------------------------------

(define (jwk->key jwk)
  (cond
    [(jwk-oct? jwk) (hmac-key (jwk-oct-k jwk))]
    [(jwk-rsa? jwk) (rsa-public-key (jwk-rsa-n jwk) (jwk-rsa-e jwk))]
    [(jwk-okp? jwk)
     (cond
       [(jwk-okp-d jwk)
        (make-ed25519-private-key (jwk-okp-d jwk))]
       [else (make-ed25519-public-key (jwk-okp-x jwk))])]
    [else
     (raise-argument-error 'jwk->key "(or/c jwk-oct? jwk-rsa? jwk-okp?)"
                           jwk)]))

(define (jwk->verification-key jwk)
  (cond
    [(jwk-okp? jwk) (make-ed25519-public-key (jwk-okp-x jwk))]
    [else (jwk->key jwk)]))
