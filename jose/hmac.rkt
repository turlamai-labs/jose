#lang racket/base

;; Public HMAC (RFC 2104) over the SHA-2 family, the same primitives
;; jose uses for the JWS HS* algorithms. Exposed for JOSE-adjacent
;; protocols (PBKDF2 in the family IdP first). The implementations
;; carry the RFC 4231 vectors and openssl cross-checks in
;; jose-test/hmac.rkt.

(require racket/contract)

(require "private/hmac.rkt")

(provide
 (contract-out
  [hmac-sha256 (-> bytes? bytes? bytes?)]
  [hmac-sha384 (-> bytes? bytes? bytes?)]
  [hmac-sha512 (-> bytes? bytes? bytes?)]))
