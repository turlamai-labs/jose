#lang racket/base

;; Public SHA-2 digests (FIPS 180-4) over the same pure-Racket
;; primitives jose uses internally. Exposed for JOSE-adjacent
;; protocols that share the discipline: PKCE S256 challenges
;; (RFC 7636 section 4.2), TLS-bound values and native consumers.
;; The implementations carry the FIPS vectors and openssl
;; cross-checks in jose-test/sha2.rkt.

(require racket/contract)

(require "private/sha2.rkt")

(provide
 (contract-out
  [sha256 (-> bytes? bytes?)]
  [sha384 (-> bytes? bytes?)]
  [sha512 (-> bytes? bytes?)]))
