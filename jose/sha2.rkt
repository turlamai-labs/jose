#lang racket/base

;; Public SHA-256 for family packages that need a hash outside JWS (for
;; example PKCE code challenges). The implementation is the one JWS
;; already uses, so there is one SHA-2 in the family.

(require racket/contract
         "private/sha2.rkt")

(provide
 (contract-out
  [sha256 (-> bytes? bytes?)]))
