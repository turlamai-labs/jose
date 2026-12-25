#lang info

(define name "jose")
(define collection 'multi)
(define version "0.1")
(define pkg-desc "Pure-Racket JOSE: JWS, JWE and JWK (RFC 7515-7517)")
(define pkg-authors '(turlamai))
(define license 'Apache-2.0)

;; Tests ship inside this package (jose-test/), so their requirements
;; are runtime deps — raco setup --check-pkg-deps classifies jose-test
;; requires as run-mode (ed25519, glaze, foreman precedent).
(define deps '(["base" #:version "9.0"] "rackunit-lib"))
(define build-deps '("racket-doc" "scribble-lib"))
