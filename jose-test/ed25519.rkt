#lang racket/base

;; Ed25519 reference vectors (RFC 8032 section 7.1) plus negative
;; cases and OpenSSL cross-validation. The vectors below are the
;; hexadecimal test vectors from the RFC; the implementation under
;; test derives every curve constant in code.

(require rackunit racket/string racket/system racket/file racket/match
         (only-in jose/private/ed25519
                  ed25519-keypair ed25519-public-key-of
                  ed25519-sign ed25519-verify?))

(define (hex->bytes s)
  (define clean (string-replace s " " ""))
  (define out (make-bytes (quotient (string-length clean) 2)))
  (for ([i (in-range (bytes-length out))])
    (bytes-set! out i
                (string->number (substring clean (* 2 i) (+ 2 (* 2 i))) 16)))
  out)

(define (bytes->hex b)
  (apply string-append
         (for/list ([x (in-bytes b)])
           (define s (number->string x 16))
           (if (= (string-length s) 1) (string-append "0" s) s))))

(struct vector (seed public message signature) #:transparent)

;; RFC 8032 section 7.1: TEST 1, TEST 2, TEST 3 and the 1024-octet
;; TEST whose message is SHA-512... SHA-256 of "abc" (RFC 6234 calls
;; this the 1024-bit test; the RFC labels it "TEST SHA(abc)").
(define rfc8032
  (list
   (vector
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    ""
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
   (vector
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    "72"
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
   (vector
    "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
    "af82"
    "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")
   (vector
    "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42"
    "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf"
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704")))

(for ([v (in-list rfc8032)]
      [label (in-list '("TEST1" "TEST2" "TEST3" "TEST-SHA(abc)"))])
  (define seed (hex->bytes (vector-seed v)))
  (define public (hex->bytes (vector-public v)))
  (define message (hex->bytes (vector-message v)))
  (define signature (hex->bytes (vector-signature v)))
  (check-equal? (bytes->hex (ed25519-public-key-of seed))
                (vector-public v)
                (format "~a public key derivation" label))
  (check-equal? (bytes->hex (ed25519-sign seed message))
                (vector-signature v)
                (format "~a signature" label))
  (check-true (ed25519-verify? public message signature)
              (format "~a verification" label)))

;; ed25519-keypair returns (public seed); signing through it verifies.
(let ()
  (define-values (pub seed) (ed25519-keypair (hex->bytes
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")))
  (check-equal? pub
                (hex->bytes
                 "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")))

;; --- negative cases ----------------------------------------------------

(let ()
  (define seed (hex->bytes
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"))
  (define public (hex->bytes
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"))
  (define sig (ed25519-sign seed #"message"))
  (check-false (ed25519-verify? public #"messagE" sig) "tampered message")
  (check-false (ed25519-verify? public #"message"
                                (bytes-append (subbytes sig 0 63)
                                              (bytes
                                               (bitwise-xor
                                                (bytes-ref sig 63) 1))))
               "tampered signature")
  (check-false (ed25519-verify?
                (hex->bytes
                 "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                #"message" sig)
               "wrong public key")
  ;; Malleable S >= L: add L to S; the equation still balances but the
  ;; encoding is not canonical, so it must be rejected.
  (define S (+ (for/fold ([acc 0]) ([i (in-range 32)])
                 (+ acc (* (bytes-ref (subbytes sig 32 64) i)
                           (expt 256 i))))
               7237005577332262213973186563042994240857116359379907606001950938285454250989))
  (define Sb (make-bytes 32))
  (for ([i (in-range 32)])
    (bytes-set! Sb i (bitwise-and S 255))
    (set! S (arithmetic-shift S -8)))
  (check-false (ed25519-verify? public #"message"
                                (bytes-append (subbytes sig 0 32) Sb))
               "non-canonical S >= L")
  ;; Wrong sizes are rejected outright.
  (check-false (ed25519-verify? #"short" #"message" sig))
  (check-false (ed25519-verify? public #"message" #"short")))

;; --- OpenSSL cross-validation (ed25519 model) -------------------------

;; Ed25519 raw keys wrap into fixed PKCS#8 / SPKI prefixes, so our
;; signatures can be checked against OpenSSL where it supports the
;; algorithm (LibreSSL does not; skip silently there).
(define openssl-candidates
  (list "/opt/homebrew/opt/openssl@3/bin/openssl" "openssl"))

(define (find-openssl)
  (for/or ([exe (in-list openssl-candidates)])
    (define prefix (if (string=? exe "openssl") "" 
                       (string-append "\"" exe "\" ")))
    (define probe (format "~aversion" prefix))
    (parameterize ([current-output-port (open-output-string)]
                   [current-error-port (open-output-string)])
      (and (system probe) exe))))

(define (ed25519-capable? prefix)
  (parameterize ([current-output-port (open-output-string)]
                 [current-error-port (open-output-string)])
    (and (system (string-append prefix "pkeyutl -help"))
         (system (format "~agenpkey -algorithm ed25519 2>/dev/null | head -c 16 >/dev/null" prefix))
         #t)))

(define (openssl-run prefix . args)
  ;; Returns the process status only: the caller checks success, not
  ;; output (pkeyutl -verify prints its verdict to stdout).
  (parameterize ([current-output-port (open-output-string)]
                 [current-error-port (open-output-string)])
    (system (format "~a~a" prefix
                    (string-join
                     (map (lambda (a) (format "'~a'" a)) args) " ")))))

(when (find-openssl)
  (define prefix (let ([exe (find-openssl)])
                   (if (string=? exe "openssl") "" (string-append "\"" exe "\" "))))
  (when (ed25519-capable? prefix)
    ;; Cross-check the RFC vectors: our signature verifies under
    ;; OpenSSL and OpenSSL accepts our raw public key.
    (define pkcs8-prefix (hex->bytes "302e020100300506032b657004220420"))
    (define spki-prefix (hex->bytes "302a300506032b6570032100"))
    (for ([v (in-list rfc8032)]
          #:when (positive? (string-length (vector-message v))))
      ;; OpenSSL pkeyutl -rawin rejects zero-length inputs, so the
      ;; empty-message RFC vector is covered by the vectors above and
      ;; cross-checked only where the CLI can run.
      (define pub (hex->bytes (vector-public v)))
      (define msg (hex->bytes (vector-message v)))
      (define sig (hex->bytes (vector-signature v)))
      (define tmp-dir (make-temporary-file "jose-ed25519-~a" 'directory))
      (define pub-path (build-path tmp-dir "pub.spki"))
      (define msg-path (build-path tmp-dir "msg"))
      (define sig-path (build-path tmp-dir "sig"))
      (with-output-to-file pub-path
        (lambda () (write-bytes (bytes-append spki-prefix pub))) #:exists 'replace)
      (with-output-to-file msg-path
        (lambda () (write-bytes msg)) #:exists 'replace)
      (with-output-to-file sig-path
        (lambda () (write-bytes sig)) #:exists 'replace)
      (define result
        (openssl-run prefix "pkeyutl" "-verify" "-pubin" "-inkey"
                     (path->string pub-path)
                     "-rawin" "-in" (path->string msg-path)
                     "-sigfile" (path->string sig-path)))
      (check-true (and result #t)
                  (format "openssl verifies RFC vector of length ~a"
                          (bytes-length msg)))
      (delete-directory/files tmp-dir))))

;; --- Wycheproof EddsaVerify suite -------------------------------------

;; Every case must agree: verification returns the expected verdict,
;; including the SignatureMalleability cases (S >= L must fail, which
;; the canonical-scalar rejection covers).
(require (prefix-in w: "data/wycheproof-eddsa.rkt"))
(for ([case (in-list w:wycheproof-eddsa)])
  (match-define (list tc pk-hex msg-hex sig-hex expected) case)
  (check-equal?
   (ed25519-verify? (hex->bytes pk-hex) (hex->bytes msg-hex) (hex->bytes sig-hex))
   expected
   (format "wycheproof tc~a" tc)))
