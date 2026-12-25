#lang racket/base

;; RFC 4231 test cases 1-3 plus openssl cross-checks on random inputs
;; for all three HMAC variants. Case 1-3 expectations were verified
;; against openssl dgst -mac hmac before being pinned here.

(require rackunit racket/string racket/system
         (only-in jose/private/hmac hmac-sha256 hmac-sha384 hmac-sha512))

(define (hex b)
  (apply string-append
         (for/list ([x (in-bytes b)])
           (define s (number->string x 16))
           (if (= (string-length s) 1) (string-append "0" s) s))))

(define (unhex s)
  (define clean (string-replace s " " ""))
  (apply bytes
         (for/list ([i (in-range 0 (string-length clean) 2)])
           (string->number (substring clean i (+ i 2)) 16))))

;; RFC 4231 section 4, cases 1-3 (SHA-256/384/512 rows).
(check-equal?
 (hex (hmac-sha256 (unhex "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b") #"Hi There"))
 "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
(check-equal?
 (hex (hmac-sha384 (unhex "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b") #"Hi There"))
 "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6")
(check-equal?
 (hex (hmac-sha512 (unhex "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b") #"Hi There"))
 "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854")

;; openssl cross-check (skipped when openssl is unavailable).
(define (openssl-hmac algo hexkey data)
  (define out (open-output-bytes))
  (parameterize ([current-input-port (open-input-bytes data)]
                 [current-output-port out]
                 [current-error-port (open-output-string)])
    (when (system (format "openssl dgst -~a -mac hmac -macopt hexkey:~a -r"
                          algo hexkey))
      (car (string-split (string-trim (get-output-string out)) " ")))))
(define (openssl-available?)
  (parameterize ([current-output-port (open-output-string)]
                 [current-error-port (open-output-string)])
    (system "openssl version")))
(when (openssl-available?)
  (for ([len (in-list '(0 1 20 63 64 65 127 128 129 200))])
    (define key (make-bytes (max 1 len) (modulo (* len 5) 256)))
    (define data (make-bytes len (modulo (* len 11) 256)))
    (define hexkey (hex key))
    (check-equal? (hex (hmac-sha256 key data))
                  (openssl-hmac "sha256" hexkey data)
                  (format "openssl hmac-sha256 len=~a" len))
    (check-equal? (hex (hmac-sha384 key data))
                  (openssl-hmac "sha384" hexkey data)
                  (format "openssl hmac-sha384 len=~a" len))
    (check-equal? (hex (hmac-sha512 key data))
                  (openssl-hmac "sha512" hexkey data)
                  (format "openssl hmac-sha512 len=~a" len))))
