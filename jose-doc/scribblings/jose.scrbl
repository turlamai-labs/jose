#lang scribble/manual

@(require (for-label jose))

@title{jose: JOSE primitives in Racket}

@defmodule[jose]

Pure-Racket primitives for the JSON Object Signing and Encryption
standards: @hyperlink["https://www.rfc-editor.org/rfc/rfc7515"]{RFC
7515} (JWS), @hyperlink["https://www.rfc-editor.org/rfc/rfc7516"]{RFC
7516} (JWE) and
@hyperlink["https://www.rfc-editor.org/rfc/rfc7517"]{RFC 7517} (JWK).

This package provides byte-level codecs and cryptographic verification
primitives. It does not fetch keys over the network, store keys, or
make policy decisions; callers own those concerns.

@section[#:tag "base64url"]{Base64url}

Encoding follows RFC 7515 section 2: the URL-safe alphabet and no @litchar{=}
padding. Decoding is strict: input must be canonical (unused low bits
must be zero), at most two trailing @litchar{=} characters are
tolerated, and anything else is rejected.

@defproc[(base64url-encode [in bytes?]) string?]{

Encodes @racket[in] as unpadded base64url.

@racketblock[
(base64url-encode #"foobar")
]}

@defproc[(base64url-decode [in string?]) bytes?]{

Decodes base64url, rejecting non-canonical input, invalid lengths and
misplaced padding.

@racketblock[
(base64url-decode "Zm9vYmFy")
]}

@section[#:tag "jwk"]{JWK and JWKS}

JWK parsing (RFC 7517) with key material decoded per JWA (RFC 7518
sections 6.2 and 6.3), restricted to the key types the supported JWS
algorithms use: @litchar{oct} symmetric keys and @litchar{RSA} public
keys. Private RSA parameters are accepted on input and ignored; only
@litchar{n} and @litchar{e} are retained for verification.

@defproc[(jwk-parse [in (or/c string? hash?)]) jwk?]{

Parses one JWK from its JSON text or a parsed JSON object (symbol keys,
as produced by @racket[string->jsexpr]). Raises
@racket[exn:fail:contract?] for a non-object, a missing or unsupported
@litchar{kty}, or a member that is not a string or not valid base64url.

@racketblock[
(jwk-kid (jwk-parse "{\"kty\": \"RSA\", \"kid\": \"key-1\", \"n\": \"...\", \"e\": \"AQAB\"}"))
]}

@defproc[(jwks-parse [in (or/c string? hash?)]) (listof jwk?)]{

Parses a JWK Set: a JSON object whose @litchar{keys} is an array of
JWK objects. Every key must parse; @racket[jwk-parse] decides what is
acceptable. Callers that need to skip unsupported keys can parse the
array themselves with @racket[jwk-parse].}

@defproc[(jwk? [v any/c]) boolean?]{
True for a parsed key of either supported type.}

@defproc[(jwk-oct? [v any/c]) boolean?]{
True for an @litchar{oct} key.}

@defproc[(jwk-rsa? [v any/c]) boolean?]{
True for an @litchar{RSA} public key.}

@deftogether[(
@defproc[(jwk-kty [jwk jwk?]) string?]
@defproc[(jwk-kid [jwk jwk?]) (or/c string? #f)]
@defproc[(jwk-alg [jwk jwk?]) (or/c string? #f)]
@defproc[(jwk-use [jwk jwk?]) (or/c string? #f)]
@defproc[(jwk-oct-k [jwk jwk-oct?]) bytes?]
@defproc[(jwk-rsa-n [jwk jwk-rsa?]) exact-positive-integer?]
@defproc[(jwk-rsa-e [jwk jwk-rsa?]) exact-positive-integer?]
)]{
Key members: @litchar{kty} is always present; @litchar{kid},
@litchar{alg} and @litchar{use} are @racket[#f] when absent. The
@litchar{oct} key material is the decoded @litchar{k} bytes; the RSA
modulus and exponent are decoded unsigned integers.}

@section{Verification keys}

@defproc[(jwk->verification-key [jwk (or/c jwk-oct? jwk-rsa?)]) any/c]{

Bridges a parsed JWK to the key value @litchar{jws-verify} expects:
@litchar{oct} keys become HMAC secrets, @litchar{RSA} keys become RSA
public keys. @litchar{jwk->key} is the same function.}

@section[#:tag "eddsa"]{EdDSA (Ed25519)}

PureEdDSA over the raw JWS signing input (RFC 8037 section 3.1,
RFC 8032). Keys are 32-byte values: the public key is the point
encoding, the private key is the seed.

@racketblock[
(define-values (pk sk)
  (make-ed25519-keypair
   (base64url-decode
    "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A")))
(define token (jws-sign #"payload" (hasheq 'typ "JWT") sk #:alg 'EdDSA))
(jws-payload (jws-verify token pk #:algorithms '(EdDSA)))
]

Verification rejects non-canonical point encodings and scalars
(@math{S >= L}), so malleable signatures fail closed. JWK keys of type
@litchar{"OKP"} with @litchar{"crv"} @litchar{"Ed25519"} parse
directly: @racket[jwk->key] returns a private key when @litchar{"d"}
is present, and @racket[jwk->verification-key] always builds the
public key from @litchar{"x"}.

@section{Roadmap}

Later slices add JWS compact verification (HS/RS families, then EdDSA
via the family @hyperlink["https://github.com/turlamai-labs"]{ed25519}
package where applicable), JWKS rotation support, and JWE.
Every algorithm ships with its RFC test vectors before it appears in
this manual.
