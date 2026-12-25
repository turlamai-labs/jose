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

@section{Roadmap}

Later slices add JWS compact verification (HS/RS families, then EdDSA
via the family @hyperlink["https://github.com/turlamai-labs"]{ed25519}
package where applicable), JWK parsing and rotation support, and JWE.
Every algorithm ships with its RFC test vectors before it appears in
this manual.
