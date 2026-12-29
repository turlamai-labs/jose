# Changelog

## 0.3

- Ed25519 (RFC 8032) in pure Racket: curve constants derived in code
  (d as -121665/121666 reduced, the base point x recovered from
  y = 4/5, no transcribed tables), complete-addition-law point
  arithmetic in extended homogeneous coordinates, canonical decoding
  on both points and the scalar S (malleable S >= L encodings are
  rejected).
- EdDSA signing and verification in JWS (RFC 8037 section 3.1,
  PureEdDSA over the raw signing input): `jws-sign` accepts
  `#:alg 'EdDSA` with an `ed25519-private-key`;
  `jws-verify` accepts `ed25519-public-key`.
- Key lifecycle: `make-ed25519-keypair`, `make-ed25519-public-key`,
  `make-ed25519-private-key`, `ed25519-keypair-seed` and
  `ed25519-public-key-a`.
- JWK (RFC 8037): `kty` `"OKP"` with `crv` `"Ed25519"`, public `x`
  and optional private `d`; `jwk->key` returns the private key when
  `d` is present, `jwk->verification-key` always builds from `x`.
- Vectors: RFC 8032 section 7.1 (TEST 1-3 and the SHA(abc) test) for
  derivation, signing and verification, a malleability negative
  (S + L rejected), non-canonical and wrong-size inputs, plus OpenSSL
  cross-validation of the RFC signatures through raw SPKI keys where
  the CLI supports Ed25519 (LibreSSL builds skip silently).
- `jose/digest.rkt` re-exports the SHA-2 digests and `jose/hmac.rkt`
  the RFC 2104 HMACs as a public surface for JOSE-adjacent protocols
  (PKCE S256 challenges and the family IdP's PBKDF2 first).

## 0.1

- Initial repository slice: base64url codec per RFC 4648 section 5 as
  constrained by RFC 7515 section 2 (unpadded output, strict canonical
  decode, tolerated trailing padding), gated on RFC 4648 section 11
  vectors and the RFC 7515 appendix A.1 header vector.
- Repository infrastructure: CI matrix (Linux/macOS/Windows, Racket
  9.0/9.3), Scribble manual skeleton, committed quickstart, bilingual
  README, Apache-2.0 license with NOTICE.

## 0.2

- SHA-256/384/512 (FIPS 180-4) in pure Racket; constants derived in
  code from prime root fractions (ed25519 discipline), no transcribed
  tables. FIPS vectors plus openssl cross-checks at padding edges.
- HMAC per RFC 2104 (sha256/384/512); RFC 4231 cases + openssl
  cross-checks.
- JWK parsing (RFC 7517) for "oct" and "RSA" public keys; JWKS sets.
- JWS compact serialization (RFC 7515): HS256/384/512 sign+verify,
  RS256/384/512 verify (RSASSA-PKCS1-v1_5, DER DigestInfo built
  programmatically). Safe defaults: required alg allow-list,
  alg:none rejection, crit/b64 rejection, non-short-circuit compare.
- Vectors: RFC 7515 A.1 (exact reserialization) and A.2, mechanically
  extracted into jose-test/data/rfc7515.rkt.
