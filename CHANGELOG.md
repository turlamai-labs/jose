# Changelog

## Unreleased

- `jose/sha2`: public `sha256` (the implementation JWS already uses) so
  family packages such as oidc-client can build PKCE S256 challenges
  without a second SHA-2.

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
