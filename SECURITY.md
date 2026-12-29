# Security Policy

## Scope

`jose` provides JOSE primitives (base64url now; JWS/JWE/JWK in later
slices). It verifies and encodes; it does not fetch keys over the
network, store keys, or decide policy. Callers own key custody and
trust configuration.

## Reporting a vulnerability

Report privately via GitHub security advisories for this repository
(Security → Report a vulnerability). Do not open a public issue for an
unreleased vulnerability. You will get a response within a few days;
fixes land on `main` and are released as a patch version.

## Per-module threat boundaries

- `base64url`: decoding is strict canonical; malleable encodings fail
  closed rather than aliasing key material.
- `private/sha2`, `private/hmac`: pure Racket, no side channels beyond
  interpreter timing; comparisons at the JWS layer reduce over all
  bytes.
- `private/ed25519`: point decoding rejects non-canonical y (y >= p),
  off-curve inputs and inconsistent sign bits, and verification
  rejects non-canonical S (S >= L), so malleable signatures cannot
  replay under a different encoding. Scalar arithmetic runs on exact
  integers; timing is not constant-time; signing with a
  private key on hardware shared with an attacker is out of scope.

## Trust model and limitations

- **Not constant time.** Racket bignum arithmetic leaks timing and
  cache information. This package makes no side-channel resistance
  claim; verification of public data is the intended use.
- **Strict decoding.** Malformed input is rejected, never repaired.
- No cryptography is exported before its RFC vectors and (where
  available) Wycheproof sets pass, and an OpenSSL cross-check exists.
