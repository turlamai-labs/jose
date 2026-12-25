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

## Trust model and limitations

- **Not constant time.** Racket bignum arithmetic leaks timing and
  cache information. This package makes no side-channel resistance
  claim; verification of public data is the intended use.
- **Strict decoding.** Malformed input is rejected, never repaired.
- No cryptography is exported before its RFC vectors and (where
  available) Wycheproof sets pass, and an OpenSSL cross-check exists.
