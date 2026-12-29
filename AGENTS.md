# jose

## Positioning

Pure-Racket JOSE primitives: RFC 7515 (JWS), RFC 7516 (JWE), RFC 7517
(JWK), and the base64url codec they share. Solves byte-level signing,
verification and key-material handling. Does not solve HTTP, OIDC
flows, key custody or policy — those belong to `oidc-client` (flows),
`keel` (contracts) and products (custody). Consumed by `oidc-client`;
planned consumer: the family IdP.

## Source map

- `jose/base64url.rkt` — RFC 7515 base64url codec (unpadded output, strict canonical decode)
- `jose/jwk.rkt` — JWK/JWKS parsing (oct, RSA public; RFC 7517/7518)
- `jose/jws.rkt` — JWS compact: HS256/384/512 sign+verify, RS256/384/512 verify (RFC 7515)
- `jose/digest.rkt` — public SHA-2 digests (FIPS 180-4) for JOSE-adjacent protocols
- `jose/private/sha2.rkt` — pure-Racket SHA-256/384/512, constants derived not transcribed
- `jose/private/hmac.rkt` — HMAC (RFC 2104)
- `jose/private/ed25519.rkt` — pure-Racket Ed25519 (RFC 8032), constants derived in code
- `jose/main.rkt` — public re-exports; a module appears here only after its RFC vectors pass
- `jose-test/` — reference vectors and negative cases
- `jose-test/data/wycheproof-eddsa.rkt` — Wycheproof EddsaVerify vectors (mechanically extracted)
- `jose-doc/` — Scribble manual
- `examples/jose-quickstart.rkt` — committed example, executed by CI

## Required checks

```sh
raco pkg install --auto --link .        # once, from the repo root
raco test -p jose
raco setup --doc-index --check-pkg-deps --pkgs jose
racket examples/jose-quickstart.rkt
```

## Family contracts

- Pure Racket on `base`; `rackunit-lib` is a runtime dep because tests ship in-package (ed25519 precedent).
- Every algorithm lands with its RFC test vectors (and Wycheproof sets when they exist) before it is re-exported from `main.rkt`.
- Cross-check against OpenSSL wherever the algorithm is externally available (ed25519 model).
- No keel, GUI, network or storage dependencies at this layer; jose stays embeddable by any host.
- 1.0 before any external consumer: zero compatibility promises until then; after 1.0, semver.

## Current decision

- Scope, validation charter and auth-stack slice order: [turlamai-labs/jose#1](https://github.com/turlamai-labs/jose/issues/1)
