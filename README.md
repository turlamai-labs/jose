# jose

Pure-Racket JOSE primitives — [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) (JWS), [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516) (JWE), [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517) (JWK) — for signing, verification and key-material handling in Racket applications.

Status: pre-release (0.1.x ships the base64url codec; JWS/JWE/JWK land slice by slice, each gated on its RFC test vectors). Not yet published on the Racket package catalog; install from this repository. Racket 9.0+, no system dependencies.

## Install

```sh
raco pkg install https://github.com/turlamai-labs/jose.git
```

## Quickstart

```racket
#lang racket/base

(require jose)

(define payload #"{\"sub\":\"2026\",\"iss\":\"https://id.example\"}")

(base64url-encode payload)              ; => "eyJzdWIiOiIyMDI2IiwiaXNzIjoiaHR0cHM6Ly9pZC5leGFtcGxlIn0"
(base64url-decode "Zm9vYmFy")           ; => #"foobar"
```

The executable version of this example is [examples/jose-quickstart.rkt](examples/jose-quickstart.rkt); CI runs it on every push.

## API documentation

Rendered locally with `raco docs`, or read [jose-doc/scribblings/jose.scrbl](jose-doc/scribblings/jose.scrbl). Encoding emits unpadded base64url per RFC 7515 section 2; decoding is strict and rejects non-canonical input.

## Development

```sh
git clone https://github.com/turlamai-labs/jose && cd jose
raco pkg install --auto --link .
raco test -p jose
raco setup --doc-index --check-pkg-deps --pkgs jose
racket examples/jose-quickstart.rkt
```

CI runs these on Linux, macOS and Windows against Racket 9.0 and 9.3. Report vulnerabilities privately via GitHub security advisories (see [SECURITY.md](SECURITY.md)).

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE). · [简体中文](README.zh-CN.md)
