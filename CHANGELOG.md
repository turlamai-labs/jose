# Changelog

## 0.1

- Initial repository slice: base64url codec per RFC 4648 section 5 as
  constrained by RFC 7515 section 2 (unpadded output, strict canonical
  decode, tolerated trailing padding), gated on RFC 4648 section 11
  vectors and the RFC 7515 appendix A.1 header vector.
- Repository infrastructure: CI matrix (Linux/macOS/Windows, Racket
  9.0/9.3), Scribble manual skeleton, committed quickstart, bilingual
  README, Apache-2.0 license with NOTICE.
