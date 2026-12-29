# jose

纯 Racket 的 JOSE 原语:[RFC 7515](https://www.rfc-editor.org/rfc/rfc7515)(JWS)、[RFC 7516](https://www.rfc-editor.org/rfc/rfc7516)(JWE)、[RFC 7517](https://www.rfc-editor.org/rfc/rfc7517)(JWK),为 Racket 应用提供签名、验证与密钥材料的底层处理。

状态:v0.3——base64url、SHA-2、HMAC、JWK/JWKS 解析、JWS(HS256/384/512 签验 + RS256/384/512 验证 + EdDSA/Ed25519 签验),每个算法以 RFC 测试向量为门禁。已发布到 [Racket 包目录](https://pkgs.racket-lang.org/package/jose);Racket 9.0+,无系统依赖。

## 安装

```sh
raco pkg install jose
# 源码安装:raco pkg install https://github.com/turlamai-labs/jose.git
```

## 快速上手

```racket
#lang racket/base

(require jose)

(define payload #"{\"sub\":\"2026\",\"iss\":\"https://id.example\"}")

(base64url-encode payload)              ; => "eyJzdWIiOiIyMDI2IiwiaXNzIjoiaHR0cHM6Ly9pZC5leGFtcGxlIn0"
(base64url-decode "Zm9vYmFy")           ; => #"foobar"
```

可执行版本见 [examples/jose-quickstart.rkt](examples/jose-quickstart.rkt),CI 每次推送都会运行。

## API 文档

本地 `raco docs` 渲染,或直接读 [jose-doc/scribblings/jose.scrbl](jose-doc/scribblings/jose.scrbl)。编码输出无填充 base64url(RFC 7515 第 2 节);解码严格,拒绝非规范输入。

## 开发

```sh
git clone https://github.com/turlamai-labs/jose && cd jose
raco pkg install --auto --link .
raco test -p jose
raco setup --doc-index --check-pkg-deps --pkgs jose
racket examples/jose-quickstart.rkt
```

CI 在 Linux、macOS、Windows 上对 Racket 9.0 与 9.3 运行以上检查。漏洞请通过 GitHub 安全通告私密报告(见 [SECURITY.md](SECURITY.md))。

## 许可

Apache License 2.0 — 见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。 · [English](README.md)
