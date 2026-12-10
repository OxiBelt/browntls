# Go crypto/tls patches: notice

This directory holds a modification of third-party source code. It is test
tooling for the Docker end-to-end tests only: no browntls crate packages it,
and no browntls library code is derived from it.

- Upstream: Go, <https://go.googlesource.com/go>
- Version: go1.27.4, the `src/crypto/tls` package of the image
  `golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280`
- Licence: BSD-3-Clause ([`LICENSE`](LICENSE), the licence text of that
  Go distribution)
- Copyright: Copyright 2009 The Go Authors (the licence text and the
  header of the modified files; the added files say that they are not part
  of upstream Go)
- Modified files: `common.go`, `conn.go`, `handshake_client.go`,
  `handshake_client_tls13.go`, `handshake_messages.go`,
  `handshake_server.go`, `handshake_server_tls13.go` and `tls_test.go` of
  package `crypto/tls`; added files `external_binding.go`,
  `cached_info.go`, `certificate_url.go`, `transparency_info.go` and a
  test file beside each
- Changes: written for browntls's end-to-end tests from the RFC text, not
  from browntls code, and applied in this order by the
  [image](../../go-ext.Dockerfile):
  [`crypto-tls-extensions.patch`](crypto-tls-extensions.patch) (hello
  messages keep the extensions crypto/tls does not know, so that the
  following patches can send and read them),
  [`crypto-tls-rfc8844.patch`](crypto-tls-rfc8844.patch) (RFC 8844
  `external_id_hash` and `external_session_id`, `Config.ExternalBinding`),
  [`crypto-tls-rfc7924.patch`](crypto-tls-rfc7924.patch) (RFC 7924
  `cached_info` in TLS 1.2, `Config.CachedInfo`),
  [`crypto-tls-rfc6066.patch`](crypto-tls-rfc6066.patch) (RFC 6066 §5
  `client_certificate_url` and the CertificateURL message in TLS 1.2,
  `Config.ClientCertificateURL`) and
  [`crypto-tls-rfc9162.patch`](crypto-tls-rfc9162.patch) (RFC 9162
  `transparency_info`, `Config.RequestTransparencyInfo` and
  `Certificate.TransparencyInfo`). Each feature is off unless its new
  field is set, and its results are in `ConnectionState`. go1.27.4
  implements none of the four extensions.

The patches are a derivative work of the files they change and are
distributed under the same licence, BSD-3-Clause, as those files. The
upstream files are not copied here; the image applies the patches to the
pinned package at build time and runs `go test -short crypto/tls` on the
result.
