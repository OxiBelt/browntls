# Go crypto/tls as an Encrypted Client Hello (RFC 9849) peer: a client and a
# shared-mode server (Go implements no split mode), and as a QUIC-TLS (RFC
# 9001) client and server through its QUIC API, built from go/ with the
# standard library only. The runtime stage is Ubuntu 24.04 for gen-pki.sh,
# which needs the OpenSSL command-line tool.
FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go/go.mod go/main.go go/quic.go go/quicprot.go ./
# selftest checks the peer's QUIC packet protection against Appendix A
# of RFC 9001 and RFC 9369, and the nonce example in RFC 10069 section 2.4.
RUN CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=mod go build -trimpath -o /out/go-peer . \
 && /out/go-peer selftest \
 && go version > /out/go-version

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/go-peer /usr/local/bin/go-peer
COPY --from=build /out/go-version /usr/local/share/browntls-e2e/go-version
COPY gen-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
