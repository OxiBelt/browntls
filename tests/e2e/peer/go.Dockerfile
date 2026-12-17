# Go crypto/tls as an Encrypted Client Hello (RFC 9849) peer: a client and a
# shared-mode server (Go implements no split mode), and as a QUIC-TLS (RFC
# 9001) client and server through its QUIC API, built from go/ with the
# standard library only. The runtime stage is Ubuntu 24.04 for gen-pki.sh,
# which needs the OpenSSL command-line tool.
FROM golang:1.27-alpine@sha256:5f45016684b61f62471a0fb44e9f5db16a4583df2cd2897c8e601123415c124d AS build
WORKDIR /src
COPY go/go.mod go/main.go go/quic.go go/quicprot.go ./
# selftest checks the peer's own QUIC packet protection against RFC 9001
# Appendix A, so a wrong derivation fails the build.
RUN CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=mod go build -trimpath -o /out/go-peer . \
 && /out/go-peer selftest \
 && go version > /out/go-version

FROM ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/go-peer /usr/local/bin/go-peer
COPY --from=build /out/go-version /usr/local/share/browntls-e2e/go-version
COPY gen-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
