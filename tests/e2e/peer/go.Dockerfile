# Go crypto/tls as an Encrypted Client Hello (RFC 9849) peer: a client and a
# shared-mode server (Go implements no split mode), and as a QUIC-TLS (RFC
# 9001) client and server through its QUIC API, built from go/ with the
# standard library only. The runtime stage is Ubuntu 24.04 for gen-pki.sh,
# which needs the OpenSSL command-line tool.
FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
COPY go/go.mod go/main.go go/quic.go go/quicprot.go ./
# selftest checks the peer's own QUIC packet protection against RFC 9001
# Appendix A, so a wrong derivation fails the build.
RUN CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=mod go build -trimpath -o /out/go-peer . \
 && /out/go-peer selftest \
 && go version > /out/go-version

FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/go-peer /usr/local/bin/go-peer
COPY --from=build /out/go-version /usr/local/share/browntls-e2e/go-version
COPY gen-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
