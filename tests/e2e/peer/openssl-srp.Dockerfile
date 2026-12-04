# SRP (RFC 5054) test peers; same pinned Alpine base as alpine.Dockerfile.
# Packages come only from that distribution; no external source downloads.
# `openssl-srp` drives libssl's SRP API directly (see openssl-srp.c for why
# `openssl s_client` and `s_server` cannot); `gnutls-cli` is the GnuTLS
# client.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS build
RUN apk add --no-cache build-base openssl-dev
WORKDIR /build
COPY openssl-srp.c .
RUN cc -std=c11 -O2 -Wall -Wextra -Werror openssl-srp.c -lssl -lcrypto -o openssl-srp

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache openssl gnutls-utils \
    && openssl version | grep -E '^OpenSSL 3\.5\.'
COPY --from=build /build/openssl-srp /usr/local/bin/openssl-srp
COPY gen-pki.sh /usr/local/share/browntls-e2e/
