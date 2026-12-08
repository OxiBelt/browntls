# Independent DTLS 1.2 test peer; same pinned Alpine base as alpine.Dockerfile.
# Packages come only from that distribution; no external source downloads.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS build
RUN apk add --no-cache build-base openssl-dev
WORKDIR /build
COPY openssl-dtls.c .
RUN cc -std=c11 -O2 -Wall -Wextra -Werror openssl-dtls.c -lssl -lcrypto -o openssl-dtls

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache openssl \
    && openssl version | grep -E '^OpenSSL 3\.5\.'
COPY --from=build /build/openssl-dtls /usr/local/bin/openssl-dtls
COPY gen-pki.sh /usr/local/share/browntls-e2e/
