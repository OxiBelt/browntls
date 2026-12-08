# The OpenSSL SRP (RFC 5054) peer; same pinned Alpine base as
# alpine.Dockerfile. Packages come only from that distribution; no external
# source downloads. `openssl-srp` drives libssl's SRP API directly (see
# openssl-srp.c for why `openssl s_client` and `s_server` cannot); it does
# not compile against a libssl built without SRP. The GnuTLS peer is
# gnutls-srp.Dockerfile: Alpine's GnuTLS 3.8 has no SRP.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS build
RUN apk add --no-cache build-base openssl-dev
WORKDIR /build
COPY openssl-srp.c .
RUN cc -std=c11 -O2 -Wall -Wextra -Werror openssl-srp.c -lssl -lcrypto -o openssl-srp

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache openssl \
    && openssl version | grep -E '^OpenSSL 3\.5\.'
COPY --from=build /build/openssl-srp /usr/local/bin/openssl-srp
COPY gen-pki.sh /usr/local/share/browntls-e2e/
