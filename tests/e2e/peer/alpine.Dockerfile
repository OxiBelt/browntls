# Interoperability peers from a current distribution: OpenSSL 3.5 or later
# (with the X25519MLKEM768 hybrid group) and GnuTLS 3.8.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache openssl gnutls-utils
COPY gen-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
