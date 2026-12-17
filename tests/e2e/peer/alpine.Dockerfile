# Interoperability peers from a current distribution: OpenSSL 3.5 or later
# (with the X25519MLKEM768 hybrid group) and GnuTLS 3.8.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache openssl gnutls-utils
COPY gen-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
