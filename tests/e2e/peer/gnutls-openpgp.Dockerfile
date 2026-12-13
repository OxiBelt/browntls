# GnuTLS 3.5 as a TLS 1.2 peer for OpenPGP certificates (RFC 6091), which no
# other peer of the matrix implements: GnuTLS 3.6.0 removed them and no
# other maintained library has them. Ubuntu 18.04 LTS ships the last 3.5
# release (3.5.18). Both the release and the distribution are out of
# support: the image only ever talks to browntls on the run's isolated
# network. gpg makes the peer's key (gnutls-openpgp-keygen.sh); the OpenSSL
# command-line tool (1.1.1, with gnutls-openpgp-openssl.cnf) is for
# gen-pki.sh.
FROM ubuntu:18.04@sha256:152dc042452c496007f07ca9127571cb9c29697f42acbfad72324b2bb2e43c98 AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc libc6-dev libgnutls28-dev pkg-config \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY gnutls-openpgp.c gnutls-openpgp-check.c ./
# The OpenPGP functions are deprecated in 3.5 (removed in 3.6).
RUN cc -std=c11 -Wall -Wextra -Werror -Wno-deprecated-declarations gnutls-openpgp.c \
    $(pkg-config --cflags --libs gnutls) -o gnutls-openpgp \
 && cc -std=c11 -Wall -Wextra -Werror -Wno-deprecated-declarations gnutls-openpgp-check.c \
    $(pkg-config --cflags --libs gnutls) -o gnutls-openpgp-check \
 && pkg-config --modversion gnutls | grep -Ex '3\.5\.18'

FROM ubuntu:18.04@sha256:152dc042452c496007f07ca9127571cb9c29697f42acbfad72324b2bb2e43c98
RUN apt-get update \
 && apt-get install -y --no-install-recommends gnupg libgnutls30 openssl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/gnutls-openpgp /usr/local/bin/gnutls-openpgp
COPY --from=build /build/gnutls-openpgp-check /usr/local/bin/gnutls-openpgp-check
COPY gnutls-openpgp-keygen.sh /usr/local/bin/gnutls-openpgp-keygen
COPY gen-pki.sh no-etm.cnf gnutls-openpgp-openssl.cnf /usr/local/share/browntls-e2e/
ENV OPENSSL_CONF=/usr/local/share/browntls-e2e/gnutls-openpgp-openssl.cnf
