# GnuTLS as a TLS 1.2 peer for SupplementalData (RFC 4680) with user
# mapping (RFC 4681) and authorization data (RFC 5878), which no other peer
# of the matrix implements. GnuTLS sends and receives the SupplementalData
# message and registers extensions and data types for an application;
# gnutls-supplemental.c writes and parses the RFC 4681 and RFC 5878
# structures. Ubuntu 26.04's GnuTLS 3.8, so the runtime stage also has the
# OpenSSL command-line tool for gen-pki.sh.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc libc6-dev libgnutls28-dev pkgconf \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY gnutls-supplemental.c .
RUN cc -std=c11 -Wall -Wextra -Werror gnutls-supplemental.c \
    $(pkg-config --cflags --libs gnutls) -o gnutls-supplemental \
 && pkg-config --modversion gnutls | grep -E '^3\.8\.'

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get update \
 && apt-get install -y --no-install-recommends libgnutls30t64 openssl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/gnutls-supplemental /usr/local/bin/gnutls-supplemental
COPY gen-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
