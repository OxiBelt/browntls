# GnuTLS with RFC 6520 heartbeats. Distribution packages configure GnuTLS
# without `--enable-heartbeat-support` (off by default), so their
# `--heartbeat` negotiates nothing: build the pinned upstream release with
# it, and only what gnutls-cli and gnutls-serv need.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS build
RUN apk add --no-cache build-base ca-certificates curl gmp-dev libtasn1-dev \
      libunistring-dev linux-headers nettle-dev xz
WORKDIR /build
# The upstream release tarball, signed by a key of the GnuTLS release
# keyring (E987AB7F7E89667776D05B3BB0E9DD20B29F1432 for 3.8.14); the
# checksum is that of the signed file.
RUN curl --fail --location --silent --show-error -o gnutls-3.8.14.tar.xz \
      https://www.gnupg.org/ftp/gcrypt/gnutls/v3.8/gnutls-3.8.14.tar.xz \
    && echo '7e2d258071f5db9620aa7ff34259331d004f7beafa3eb18560cfaf60acfbf02a  gnutls-3.8.14.tar.xz' | sha256sum -c - \
    && tar -xJf gnutls-3.8.14.tar.xz
WORKDIR /build/gnutls-3.8.14
RUN ./configure --prefix=/usr/local --enable-heartbeat-support \
      --disable-doc --disable-tests --disable-full-test-suite --disable-guile \
      --disable-cxx --disable-nls --disable-libdane --without-p11-kit \
      --without-tpm --without-tpm2 --without-idn --without-brotli --without-zstd \
    && grep -qx '#define ENABLE_HEARTBEAT 1' config.h \
    && make -j"$(nproc)" \
    && make install-strip \
    && rm -rf /usr/local/share /usr/local/include /usr/local/lib/pkgconfig \
      /usr/local/lib/*.a /usr/local/lib/*.la

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache gmp libtasn1 libunistring nettle openssl
COPY --from=build /usr/local /usr/local
COPY gen-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
RUN gnutls-cli --version | grep -E '^gnutls-cli 3\.8\.14$' \
    && gnutls-serv --help | grep -q -- '--heartbeat'
