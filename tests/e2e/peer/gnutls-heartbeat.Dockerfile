# GnuTLS with RFC 6520 heartbeats. Distribution packages configure GnuTLS
# without `--enable-heartbeat-support` (off by default), so their
# `--heartbeat` negotiates nothing: build the pinned upstream release with
# it, and only what gnutls-cli and gnutls-serv need.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS build
RUN apk add --no-cache build-base ca-certificates curl gmp-dev libtasn1-dev \
      libunistring-dev linux-headers nettle-dev xz
WORKDIR /build
# The upstream release tarball, signed by its release key
# (5D46CB0F763405A7053556F47A75A648B3F9220C); the checksum is that of the
# signed file.
RUN curl --fail --location --silent --show-error -o gnutls-3.8.12.tar.xz \
      https://www.gnupg.org/ftp/gcrypt/gnutls/v3.8/gnutls-3.8.12.tar.xz \
    && echo 'a7b341421bfd459acf7a374ca4af3b9e06608dcd7bd792b2bf470bea012b8e51  gnutls-3.8.12.tar.xz' | sha256sum -c - \
    && tar -xJf gnutls-3.8.12.tar.xz
WORKDIR /build/gnutls-3.8.12
RUN ./configure --prefix=/usr/local --enable-heartbeat-support \
      --disable-doc --disable-tests --disable-full-test-suite --disable-guile \
      --disable-cxx --disable-nls --disable-libdane --without-p11-kit \
      --without-tpm --without-tpm2 --without-idn --without-brotli --without-zstd \
    && grep -qx '#define ENABLE_HEARTBEAT 1' config.h \
    && make -j"$(nproc)" \
    && make install-strip \
    && rm -rf /usr/local/share /usr/local/include /usr/local/lib/pkgconfig \
      /usr/local/lib/*.a /usr/local/lib/*.la

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache gmp libtasn1 libunistring nettle openssl
COPY --from=build /usr/local /usr/local
COPY gen-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
RUN gnutls-cli --version | grep -E '^gnutls-cli 3\.8\.12$' \
    && gnutls-serv --help | grep -q -- '--heartbeat'
