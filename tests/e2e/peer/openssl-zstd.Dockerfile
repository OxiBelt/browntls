# The distro OpenSSL disables Zstandard. Enable it in the test peer build.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS build
RUN apk add --no-cache build-base ca-certificates curl linux-headers perl zstd-dev
WORKDIR /build
RUN curl --fail --location --silent --show-error -o openssl-4.1.1.tar.gz \
      https://github.com/openssl/openssl/releases/download/openssl-4.1.1/openssl-4.1.1.tar.gz \
    && echo 'cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62  openssl-4.1.1.tar.gz' | sha256sum -c - \
    && tar -xzf openssl-4.1.1.tar.gz
WORKDIR /build/openssl-4.1.1
RUN ./Configure --prefix=/opt/openssl --openssldir=/opt/openssl/ssl --libdir=lib \
      enable-zstd no-sslkeylog no-shared no-tests \
    && make -j8 \
    && make install_sw install_ssldirs
COPY openssl-zstd.c /build/
RUN cc -std=c11 -O2 -Wall -Wextra -Werror -I/opt/openssl/include \
      /build/openssl-zstd.c -L/opt/openssl/lib -lssl -lcrypto -lzstd -pthread -o /build/openssl-zstd

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache zstd-libs
COPY --from=build /opt/openssl/bin/openssl /usr/local/bin/openssl
COPY --from=build /opt/openssl/ssl/openssl.cnf /opt/openssl/ssl/openssl.cnf
COPY --from=build /build/openssl-zstd /usr/local/bin/openssl-zstd
COPY gen-pki.sh /usr/local/share/browntls-e2e/gen-pki.sh
RUN openssl version | grep -E '^OpenSSL 4\.1\.1 ' \
    && ! openssl list -disabled | grep -x ZSTD
