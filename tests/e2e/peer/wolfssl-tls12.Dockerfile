# wolfSSL as a TLS 1.2 peer for RFC 6066 §6 trusted_ca_keys and the RFC 8442
# suite TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256, which no other peer of the
# matrix implements. The same checksum-pinned wolfSSL release as
# wolfssl.Dockerfile, built with its TLS extensions (HAVE_TRUSTED_CA among
# them), WOLFSSL_REQUIRE_TCA (a client that sent trusted_ca_keys fails the
# handshake unless the server acknowledged it), the renegotiation_info
# extension browntls requires in TLS 1.2, and PSK suites. The runtime stage is Ubuntu 26.04 for
# gen-pki.sh, which needs the OpenSSL command-line tool.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates cmake curl gcc libc6-dev make \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /build
# wolfSSL v5.9.4-stable, built for use in the isolated test network only.
RUN curl -fsSL https://codeload.github.com/wolfSSL/wolfssl/tar.gz/3c5eead44904df64e6a5a1f4ebdce377d35a849a -o wolfssl.tar.gz \
    && echo '20fceb75ecac0fdb241f6d683e8cd1b579db0297f6d506d13eca9656262d72a5  wolfssl.tar.gz' | sha256sum -c - \
    && mkdir source \
    && tar -xzf wolfssl.tar.gz -C source --strip-components=1 \
    && cmake -S source -B out -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
        -DWOLFSSL_EXAMPLES=no -DWOLFSSL_CRYPT_TESTS=no -DWOLFSSL_OPENSSLEXTRA=yes \
        -DWOLFSSL_PSK=yes -DWOLFSSL_TLSX=yes -DWOLFSSL_SECURE_RENEGOTIATION=yes \
        "-DCMAKE_C_FLAGS=-DWOLFSSL_REQUIRE_TCA" \
    && cmake --build out --parallel 4
COPY wolfssl-tls12.c .
RUN cc -std=c11 -Wall -Wextra -Werror -Iout -Isource wolfssl-tls12.c \
    out/libwolfssl.a -pthread -lm -o wolfssl-tls12

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
LABEL org.opencontainers.image.source="https://github.com/wolfSSL/wolfssl"
LABEL org.opencontainers.image.revision="3c5eead44904df64e6a5a1f4ebdce377d35a849a"
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/wolfssl-tls12 /usr/local/bin/wolfssl-tls12
COPY --from=build /build/source/COPYING /usr/local/share/licenses/wolfssl/COPYING
COPY gen-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
