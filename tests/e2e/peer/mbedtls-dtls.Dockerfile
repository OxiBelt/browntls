# Mbed TLS 3.6 LTS as an independent DTLS 1.2 peer for the CBC suites with
# Encrypt-then-MAC (RFC 7366) and RFC 9146 connection IDs, which no other
# peer of the matrix combines. Built from the checksum-pinned upstream
# release; the runtime stage is Ubuntu 26.04 for gen-pki.sh, which needs the
# OpenSSL command-line tool.
FROM ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends bzip2 ca-certificates cmake curl gcc libc6-dev make \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /build
RUN curl -fsSL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.8/mbedtls-3.6.8.tar.bz2 \
        -o mbedtls.tar.bz2 \
    && echo 'bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b  mbedtls.tar.bz2' | sha256sum -c - \
    && mkdir source \
    && tar -xjf mbedtls.tar.bz2 -C source --strip-components=1 \
    && cmake -S source -B out -DCMAKE_BUILD_TYPE=Release -DENABLE_PROGRAMS=OFF -DENABLE_TESTING=OFF \
    && cmake --build out --parallel 4
COPY mbedtls-dtls.c .
RUN cc -std=c11 -O2 -Wall -Wextra -Werror -Isource/include mbedtls-dtls.c \
    out/library/libmbedtls.a out/library/libmbedx509.a out/library/libmbedcrypto.a \
    -o mbedtls-dtls

FROM ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db
LABEL org.opencontainers.image.source="https://github.com/Mbed-TLS/mbedtls"
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/mbedtls-dtls /usr/local/bin/mbedtls-dtls
COPY --from=build /build/source/LICENSE /usr/local/share/licenses/mbedtls/LICENSE
COPY gen-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
