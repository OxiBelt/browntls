FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS build
RUN apk add --no-cache build-base cmake curl
WORKDIR /build
# wolfSSL v5.9.6-stable, built for use in the isolated test network only.
RUN curl -fsSL https://codeload.github.com/wolfSSL/wolfssl/tar.gz/e45c9bb894c69176b7c1b8c45aa04fbe258a3370 -o wolfssl.tar.gz \
    && echo '3d8496849697add041fd45bcc5302d959a5478a44e7a884444fe3a9e8decab37  wolfssl.tar.gz' | sha256sum -c - \
    && mkdir source \
    && tar -xzf wolfssl.tar.gz -C source --strip-components=1 \
    && cmake -S source -B out -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
        -DWOLFSSL_DTLS=yes -DWOLFSSL_DTLS13=yes -DWOLFSSL_DTLS_CID=yes -DWOLFSSL_EXAMPLES=no \
        -DWOLFSSL_MLKEM=yes -DWOLFSSL_PQC_HYBRIDS=yes -DWOLFSSL_CURVE25519=yes \
        -DWOLFSSL_DTLS_CH_FRAG=yes -DWOLFSSL_DTLS_MTU=yes \
        -DWOLFSSL_PSK=yes -DWOLFSSL_CERT_WITH_EXTERN_PSK=yes \
        -DWOLFSSL_SECURE_RENEGOTIATION=yes \
        -DWOLFSSL_POSTAUTH=yes -DWOLFSSL_SNI=yes -DWOLFSSL_HPKE=yes -DWOLFSSL_ECH=yes \
        -DWOLFSSL_SESSION_TICKET=yes -DWOLFSSL_EARLYDATA=yes -DWOLFSSL_SRTP=yes \
        -DWOLFSSL_TICKET_NONCE_MALLOC=yes \
        -DWOLFSSL_OCSP=yes -DWOLFSSL_OCSPSTAPLING=yes -DWOLFSSL_OCSPSTAPLING_V2=yes \
        "-DCMAKE_C_FLAGS=-DWOLFSSL_COOKIE_LEN=128 -DWOLFSSL_DTLS13_NO_HRR_ON_RESUME -DWOLFSSL_HAVE_TLS_UNIQUE" \
        -DWOLFSSL_CRYPT_TESTS=no -DWOLFSSL_OPENSSLEXTRA=yes \
    && cmake --build out --parallel 4
COPY wolfssl-dtls.c .
COPY wolfssl-extern-psk.c .
COPY wolfssl-ocsp-multi.c .
RUN cc -std=c11 -Wall -Wextra -Werror -DWOLFSSL_DTLS13_NO_HRR_ON_RESUME \
    -DWOLFSSL_HAVE_TLS_UNIQUE -Iout -Isource wolfssl-dtls.c \
    out/libwolfssl.a -pthread -lm -o wolfssl-dtls \
    && cc -std=c11 -Wall -Wextra -Werror -Iout -Isource wolfssl-extern-psk.c \
    out/libwolfssl.a -pthread -lm -o wolfssl-extern-psk
RUN cc -std=c11 -Wall -Wextra -Werror -Iout -Isource wolfssl-ocsp-multi.c \
    out/libwolfssl.a -pthread -lm -o wolfssl-ocsp-multi

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
LABEL org.opencontainers.image.source="https://github.com/wolfSSL/wolfssl"
LABEL org.opencontainers.image.revision="e45c9bb894c69176b7c1b8c45aa04fbe258a3370"
RUN apk add --no-cache openssl
COPY --from=build /build/wolfssl-dtls /usr/local/bin/wolfssl-dtls
COPY --from=build /build/wolfssl-extern-psk /usr/local/bin/wolfssl-extern-psk
COPY --from=build /build/wolfssl-ocsp-multi /usr/local/bin/wolfssl-ocsp-multi
COPY --from=build /build/source/COPYING /usr/local/share/licenses/wolfssl/COPYING
COPY gen-pki.sh /usr/local/share/browntls-e2e/
COPY gen-ocsp-pki.sh /usr/local/share/browntls-e2e/
