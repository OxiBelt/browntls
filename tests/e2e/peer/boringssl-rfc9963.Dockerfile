# BoringSSL as a TLS 1.3 peer for the legacy RSASSA-PKCS1-v1_5 client
# signature scheme of RFC 9963 (rsa_pkcs1_sha256_legacy, 0x0420), which
# BoringSSL implements natively (SSL_SIGN_RSA_PKCS1_SHA256_LEGACY: off by
# default, TLS 1.3 client certificates only; it has neither 0x0520 nor
# 0x0620). Unpatched, from the commit boringssl-dc.Dockerfile pins, built
# on Ubuntu 26.04 (static ssl and crypto libraries); the program is
# boringssl-rfc9963.c. The runtime stage is Ubuntu 26.04 for gen-pki.sh,
# which needs the OpenSSL command-line tool.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates cmake g++ git ninja-build \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /build
ARG BORINGSSL_COMMIT=4764de153d52fa6a60740c68b2d4cc82f44da915
RUN git init -q boringssl \
 && git -C boringssl fetch -q --depth 1 https://boringssl.googlesource.com/boringssl \
      "$BORINGSSL_COMMIT" \
 && git -C boringssl checkout -q --detach FETCH_HEAD \
 && test "$(git -C boringssl rev-parse HEAD)" = "$BORINGSSL_COMMIT" \
 && cmake -S boringssl -B boringssl-build -GNinja -DCMAKE_BUILD_TYPE=Release \
 && cmake --build boringssl-build --target ssl crypto
COPY boringssl-rfc9963.c /build/
RUN cc -std=c11 -O2 -Wall -Wextra -Werror -I/build/boringssl/include \
      /build/boringssl-rfc9963.c /build/boringssl-build/libssl.a \
      /build/boringssl-build/libcrypto.a -pthread -lstdc++ \
      -o /build/boringssl-rfc9963 \
 && strip /build/boringssl-rfc9963

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
LABEL org.opencontainers.image.source="https://boringssl.googlesource.com/boringssl"
LABEL org.opencontainers.image.revision="4764de153d52fa6a60740c68b2d4cc82f44da915"
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/boringssl-rfc9963 /usr/local/bin/boringssl-rfc9963
COPY --from=build /build/boringssl/LICENSE /usr/local/share/licenses/boringssl/LICENSE
COPY gen-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
