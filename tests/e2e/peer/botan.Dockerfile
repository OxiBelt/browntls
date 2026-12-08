# Botan as a TLS peer for the RFC 8442 ECDHE_PSK suites wolfSSL does not
# build (AES-256-GCM, AES-128-CCM, AES-128-CCM_8) and for the external PSK
# importer of RFC 9258, which no other peer of the matrix implements.
# Botan 3.14.1 from its release tag (pinned by commit), a minimal static
# build with the TLS 1.2 and TLS 1.3 modules; the program is botan-tls.cpp.
# The runtime stage is Ubuntu 26.04 for gen-pki.sh, which needs the OpenSSL
# command-line tool.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates g++ git make python3 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /build
# Botan 3.14.1 (tag 3.14.1), built for use in the isolated test network only.
RUN git init botan \
    && git -C botan remote add origin https://github.com/randombit/botan.git \
    && git -C botan fetch --depth 1 origin 01af88c039fcfaedc418b1af4d6d3a139674e591 \
    && git -C botan checkout --detach FETCH_HEAD \
    && test "$(git -C botan rev-parse HEAD)" = 01af88c039fcfaedc418b1af4d6d3a139674e591 \
    && cd botan \
    && python3 configure.py --minimized-build --build-targets=static --without-documentation \
        --prefix=/build/install \
        --enable-modules=tls12,tls13,auto_rng,system_rng,aes,gcm,ccm,sha2_32,sha2_64,hmac,hkdf,x25519,ecdh,pcurves_secp256r1 \
    && make -j4 libs \
    && make install
COPY botan-tls.cpp .
RUN g++ -std=c++20 -O2 -Wall -Wextra -Werror -I/build/install/include/botan-3 botan-tls.cpp \
    /build/install/lib/libbotan-3.a -pthread -o botan-tls

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
LABEL org.opencontainers.image.source="https://github.com/randombit/botan"
LABEL org.opencontainers.image.revision="01af88c039fcfaedc418b1af4d6d3a139674e591"
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/botan-tls /usr/local/bin/botan-tls
COPY --from=build /build/botan/license.txt /usr/local/share/licenses/botan/license.txt
COPY gen-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
