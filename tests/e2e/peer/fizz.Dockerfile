# Fizz (Meta's C++ TLS 1.3 library) as a TLS 1.3 peer for exported
# authenticators (RFC 9261) and client delegated credentials (RFC 9345
# section 4.1.2), which no other peer of the matrix implements. Folly and
# Fizz from their v2026.12.07.00 release tags (pinned by commit), static
# release builds without tests or examples, against Ubuntu 26.04's
# packages; the program is fizz-peer.cpp. The runtime stage is Ubuntu 26.04
# for gen-pki.sh, which needs the OpenSSL command-line tool.
#
# Fizz's ExportedAuthenticator departs from RFC 9261 in three places, which
# make it fail against any implementation that follows the RFC.
# patched/fizz/fizz-exported-authenticator.patch (licence notice beside it)
# corrects them:
# - requests: a request is a handshake message with its type and length
#   (section 4), a client's a ClientCertificateRequest (type 17);
#   upstream encodes and parses the CertificateRequest body alone, and the
#   bytes enter the transcript (section 5.2.2);
# - the signature scheme of an answer comes from the request's
#   signature_algorithms alone (section 5.2.2), an empty authenticator
#   otherwise (section 6); upstream falls back to any scheme of the
#   certificate;
# - a server's authenticator without a request gets a unique, unpredictable
#   context (section 5.2.1; upstream: empty) and a scheme the ClientHello
#   offered (section 5.2.2; upstream: any of its own).
# The patch also lets getAuthenticatorRequest make a request with an empty
# context (sections 4 and 7.1: 0 to 255 octets), which upstream refuses.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates cmake g++ git ninja-build patch pkg-config \
      libboost-context-dev libboost-filesystem-dev libboost-program-options-dev \
      libboost-regex-dev libboost-system-dev libboost-thread-dev \
      libdouble-conversion-dev libevent-dev libfast-float-dev libfmt-dev \
      libgflags-dev libgoogle-glog-dev liblz4-dev liblzma-dev libsnappy-dev \
      libsodium-dev libssl-dev libunwind-dev libzstd-dev zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /build
# Folly v2026.12.07.00 (Fizz's dependency), built for use in the isolated
# test network only.
ARG FOLLY_COMMIT=5b47ae4a27477c59c313c6c2212ddb5665919d69
RUN git init -q folly \
 && git -C folly fetch -q --depth 1 https://github.com/facebook/folly.git "$FOLLY_COMMIT" \
 && git -C folly checkout -q --detach FETCH_HEAD \
 && test "$(git -C folly rev-parse HEAD)" = "$FOLLY_COMMIT" \
 && cmake -S folly -B folly-build -GNinja -DCMAKE_BUILD_TYPE=Release \
      -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTS=OFF -DCMAKE_INSTALL_PREFIX=/opt/fb \
 && cmake --build folly-build --parallel 4 \
 && cmake --install folly-build \
 && rm -rf folly-build
# Fizz v2026.12.07.00 with the patch.
ARG FIZZ_COMMIT=547612813e8ab19c82c0c0c38ba36151af86d428
COPY patched/fizz/fizz-exported-authenticator.patch .
RUN git init -q fizz \
 && git -C fizz fetch -q --depth 1 https://github.com/facebookincubator/fizz.git "$FIZZ_COMMIT" \
 && git -C fizz checkout -q --detach FETCH_HEAD \
 && test "$(git -C fizz rev-parse HEAD)" = "$FIZZ_COMMIT" \
 && patch -d fizz -p1 --no-backup-if-mismatch < fizz-exported-authenticator.patch \
 && cmake -S fizz/fizz -B fizz-build -GNinja -DCMAKE_BUILD_TYPE=Release \
      -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTS=OFF -DBUILD_EXAMPLES=OFF \
      -DCMAKE_PREFIX_PATH=/opt/fb -DCMAKE_INSTALL_PREFIX=/opt/fb \
 && cmake --build fizz-build --parallel 4 \
 && cmake --install fizz-build \
 && rm -rf fizz-build
COPY fizz-peer.cpp peer/
# Fizz's headers trip GCC's -Wmaybe-uninitialized and OpenSSL 3
# deprecations; the program's own warnings stay errors.
RUN printf '%s\n' \
      'cmake_minimum_required(VERSION 3.20)' \
      'project(fizz_peer CXX)' \
      'set(CMAKE_CXX_STANDARD 20)' \
      'find_package(fizz CONFIG REQUIRED)' \
      'add_executable(fizz-peer fizz-peer.cpp)' \
      'target_compile_options(fizz-peer PRIVATE -Wall -Wextra -Werror' \
      '  -Wno-deprecated-declarations -Wno-maybe-uninitialized)' \
      'target_link_libraries(fizz-peer fizz::fizz)' \
      > peer/CMakeLists.txt \
 && cmake -S peer -B peer-build -GNinja -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=/opt/fb \
 && cmake --build peer-build \
 && strip peer-build/fizz-peer

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
LABEL org.opencontainers.image.source="https://github.com/facebookincubator/fizz"
LABEL org.opencontainers.image.revision="547612813e8ab19c82c0c0c38ba36151af86d428"
# The shared libraries that fizz-peer links (its ldd list), with OpenSSL's
# command-line tool.
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
      libevent-2.1-7t64 libfmt10 libgflags2.2 libgoogle-glog0v6t64 liblzma5 \
      libsodium23 libssl3t64 libunwind8 libzstd1 zlib1g \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/peer-build/fizz-peer /usr/local/bin/fizz-peer
COPY --from=build /build/fizz/LICENSE /usr/local/share/licenses/fizz/LICENSE
COPY --from=build /build/folly/LICENSE /usr/local/share/licenses/folly/LICENSE
COPY gen-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
