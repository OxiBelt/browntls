# Wireshark's tshark 4.6.4 as the independent reader of the key logs
# browntls writes (RFC 9850): it captures a connection between two browntls
# peers and decrypts it, Encrypted Client Hello included, with the browntls
# key log alone (key_log_wireshark.py). The OpenSSL command-line tool is for
# gen-pki.sh.
#
# Wireshark 4.6.4 decrypts ECH over TLS only: its DTLS dissector gives the
# ClientHello dissector no key log, and the ECH code rebuilds the inner
# ClientHello and its transcript with the TLS ClientHello layout, which has
# no legacy_cookie. patched/wireshark/wireshark-dtls-ech.patch (licence
# notice beside it) adds DTLS 1.3 (RFC 9849 §5.1 and §5.2; RFC 9147 §5.3):
# - the DTLS dissector passes the key log to the ClientHello dissector;
# - the inner ClientHello keeps its own legacy_cookie after the
#   legacy_session_id copied from the outer one, and the extensions that
#   ech_outer_extensions references are found after the outer
#   legacy_cookie;
# - the inner ClientHello is dissected as a DTLS ClientHello.
# Everything else was already right for DTLS 1.3: the AAD is the outer
# ClientHello without the 12-byte DTLS handshake header, the transcript
# uses the 4-byte TLS 1.3 header (RFC 9147 §5.2), and the confirmations use
# the "dtls13" label prefix (RFC 9849 §7.2, RFC 9147 §5.9). The patch
# changes no path that TLS, or DTLS without ECH, takes, so this one image
# reads every case. tshark and dumpcap are built from the tag's source,
# pinned by commit, which is the release Ubuntu 26.04 packages (4.6.4).
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      bison ca-certificates cmake flex g++ gcc git libc-ares-dev libgcrypt20-dev \
      libglib2.0-dev libpcap-dev libpcre2-dev libxml2-dev ninja-build patch perl \
      pkg-config python3 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /build
ARG WIRESHARK_COMMIT=93282876538d78a2927108dd71ee0ff370aedb0a
# Wireshark v4.6.4.
RUN git init wireshark \
 && git -C wireshark remote add origin https://gitlab.com/wireshark/wireshark.git \
 && git -C wireshark fetch --depth 1 origin "$WIRESHARK_COMMIT" \
 && git -C wireshark checkout --detach FETCH_HEAD \
 && test "$(git -C wireshark rev-parse HEAD)" = "$WIRESHARK_COMMIT"
COPY patched/wireshark/wireshark-dtls-ech.patch .
# tshark and dumpcap only, without the optional libraries and at -O1: the
# captures are a few dozen frames, and the build is long enough already.
RUN cd wireshark && patch -p1 --no-backup-if-mismatch < ../wireshark-dtls-ech.patch \
 && cmake -S . -B ../out -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_C_FLAGS_RELEASE=-O1 -DCMAKE_CXX_FLAGS_RELEASE=-O1 \
      -DCMAKE_INSTALL_PREFIX=/usr/local -DENABLE_PLUGINS=OFF \
      -DBUILD_wireshark=OFF -DBUILD_stratoshark=OFF -DBUILD_tshark=ON -DBUILD_dumpcap=ON \
      -DBUILD_rawshark=OFF -DBUILD_text2pcap=OFF -DBUILD_mergecap=OFF \
      -DBUILD_reordercap=OFF -DBUILD_editcap=OFF -DBUILD_capinfos=OFF \
      -DBUILD_captype=OFF -DBUILD_randpkt=OFF -DBUILD_dftest=OFF \
      -DBUILD_dcerpcidl2wrs=OFF -DBUILD_androiddump=OFF -DBUILD_sshdump=OFF \
      -DBUILD_ciscodump=OFF -DBUILD_dpauxmon=OFF -DBUILD_randpktdump=OFF \
      -DBUILD_wifidump=OFF -DBUILD_sdjournal=OFF -DBUILD_udpdump=OFF \
      -DBUILD_falcodump=OFF -DBUILD_sshdig=OFF -DBUILD_sharkd=OFF \
      -DBUILD_mmdbresolve=OFF -DENABLE_LUA=OFF -DENABLE_SMI=OFF \
      -DENABLE_GNUTLS=OFF -DENABLE_KERBEROS=OFF -DENABLE_LIBSSH=OFF \
      -DENABLE_ZLIB=OFF -DENABLE_ZLIBNG=OFF -DENABLE_MINIZIP=OFF \
      -DENABLE_MINIZIPNG=OFF -DENABLE_LZ4=OFF -DENABLE_BROTLI=OFF \
      -DENABLE_SNAPPY=OFF -DENABLE_ZSTD=OFF -DENABLE_NGHTTP2=OFF \
      -DENABLE_NGHTTP3=OFF -DENABLE_XXHASH=OFF -DENABLE_CAP=OFF \
      -DENABLE_NETLINK=OFF -DENABLE_SBC=OFF -DENABLE_SPANDSP=OFF \
      -DENABLE_BCG729=OFF -DENABLE_AMRNB=OFF -DENABLE_ILBC=OFF -DENABLE_OPUS=OFF \
 && cmake --build ../out \
 && DESTDIR=/install cmake --install ../out

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
LABEL org.opencontainers.image.source="https://gitlab.com/wireshark/wireshark"
LABEL org.opencontainers.image.revision="93282876538d78a2927108dd71ee0ff370aedb0a"
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      libc-ares2 libgcrypt20 libglib2.0-0t64 libpcap0.8t64 libpcre2-8-0 libxml2-16 \
      openssl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /install/usr/local/ /usr/local/
COPY patched/wireshark/COPYING /usr/local/share/licenses/wireshark/COPYING
RUN ldconfig && tshark --version | head -n 1
COPY gen-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
