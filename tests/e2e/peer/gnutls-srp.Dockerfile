# The GnuTLS SRP (RFC 5054) peer: gnutls-cli, gnutls-serv and srptool from
# Ubuntu 22.04 (GnuTLS 3.7.3). GnuTLS 3.8.0 disabled SRP by default and the
# GnuTLS 3.8 packages of Ubuntu 24.04 (checked) and Alpine (no
# --enable-srp-authentication in its APKBUILD) are built without it; the
# build fails below if this one has no SRP suites.
FROM ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb
RUN apt-get update \
 && apt-get install -y --no-install-recommends gnutls-bin \
 && rm -rf /var/lib/apt/lists/* \
 && gnutls-cli --version | grep -E '^gnutls-cli 3\.7\.' \
 && gnutls-cli --list | grep -q TLS_SRP_SHA_RSA_AES_256_CBC_SHA1
