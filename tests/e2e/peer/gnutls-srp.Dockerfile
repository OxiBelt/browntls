# The GnuTLS SRP (RFC 5054) peer: gnutls-cli, gnutls-serv and srptool from
# Ubuntu 22.04 (GnuTLS 3.7.3). GnuTLS 3.8.0 disabled SRP by default and the
# GnuTLS 3.8 packages of Ubuntu 24.04 (checked) and Alpine (no
# --enable-srp-authentication in its APKBUILD) are built without it; the
# build fails below if this one has no SRP suites.
FROM ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f
RUN apt-get update \
 && apt-get install -y --no-install-recommends gnutls-bin \
 && rm -rf /var/lib/apt/lists/* \
 && gnutls-cli --version | grep -E '^gnutls-cli 3\.7\.' \
 && gnutls-cli --list | grep -q TLS_SRP_SHA_RSA_AES_256_CBC_SHA1
