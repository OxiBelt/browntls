# tlslite-ng as a TLS 1.3 client that accepts delegated credentials (RFC
# 9345) from a server, the side BoringSSL (boringssl-dc.Dockerfile) cannot
# check since it only sends them. The pinned tlslite-ng 0.9.0b2 release
# (the first with delegated credentials) from PyPI, checksum-verified and
# unpacked as pure Python beside Ubuntu 26.04's own ecdsa and six; the
# OpenSSL command-line tool is for gen-pki.sh.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl openssl python3 \
      python3-ecdsa python3-six \
 && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/tlslite.whl https://files.pythonhosted.org/packages/c2/e5/c322c6b5fa51da8c55f1cbb4c154312ae9716f64440e9397facef1a680cd/tlslite_ng-0.9.0b2-py3-none-any.whl \
 && echo 'd69afaa207972506fcdad4362de09a422f0c8b780f370ec881cf7e789e858aa1  /tmp/tlslite.whl' | sha256sum -c - \
 && mkdir -p /opt/tlslite \
 && python3 -m zipfile -e /tmp/tlslite.whl /opt/tlslite \
 && rm /tmp/tlslite.whl \
 && PYTHONPATH=/opt/tlslite python3 -c 'import tlslite; assert tlslite.__version__ == "0.9.0b2"'
ENV PYTHONPATH=/opt/tlslite
COPY tlslite-dc-client.py /usr/local/bin/tlslite-dc-client
COPY gen-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
