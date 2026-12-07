# Interoperability peer from the current Ubuntu LTS release, 26.04: OpenSSL
# 3.5 (with X25519MLKEM768). Its riscv64 image requires RVA23, which the
# native riscv64 runner lacks, so the suite skips that architecture.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*
COPY gen-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
