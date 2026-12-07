# Wireshark's tshark (4.6 in Ubuntu 26.04) as the independent reader of the
# key logs browntls writes (RFC 9850): it captures a connection between two
# browntls peers and decrypts it, Encrypted Client Hello included, with the
# browntls key log alone (key_log_wireshark.py). The OpenSSL command-line
# tool is for gen-pki.sh.
FROM ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssl tshark \
 && rm -rf /var/lib/apt/lists/* \
 && tshark --version | head -n 1
COPY gen-pki.sh no-etm.cnf /usr/local/share/browntls-e2e/
