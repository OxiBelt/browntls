#!/usr/bin/env python3
"""A bounded TLS 1.3 client with tlslite-ng that accepts a server's
delegated credential (RFC 9345), on the isolated Docker test network. No
browntls code is used here.

    tlslite-dc-client.py HOST PORT CERT

The client offers TLS 1.3 alone, `delegated_credential` with
ecdsa_secp256r1_sha256 and the group x25519. tlslite-ng checks that the
credential's scheme was offered, verifies its signature with the leaf
certificate's key and the server's CertificateVerify with the credential's
key. tlslite-ng does not validate certificate paths, so the leaf must be
the PEM certificate CERT, byte for byte. The client sends the request line,
expects the reversed line and closes; the success line names what was
verified.
"""

import socket
import sys
import time

from tlslite.api import HandshakeSettings, TLSConnection, X509
from tlslite.constants import CipherSuite, SignatureScheme

REQUEST = b"hello from browntls\n"
REPLY = b"sltnworb morf olleh\n"


def connect(host, port):
    # The browntls server may still be starting.
    for _ in range(100):
        try:
            return socket.create_connection((host, port), timeout=30)
        except OSError:
            time.sleep(0.2)
    sys.exit("cannot connect to TLS server")


def main():
    if len(sys.argv) != 4:
        sys.exit("usage: tlslite-dc-client.py HOST PORT CERT")
    host, port, cert_file = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    with open(cert_file) as f:
        expected = X509().parse(f.read())
    scheme = SignatureScheme.ecdsa_secp256r1_sha256
    settings = HandshakeSettings()
    settings.minVersion = settings.maxVersion = (3, 4)
    settings.dc_sig_algs = [scheme]
    settings.eccCurves = ["x25519"]
    settings.keyShares = ["x25519"]
    conn = TLSConnection(connect(host, port))
    conn.handshakeClientCert(settings=settings, serverName=host)
    session = conn.session
    if conn.version != (3, 4):
        sys.exit("expected TLS 1.3")
    leaf = session.serverCertChain.x509List[0]
    if leaf.bytes != expected.bytes:
        sys.exit("the server's leaf certificate is not CERT")
    credential = session.delegated_credential
    if credential is None:
        sys.exit("the server sent no delegated credential")
    if credential.cred.dc_cert_verify_algorithm != scheme:
        sys.exit("unexpected delegated credential scheme")
    conn.write(REQUEST)
    reply = b""
    while not reply.endswith(b"\n") and len(reply) < 256:
        data = conn.read(max=256 - len(reply))
        if not data:
            break
        reply += data
    if reply != REPLY:
        sys.exit(f"unexpected reply {reply!r}")
    conn.close()
    suite = CipherSuite.ietfNames[session.cipherSuite]
    print(f"verified TLSv1.3 {suite}, delegated credential ecdsa_secp256r1_sha256 "
          f"verified under the certificate {cert_file}", flush=True)


if __name__ == "__main__":
    main()
