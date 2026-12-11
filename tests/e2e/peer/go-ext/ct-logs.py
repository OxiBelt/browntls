#!/usr/bin/env python3
"""Certificate Transparency 2.0 (RFC 9162) artifacts for one run's server
certificate, from two synthetic logs, made with Python and OpenSSL.

The encodings follow RFC 9162 Sections 2.1 and 4.4 to 4.12; the approach is
that of the independent fixture producer of browntls-pki (Python's standard
library for the structures and the Merkle tree, OpenSSL for keys and log
signatures), applied to the run's own leaf certificate. Nothing here comes
from browntls code.

Two logs, one with a P-256 key and one with an Ed25519 key, generated here
and discarded, each sign an x509_sct_v2 over the leaf's x509_entry_v2 and a
signed_tree_head_v2 over a five-entry tree in which that entry is leaf 2;
each gives an inclusion_proof_v2 for it. The output directory receives:

  p256-id.bin, ed25519-id.bin       the log IDs (OID contents, RFC 9162 4.4)
  p256-spki.der, ed25519-spki.der   the log keys (SubjectPublicKeyInfo)
  tls-list.bin      TransItemList: both SCTs, both proofs and both heads
  scts-list.bin     TransItemList: both SCTs only
  tampered-list.bin TransItemList: both SCTs with their timestamp moved by
                    one millisecond, so that no signature verifies; the
                    same shape as scts-list.bin, which tells a refusal of
                    the signatures from one of the missing proofs

usage: ct-logs.py LEAF.pem ISSUER.pem OUTPUT-DIR
"""

import hashlib
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# DER OID contents under the RFC 5612 documentation enterprise number.
LOG_IDS = {"p256": bytes.fromhex("2b0601040181fd5901"),
           "ed25519": bytes.fromhex("2b0601040181fd5902")}
X509_ENTRY_V2, X509_SCT_V2 = 0x0100, 0x0102
SIGNED_TREE_HEAD_V2, INCLUSION_PROOF_V2 = 0x0104, 0x0106


def openssl(work, *args, input_bytes=None):
    return subprocess.run(["openssl", *args], cwd=work, input=input_bytes,
                          stdout=subprocess.PIPE, check=True).stdout


def sha256(data):
    return hashlib.sha256(data).digest()


def u64(value):
    return value.to_bytes(8, "big")


def vector(data, length_bytes):
    return len(data).to_bytes(length_bytes, "big") + data


def trans_item(kind, payload):
    return kind.to_bytes(2, "big") + payload


def trans_item_list(*items):
    """TransItemList: SerializedTransItem trans_item_list<1..2^16-1>."""
    return vector(b"".join(vector(item, 2) for item in items), 2)


def der_element(data, offset, tag):
    """The (content start, end) of the DER element at offset."""
    if data[offset] != tag:
        raise ValueError(f"expected DER tag {tag:#x} at {offset}")
    length, start = data[offset + 1], offset + 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[start:start + count], "big")
        start += count
    return start, start + length


def tbs_certificate(certificate):
    """The TBSCertificate of a DER certificate, with its tag and length."""
    start, _ = der_element(certificate, 0, 0x30)
    _, end = der_element(certificate, start, 0x30)
    return certificate[start:end]


def entry(timestamp, issuer_key_hash, tbs):
    """An x509_entry_v2 TransItem (TimestampedCertificateEntryDataV2) with
    no extensions."""
    return trans_item(X509_ENTRY_V2, u64(timestamp) + vector(issuer_key_hash, 1)
                      + vector(tbs, 3) + vector(b"", 2))


def sign(work, log, message):
    """The log's signature over message, checked with its public key."""
    (work / "message").write_bytes(message)
    if log == "p256":
        signature = openssl(work, "dgst", "-sha256", "-sign", f"{log}.key", "message")
        (work / "signature").write_bytes(signature)
        openssl(work, "dgst", "-sha256", "-keyform", "DER", "-verify", f"{log}-spki.der",
                "-signature", "signature", "message")
    else:
        signature = openssl(work, "pkeyutl", "-sign", "-inkey", f"{log}.key", "-rawin",
                            "-in", "message")
        (work / "signature").write_bytes(signature)
        openssl(work, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey",
                f"{log}-spki.der", "-rawin", "-in", "message", "-sigfile", "signature")
    return signature


def sct(log, timestamp, signature):
    """An x509_sct_v2 TransItem (SignedCertificateTimestampDataV2)."""
    return trans_item(X509_SCT_V2, vector(LOG_IDS[log], 1) + u64(timestamp)
                      + vector(b"", 2) + vector(signature, 2))


def node(left, right):
    return sha256(b"\x01" + left + right)


def generate(work, leaf_pem, issuer_pem):
    now = int(time.time() * 1000)
    # In the past, so that no verifier sees a timestamp from the future;
    # the tree heads after the SCTs they prove.
    sct_ms, head_ms = now - 60_000, now - 30_000
    leaf = openssl(work, "x509", "-in", str(leaf_pem), "-outform", "DER")
    issuer_spki = openssl(work, "x509", "-in", str(issuer_pem), "-noout", "-pubkey")
    issuer_spki = openssl(work, "pkey", "-pubin", "-outform", "DER", input_bytes=issuer_spki)
    public = {}
    for log, algorithm, options in (
        ("p256", "EC", ("-pkeyopt", "ec_paramgen_curve:P-256")),
        ("ed25519", "ED25519", ()),
    ):
        openssl(work, "genpkey", "-algorithm", algorithm, *options, "-out", f"{log}.key")
        openssl(work, "pkey", "-in", f"{log}.key", "-pubout", "-outform", "DER",
                "-out", f"{log}-spki.der")
        public[f"{log}-spki.der"] = (work / f"{log}-spki.der").read_bytes()
        public[f"{log}-id.bin"] = LOG_IDS[log]

    issuer_key_hash = sha256(issuer_spki)
    leaf_entry = entry(sct_ms, issuer_key_hash, tbs_certificate(leaf))
    # Four other entries of the logs: synthetic TBS contents.
    a, b, d, e = (entry(sct_ms - 1_000, issuer_key_hash, f"other entry {i}".encode())
                  for i in range(4))
    ha, hb, hc, hd, he = (sha256(b"\x00" + item) for item in (a, b, leaf_entry, d, e))
    # The tree [a, b, leaf, d, e] (RFC 9162 2.1.1) and the leaf's audit
    # path (2.1.3.1): d, then hash(a, b), then e.
    hab = node(ha, hb)
    root = node(node(hab, node(hc, hd)), he)
    path = vector(b"".join(vector(h, 1) for h in (hd, hab, he)), 2)

    good, tampered, proofs, heads = [], [], [], []
    for log in LOG_IDS:
        signature = sign(work, log, leaf_entry)
        good.append(sct(log, sct_ms, signature))
        tampered.append(sct(log, sct_ms + 1, signature))
        proofs.append(trans_item(INCLUSION_PROOF_V2, vector(LOG_IDS[log], 1) + u64(5)
                                 + u64(2) + path))
        head = u64(head_ms) + u64(5) + vector(root, 1) + vector(b"", 2)
        heads.append(trans_item(SIGNED_TREE_HEAD_V2, vector(LOG_IDS[log], 1) + head
                                + vector(sign(work, log, head), 2)))
    public["tls-list.bin"] = trans_item_list(*good, *proofs, *heads)
    public["scts-list.bin"] = trans_item_list(*good)
    public["tampered-list.bin"] = trans_item_list(*tampered)
    return public


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    leaf_pem, issuer_pem, out = (Path(arg).resolve() for arg in sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="go-ext-ct-") as directory:
        public = generate(Path(directory), leaf_pem, issuer_pem)
    out.mkdir(parents=True, exist_ok=True)
    out.chmod(0o755)
    for name, data in public.items():
        (out / name).write_bytes(data)
        (out / name).chmod(0o644)


if __name__ == "__main__":
    main()
