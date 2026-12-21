#!/usr/bin/env python3
"""Interoperability of TLS extensions and suites that the peers of the main
matrix do not implement, each against the one external peer that does.

Every scenario is one TLS connection (or the few its `connections` names)
with browntls in one role and the peer in the other, over the run's own
Docker network, with the PKI of peer/gen-pki.sh. browntls must report the
scenario's fields and the data exchange (request one way, the reversed
request back) on the last connection; the peer must print the scenario's
success line, which names what it verified itself.

tests/e2e/README.md describes the peers and what each scenario shows.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import hashlib
import shlex
import sys
import time

from collections.abc import Callable
from pathlib import Path

from e2e import (
    ARCHES,
    TLS12_PSK_FILE,
    SHARE,
    TLS12_PSK_IDENTITY,
    DockerError,
    Run,
    Suite,
    build_peer_image,
    docker,
    events,
    image_exists,
    image_tag,
    output_tail,
    summarize,
)

PORT = 4433
# A dotted name: wolfSSL checks only fully qualified names.
SERVER_NAME = "tls-server.test"
REQUEST = "hello from browntls"
REPLY = REQUEST[::-1]
ECDSA = "/pki/ecdsa-p256"
RSA = "/pki/rsa-2048"


@dataclasses.dataclass(frozen=True)
class Scenario:
    """One connection: browntls in `role` against `peer`."""

    name: str
    peer: str  # a key of PEERS
    role: str  # browntls's role
    browntls: tuple[str, ...]  # browntls options beyond address and data
    command: tuple[str, ...]  # the peer's command line
    record: tuple[tuple[str, object], ...]  # fields browntls must report
    marker: str  # the peer's success line
    pki: str | None = ECDSA  # browntls's credentials (None: no certificate)
    # A refusal: the peer must fail with this text in its error output and
    # browntls must complete no connection (`record` and `marker` unused).
    peer_error: str | None = None
    # With `peer_error`: text browntls's own error event must hold, so that
    # an unrelated browntls failure does not pass for the refusal.
    browntls_error: str | None = None
    version: str = "TLSv1_2"  # the version browntls must report
    # Connections in the run (browntls `--connections` or `--accept`):
    # browntls must report each, and `record` applies to the last.
    connections: int = 1


# Peer images: the Dockerfile under peer/ and what it is.
PEERS = {
    "wolfssl-tls12": Suite("wolfssl-tls12", "wolfSSL 5.9.4 TLS 1.2", "wolfssl",
                           "wolfssl-tls12", frozenset()),
    "gnutls-supplemental": Suite("gnutls-supplemental", "GnuTLS 3.8 SupplementalData",
                                 "gnutls", "gnutls-supplemental", frozenset()),
    "gnutls-openpgp": Suite("gnutls-openpgp", "GnuTLS 3.5.18 OpenPGP", "gnutls",
                            "gnutls-openpgp", frozenset()),
    "tlslite-dc": Suite("tlslite-dc", "tlslite-ng 0.9.0b2 delegated credentials",
                        "tlslite-ng", "tlslite-dc", frozenset()),
    "botan": Suite("botan", "Botan 3.14.1", "botan", "botan", frozenset()),
    "tlsattacker-pwd": Suite("tlsattacker-pwd", "TLS-Attacker 7.14.0a TLS-PWD", "tls-attacker",
                             "tlsattacker-pwd", frozenset()),
    "fizz": Suite("fizz", "Fizz v2026.12.07.00 exported authenticators and delegated credentials",
                  "fizz", "fizz", frozenset()),
    "go-ext": Suite("go-ext", "Go 1.27.5 crypto/tls patched (RFC 8844, 7924, 6066 §5, 9162)",
                    "go", "go-ext", frozenset()),
    "boringssl-rfc9963": Suite("boringssl-rfc9963",
                               "BoringSSL 4764de15 legacy RSA client signatures (RFC 9963)",
                               "boringssl", "boringssl-rfc9963", frozenset()),
}

# RFC 6066 §6 identifier types, as browntls-e2e and wolfssl-tls12 name them.
TCA_TYPES = ("pre_agreed", "cert_sha1_hash", "key_sha1_hash", "x509_name")
RFC8442_SUITE = "TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256"
ECDSA_SUITE = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
RSA_SUITE = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"


def wolfssl(role: str, *args: str) -> tuple[str, ...]:
    return ("wolfssl-tls12", role, SERVER_NAME, str(PORT), *args)


def botan(role: str, *args: str) -> tuple[str, ...]:
    return ("botan-tls", role, SERVER_NAME, str(PORT), *args)


def other(role: str) -> str:
    return "client" if role == "server" else "server"


# RFC 8442 suites: browntls's name, Botan's cipher and IANA name.
RFC8442_BOTAN = (
    ("aes128gcm", "TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256", "AES-128/GCM"),
    ("aes256gcm", "TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384", "AES-256/GCM"),
    ("aes128ccm", "TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256", "AES-128/CCM"),
    ("aes128ccm8", "TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256", "AES-128/CCM(8)"),
)
# RFC 9258: the external PSK (the run's TLS 1.2 test key, SHA-256) that
# both sides use only through the importer, and the importer context.
IMPORT_IDENTITY = "browntls-e2e-rfc9258"
IMPORT_CONTEXT = "browntls-e2e importer context"
# Botan's cipher (its only suite) and the suite and target KDF it gives;
# browntls offers both suites, as its importer computes the SHA-256 key's
# HKDF with a configured suite of that hash.
IMPORT_SUITES = (
    ("sha256", "AES-128/GCM", "TLS13_AES_128_GCM_SHA256", "HKDF_SHA256"),
    ("sha384", "AES-256/GCM", "TLS13_AES_256_GCM_SHA384", "HKDF_SHA384"),
)


def imported_psk(context: str = IMPORT_CONTEXT) -> tuple[str, ...]:
    return ("--tls", "1.3", "--group", "X25519", "--suite", "TLS13_AES_128_GCM_SHA256",
            "--suite", "TLS13_AES_256_GCM_SHA384", "--external-psk-file", TLS12_PSK_FILE,
            "--external-psk-identity", IMPORT_IDENTITY,
            "--external-psk-import-context", context, "--external-psk-plain")


def gnutls(role: str, mode: str) -> tuple[str, ...]:
    return ("gnutls-supplemental", role, SERVER_NAME, str(PORT), mode)


# RFC 4681 and RFC 5878 data that gnutls-supplemental.c sends and expects.
GNUTLS_HINT = "alice@example.test,example.test"
GNUTLS_ASSERTION = "<gnutls-client-assertion/>"
GNUTLS_URL = "https://authz.test/attr-cert"
BROWNTLS_ATTR_CERT = "browntls-attr-cert"
BROWNTLS_URL = "https://authz.test/assertion"


def url_entry(fmt: str, url: str) -> str:
    """browntls-e2e's report of a URL entry with the SHA-256 of `url`."""
    return f"{fmt}:{url}:SHA256:{hashlib.sha256(url.encode()).hexdigest()}"


# RFC 6091: the keys of the OpenPGP scenarios, made by openpgp_keys().
PGP = "/pki/openpgp"
# browntls's certificates: the RSA keys of gen-pki.sh, user ID the name the
# role answers to (the GnuTLS client checks the server's).
BROWNTLS_PGP = {"server": ("server", SERVER_NAME), "client": ("client", "tls-client")}
OPENPGP_FIXTURE_ATTEMPTS = 8

# A temporary GnuPG keyring checks both signatures of each generated public
# certificate before the obsolete GnuTLS peer is allowed to reject it.
GPG_OPENPGP_CHECK = """
set -eu
cert=$1
pgp_home=$(mktemp -d)
trap 'gpgconf --kill gpg-agent >/dev/null 2>&1 || :; rm -rf "$pgp_home"' EXIT
chmod 700 "$pgp_home"
GNUPGHOME=$pgp_home
export GNUPGHOME
gpg --batch --quiet --import "$cert" >/dev/null
gpg --batch --with-colons --check-sigs > "$pgp_home/signatures"
awk -F: '
    $1 == "sig" { count++; if ($2 != "!") bad = 1 }
    END { if (count != 2 || bad) exit 1 }
' "$pgp_home/signatures"
"""


def openpgp_rsa_mpi_widths(cert: bytes) -> tuple[int, tuple[int, int]]:
    """The modulus and two self-signature MPI widths of this v4 RSA fixture."""
    def packet(at: int) -> tuple[int, bytes, int]:
        if at + 2 > len(cert) or cert[at] & 0xc0 != 0xc0:
            raise DockerError("unexpected OpenPGP fixture packet header")
        tag, length, body = cert[at] & 0x3f, cert[at + 1], at + 2
        if 192 <= length < 224:
            if body >= len(cert):
                raise DockerError("truncated OpenPGP fixture packet length")
            length = ((length - 192) << 8) + cert[body] + 192
            body += 1
        elif length == 255:
            if body + 4 > len(cert):
                raise DockerError("truncated OpenPGP fixture packet length")
            length = int.from_bytes(cert[body:body + 4], "big")
            body += 4
        elif length >= 224:
            raise DockerError("partial OpenPGP fixture packet length")
        end = body + length
        if end > len(cert):
            raise DockerError("truncated OpenPGP fixture packet")
        return tag, cert[body:end], end

    parts = []
    at = 0
    while at < len(cert):
        tag, body, at = packet(at)
        parts.append((tag, body))
    if [tag for tag, _ in parts] != [6, 2, 13, 2]:
        raise DockerError("unexpected OpenPGP fixture certificate layout")
    primary = parts[0][1]
    if len(primary) < 8 or primary[0] != 4 or primary[5] != 1:
        raise DockerError("expected a version 4 RSA OpenPGP fixture")
    modulus = (int.from_bytes(primary[6:8], "big") + 7) // 8
    if modulus != 256:
        raise DockerError("expected a 2048-bit OpenPGP fixture key")

    def signature_width(body: bytes, kind: int) -> int:
        if len(body) < 10 or body[:3] != bytes([4, kind, 1]):
            raise DockerError("unexpected OpenPGP fixture signature")
        hashed = int.from_bytes(body[4:6], "big")
        at = 6 + hashed
        if at + 2 > len(body):
            raise DockerError("truncated OpenPGP fixture signature")
        unhashed = int.from_bytes(body[at:at + 2], "big")
        at += 2 + unhashed + 2  # unhashed subpackets and digest prefix.
        if at + 2 > len(body):
            raise DockerError("truncated OpenPGP fixture signature MPI")
        width = (int.from_bytes(body[at:at + 2], "big") + 7) // 8
        if at + 2 + width != len(body):
            raise DockerError("malformed OpenPGP fixture signature MPI")
        return width

    return modulus, (signature_width(parts[1][1], 0x1f),
                     signature_width(parts[3][1], 0x13))


def retry_gnutls_fixture(result: int, modulus: int, widths: tuple[int, int]) -> bool:
    """Retry only the old peer's known short Direct Key or User ID failure."""
    return ((result == 10 and widths[0] < modulus)
            or (result == 11 and widths[1] < modulus))


def openpgp_keys(run: Run) -> None:
    """The GnuTLS peer's gpg key, then browntls's two certificates."""
    docker("run", "--rm", *run.label(), "-v", f"{run.volume}:/pki", "--entrypoint",
           "gnutls-openpgp-keygen", run.peer, PGP, timeout=300)
    base_created = int(time.time()) - 3600
    for role, (key, user_id) in BROWNTLS_PGP.items():
        path = f"{PGP}/browntls-{role}.pgp"
        for attempt in range(OPENPGP_FIXTURE_ATTEMPTS):
            docker("run", "--rm", *run.label(), "--user", "0:0", "-v", f"{run.volume}:/pki",
                   run.image, "openpgp-cert", "--key", f"{RSA}/{key}.key", "--user-id", user_id,
                   "--out", path, "--openpgp-created-at", str(base_created - attempt),
                   timeout=300)
            encoded = docker("run", "--rm", *run.label(), "-v", f"{run.volume}:/pki:ro",
                             "--entrypoint", "base64", run.peer, "-w0", path).stdout
            certificate = base64.b64decode(encoded, validate=True)
            digest = hashlib.sha256(certificate).hexdigest()
            gpg = docker("run", "--rm", *run.label(), "-v", f"{run.volume}:/pki:ro",
                         "--entrypoint", "sh", run.peer, "-ec", GPG_OPENPGP_CHECK,
                         "check-openpgp", path, check=False, timeout=30)
            if gpg.returncode != 0:
                raise DockerError(f"GnuPG rejected {role} fixture {digest}: {gpg.stderr.strip()}; "
                                  f"public certificate base64={encoded}")
            modulus, widths = openpgp_rsa_mpi_widths(certificate)
            checked = docker("run", "--rm", *run.label(), "-v", f"{run.volume}:/pki:ro",
                             "--entrypoint", "gnutls-openpgp-check", run.peer, path,
                             check=False, timeout=30)
            if checked.returncode == 0:
                confirmed = docker("run", "--rm", *run.label(), "-v", f"{run.volume}:/pki:ro",
                                   "--entrypoint", "gnutls-openpgp-check", run.peer, path,
                                   check=False, timeout=30)
                if confirmed.returncode != 0:
                    raise DockerError(f"GnuTLS fixture check changed for {role} {digest}: "
                                      f"exit {confirmed.returncode}, {confirmed.stderr.strip()}; "
                                      f"public certificate base64={encoded}")
                break
            if retry_gnutls_fixture(checked.returncode, modulus, widths):
                print(f"GnuTLS 3.5 rejected GnuPG-valid {role} fixture {digest} "
                      f"with RSA signature widths {widths}; retry {attempt + 1}", flush=True)
                continue
            raise DockerError(f"unexpected GnuTLS fixture result for {role} {digest}: "
                              f"exit {checked.returncode}, RSA widths {widths}, "
                              f"{checked.stderr.strip()}; public certificate base64={encoded}")
        else:
            raise DockerError(f"GnuTLS 3.5 rejected {OPENPGP_FIXTURE_ATTEMPTS} "
                              f"GnuPG-valid {role} certificates; last digest {digest}, "
                              f"RSA widths {widths}; public certificate base64={encoded}")


# RFC 9345: a PKI whose end-entity certificates carry DelegationUsage.
DC_PKI = "/pki/dc"


def dc_pki(run: Run) -> None:
    docker("run", "--rm", *run.label(), "-v", f"{run.volume}:/pki", "--entrypoint", "sh",
           run.peer, "-c", f"sh {SHARE}/gen-pki.sh {DC_PKI} {SERVER_NAME} --delegated-credentials",
           timeout=600)


# RFC 8492: RFC 8492's example user, password and salt (Appendix A), and
# a fixed P-256 test key pair for pwd_protect: the browntls server's
# secret, its public key as an uncompressed point, and that point's
# coordinates for TLS-Attacker.
PWD_USER = "fred"
PWD_PASSWORD = "barney"
PWD_SALT = "963c77cdc13a2a8d75cdddd1e0449929843711c21d47ce6e6383cdda37e47da3"
PWD = "/pki/pwd"
PWD_PROTECT_SECRET = bytes(range(0x60, 0x80))
PWD_PROTECT_POINT = (
    "04bf97d0ee1866aac6f80826ebadc42f3d81e1b6b8f298f5d3ebe7542b7cb483a7"
    "de8f14ddde9aa2e765b2e60ece60cfa1b095683a8f6f62af8bacee7f4dfa18ea"
)


def pwd_keys(run: Run) -> None:
    """The protection secret's file, as octal escapes for `printf`."""
    def octal(data: bytes) -> str:
        return shlex.quote("".join(f"\\{b:03o}" for b in data))

    docker("run", "--rm", *run.label(), "-v", f"{run.volume}:/pki", "--entrypoint", "sh",
           run.peer, "-c",
           f"mkdir -p {PWD} && printf {octal(PWD_PROTECT_SECRET)} > {PWD}/protect.key"
           f" && chmod 644 {PWD}/protect.key",
           timeout=300)


def pwd_point() -> tuple[str, str]:
    """PWD_PROTECT_POINT's coordinates in decimal."""
    point = bytes.fromhex(PWD_PROTECT_POINT)
    return (str(int.from_bytes(point[1:33], "big")), str(int.from_bytes(point[33:], "big")))


# The TLS-PWD suites, each on one curve (TLS-Attacker's name for it).
PWD_CASES = (
    ("aes128gcm", "TLS_ECCPWD_WITH_AES_128_GCM_SHA256", "secp256r1"),
    ("aes256gcm", "TLS_ECCPWD_WITH_AES_256_GCM_SHA384", "secp384r1"),
    ("aes128ccm", "TLS_ECCPWD_WITH_AES_128_CCM_SHA256", "secp256r1"),
    ("aes256ccm", "TLS_ECCPWD_WITH_AES_256_CCM_SHA384", "secp521r1"),
)


def tls_pwd(suite: str, group: str, password: str = PWD_PASSWORD) -> tuple[str, ...]:
    return ("--tls", "1.2", "--suite", suite, "--group", group,
            "--pwd-user", PWD_USER, "--pwd-password", password)


def tlsattacker(role: str, suite: str, group: str, *extra: str,
                password: str = PWD_PASSWORD) -> tuple[str, ...]:
    return ("tlsattacker-pwd", role, SERVER_NAME, str(PORT), suite, group.upper(),
            PWD_USER, password, *extra)


# RFC 9261: the handshake uses the ECDSA chains and the authenticators the
# RSA ones (a second identity, with the same names), so each side trusts
# both roots.
EA_ROOTS = "/pki/ea-roots.pem"
TLS13 = ("--tls", "1.3", "--suite", "TLS13_AES_128_GCM_SHA256", "--group", "X25519")
FIZZ_VERIFIED = "verified TLSv1.3 TLS_AES_128_GCM_SHA256"


def fizz_setup(run: Run) -> None:
    """The DelegationUsage PKI, then the authenticators' root list."""
    dc_pki(run)
    docker("run", "--rm", *run.label(), "-v", f"{run.volume}:/pki", "--entrypoint", "sh",
           run.peer, "-c",
           f"cat {ECDSA}/ca.pem {RSA}/ca.pem > {EA_ROOTS} && chmod 644 {EA_ROOTS}",
           timeout=300)


def fizz(role: str, *args: str, pki: str = ECDSA, ca: str = EA_ROOTS) -> tuple[str, ...]:
    """fizz-peer in `role` with `pki`'s certificate for its role."""
    return ("fizz-peer", role, SERVER_NAME, str(PORT), "--ca", ca,
            "--cert", f"{pki}/{role}.pem", "--key", f"{pki}/{role}.key", *args)


def ea_identity(role: str) -> tuple[str, ...]:
    """The RSA certificate an authenticator of `role` presents (browntls's
    and fizz-peer's options have the same names)."""
    return ("--ea-cert", f"{RSA}/{role}.pem", "--ea-key", f"{RSA}/{role}.key")


def ea_browntls(role: str, mode: str, *extra: str) -> tuple[str, ...]:
    """browntls's options: a server validating a client's authenticator
    needs the client verifier, and so a client certificate."""
    trust = ("--ca", EA_ROOTS) if role == "client" else ("--client-ca", EA_ROOTS)
    identity = ea_identity(role) if mode in ("answer", "spontaneous") else ()
    return (*TLS13, *trust, "--ea", mode, *identity, *extra)


def ea_validated(handshake_cert: bool = False) -> tuple[tuple[str, object], ...]:
    return (("exported_authenticator", "validated"),
            ("exported_authenticator_certificates", 1),
            ("exported_authenticator_handshake_cert", handshake_cert))


# browntls's reports of an authenticator it rejected.
EA_REJECTED_FINISHED = "cannot decrypt peer's message"
EA_REJECTED_SCHEME = "peer misbehaved: SignedHandshakeWithUnadvertisedSigScheme"
# The RSA identities' descriptions in fizz-peer's success lines.
FIZZ_EA_SERVER = (f"1 certificate, end entity tls-server issued by browntls e2e rsa-2048 CA, "
                  f"valid for {SERVER_NAME}")
FIZZ_EA_CLIENT = "1 certificate, end entity tls-client issued by browntls e2e rsa-2048 CA"
FIZZ_RSA_PSS = "rsa_pss_sha256"  # Fizz's name of 0x0804
# fizz-peer's RFC 9261 checks of a browntls authenticator on top of Fizz's
# validation: the context (§5.2.1) and the scheme (§5.2.2).
FIZZ_EA_REQUESTED = f"signed with {FIZZ_RSA_PSS} as requested, context of the request"
FIZZ_EA_REQUESTED_EMPTY = (f"signed with {FIZZ_RSA_PSS} as requested, "
                           "empty context of the request")
FIZZ_EA_SPONTANEOUS = (f"signed with {FIZZ_RSA_PSS} as the ClientHello offered, "
                       "nonempty context")
FIZZ_DC_ECDSA = "ecdsa_secp256r1_sha256"
DC_ECDSA = f"{DC_PKI}/ecdsa-p256"


def go_ext(role: str, mode: str, tls: str, *args: str) -> tuple[str, ...]:
    return ("go-ext", role, SERVER_NAME, str(PORT), mode, "-tls", tls, *args)


# RFC 8844: each side's identity assertion hash (SHA-256 of a synthetic
# assertion) and SDP tls-id (20 to 255 octets).
BROWNTLS_ID_HASH = hashlib.sha256(b"browntls identity assertion").hexdigest()
GO_ID_HASH = hashlib.sha256(b"go identity assertion").hexdigest()
BROWNTLS_TLS_ID = "browntls-tls-id-0123456789"
GO_TLS_ID = "go-peer-tls-id-0123456789"


def browntls_binding(peer_hash: str = GO_ID_HASH,
                     peer_id: str = GO_TLS_ID) -> tuple[str, ...]:
    return ("--external-id-hash", BROWNTLS_ID_HASH, "--external-session-id", BROWNTLS_TLS_ID,
            "--peer-external-id-hash", peer_hash, "--peer-external-session-id", peer_id,
            "--external-binding-required")


def go_binding(own_hash: str = GO_ID_HASH, peer_id: str = BROWNTLS_TLS_ID) -> tuple[str, ...]:
    return ("-id-hash", own_hash, "-session-id", GO_TLS_ID, "-peer-id-hash", BROWNTLS_ID_HASH,
            "-peer-session-id", peer_id, "-require")


def binding_marker(tls: str, received_hash: str = BROWNTLS_ID_HASH,
                   sent_hash: str = GO_ID_HASH) -> str:
    return (f"verified TLSv{tls}, received external_id_hash {received_hash} and "
            f"external_session_id {BROWNTLS_TLS_ID} as expected, sent external_id_hash "
            f"{sent_hash} and external_session_id {GO_TLS_ID}")


# RFC 7924: a chain the Go and browntls servers do not present (they
# present the ECDSA one), as a stale cache entry.
STALE_CHAIN = f"{RSA}/server.pem"
# RFC 6066 §5: the peer serves /pki over HTTP on port 8080 (go-ext's
# certurl.go); a browntls client names its chain on the Go server's host.
CERT_URL_BASE = f"http://{SERVER_NAME}:8080/ecdsa-p256"
# RFC 9162: the logs of peer/go-ext/ct-logs.py, made by ct_logs(). A
# browntls client trusts both and needs two SCTs (CT_KEYS), with proven
# inclusion (CT_LOGS).
CT = "/pki/ct"
CT_KEYS = ("--ct-log", f"{CT}/p256-id.bin,{CT}/p256-spki.der",
           "--ct-log", f"{CT}/ed25519-id.bin,{CT}/ed25519-spki.der",
           "--ct-min-scts", "2")
CT_LOGS = (*CT_KEYS, "--ct-require-inclusion")


def ct_logs(run: Run) -> None:
    """Two logs' SCTs, inclusion proofs and tree heads for the ECDSA
    server certificate."""
    docker("run", "--rm", *run.label(), "-v", f"{run.volume}:/pki", "--entrypoint", "python3",
           run.peer, "-I", f"{SHARE}/ct-logs.py", f"{ECDSA}/server.pem", f"{ECDSA}/ca.pem", CT,
           timeout=300)


# RFC 9963: BoringSSL has rsa_pkcs1_sha256_legacy (0x0420) alone. The
# clients present the RSA chains, the servers the ECDSA ones.
BSSL_LEGACY = "rsa_pkcs1_sha256_legacy (0x0420)"


def bssl(role: str, legacy: bool) -> tuple[str, ...]:
    """boringssl-rfc9963 in `role`, opted in with `legacy`."""
    pki, ca = (RSA, ECDSA) if role == "client" else (ECDSA, RSA)
    return ("boringssl-rfc9963", role, SERVER_NAME, str(PORT), f"{pki}/{role}.pem",
            f"{pki}/{role}.key", f"{ca}/ca.pem", *(("legacy",) if legacy else ()))


def bssl_client_marker(listed: bool, scheme: str) -> str:
    return (f"verified TLSv1.3 TLS_AES_128_GCM_SHA256, CertificateRequest "
            f"{'listed' if listed else 'did not list'} rsa_pkcs1_sha256_legacy, "
            f"CertificateVerify sent with {scheme}")


def bssl_server_marker(scheme: str) -> str:
    return ("verified TLSv1.3 TLS_AES_128_GCM_SHA256, client certificate tls-client, "
            f"CertificateVerify signed with {scheme}")


# Per-peer steps after the PKI.
PEER_SETUP: dict[str, Callable[[Run], None]] = {
    "gnutls-openpgp": openpgp_keys,
    "tlslite-dc": dc_pki,
    "tlsattacker-pwd": pwd_keys,
    "fizz": fizz_setup,
    "go-ext": ct_logs,
}


def openpgp_options(role: str) -> tuple[str, ...]:
    return ("--tls", "1.2", "--suite", RSA_SUITE,
            "--openpgp-cert", f"{PGP}/browntls-{role}.pgp",
            "--openpgp-key", f"{RSA}/{BROWNTLS_PGP[role][0]}.key",
            "--openpgp-peer", f"{PGP}/gnutls.pub")


def tca_key(kind: str, pki: str) -> tuple[str, ...]:
    return ("--trusted-ca-key", kind if kind == "pre_agreed" else f"{kind}:{pki}/ca.pem")


SCENARIOS: tuple[Scenario, ...] = (
    # A browntls client lists the wolfSSL server's root, which the server
    # lists as its own too: wolfSSL acknowledges the list.
    *(
        Scenario(
            f"trusted-ca-keys-{kind}-acknowledged", "wolfssl-tls12", "client",
            ("--tls", "1.2", "--suite", ECDSA_SUITE, *tca_key(kind, ECDSA)),
            wolfssl("server", "tca", kind, ECDSA),
            (("suite", ECDSA_SUITE), ("trusted_ca_keys_acknowledged", True),
             ("peer_certificates", 1)),
            f"verified TLSv1.2 ECDHE-ECDSA-AES128-GCM-SHA256, trusted_ca_keys {kind} "
            "listed by the server",
            pki=None,
        )
        for kind in TCA_TYPES
    ),
    # A root the wolfSSL server does not list: no acknowledgement.
    Scenario(
        "trusted-ca-keys-unknown-root", "wolfssl-tls12", "client",
        ("--tls", "1.2", "--suite", ECDSA_SUITE, *tca_key("cert_sha1_hash", RSA)),
        wolfssl("server", "tca", "cert_sha1_hash", ECDSA),
        (("suite", ECDSA_SUITE), ("trusted_ca_keys_acknowledged", False),
         ("peer_certificates", 1)),
        "verified TLSv1.2 ECDHE-ECDSA-AES128-GCM-SHA256, trusted_ca_keys cert_sha1_hash "
        "listed by the server",
        pki=None,
    ),
    # A wolfSSL client lists the RSA root and trusts it alone; the browntls
    # server's default chain is the ECDSA one, so it must pick the RSA chain
    # by the list and acknowledge it (wolfSSL is built to require that).
    *(
        Scenario(
            f"trusted-ca-keys-{kind}-chosen", "wolfssl-tls12", "server",
            ("--tls", "1.2", "--suite", ECDSA_SUITE, "--suite", RSA_SUITE,
             "--trusted-ca-chain", f"{RSA}/ca.pem,{RSA}/server.pem,{RSA}/server.key"),
            wolfssl("client", "tca", kind, RSA), (("suite", RSA_SUITE),),
            f"verified TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256, trusted_ca_keys {kind} "
            f"acknowledged, chain of {RSA}",
        )
        for kind in TCA_TYPES[1:]
    ),
    # The control: a browntls server that does not follow the list sends no
    # acknowledgement, and the wolfSSL client refuses the handshake
    # (TCA_ABSENT_ERROR, -434), so the cases above show a real one.
    Scenario(
        "trusted-ca-keys-unacknowledged-refused", "wolfssl-tls12", "server",
        ("--tls", "1.2", "--suite", ECDSA_SUITE),
        wolfssl("client", "tca", "cert_sha1_hash", ECDSA), (), "",
        peer_error="wolfSSL error -434",
    ),
    # RFC 8442: wolfSSL implements one of its suites.
    *(
        Scenario(
            f"tls12-psk-rfc8442-aes128gcm-{role}", "wolfssl-tls12", role,
            ("--tls", "1.2", "--suite", RFC8442_SUITE, "--group", "secp256r1",
             "--tls12-psk-file", TLS12_PSK_FILE, "--tls12-psk-identity", TLS12_PSK_IDENTITY),
            wolfssl("client" if role == "server" else "server", "psk",
                    "ECDHE-PSK-AES128-GCM-SHA256"),
            (("suite", RFC8442_SUITE), ("external_psk_identity", TLS12_PSK_IDENTITY),
             ("peer_certificates", 0)),
            f"verified TLSv1.2 ECDHE-PSK-AES128-GCM-SHA256, PSK identity {TLS12_PSK_IDENTITY}",
            pki=None,
        )
        for role in ("client", "server")
    ),
    # RFC 8442: Botan implements all four suites, wolfSSL's included.
    *(
        Scenario(
            f"tls12-psk-rfc8442-{short}-botan-{role}", "botan", role,
            ("--tls", "1.2", "--suite", suite, "--group", "secp256r1",
             "--tls12-psk-file", TLS12_PSK_FILE, "--tls12-psk-identity", TLS12_PSK_IDENTITY),
            botan(other(role), "tls12-psk", cipher),
            (("suite", suite), ("group", "secp256r1"),
             ("external_psk_identity", TLS12_PSK_IDENTITY), ("peer_certificates", 0)),
            f"verified TLSv1.2 {suite.removeprefix('TLS_')}, PSK identity {TLS12_PSK_IDENTITY}",
            pki=None,
        )
        for short, suite, cipher in RFC8442_BOTAN
        for role in ("client", "server")
    ),
    # RFC 9258: both sides hold the key only as an importer input, and
    # Botan decodes the imported identity used. Botan's suite fixes the
    # target KDF: with AES-256-GCM the SHA-256 key is imported for
    # HKDF_SHA384.
    *(
        Scenario(
            f"tls13-psk-importer-{short}-{role}", "botan", role,
            imported_psk(),
            botan(other(role), "psk-import", cipher, IMPORT_CONTEXT),
            (("suite", suite), ("group", "X25519"),
             ("external_psk_identity", IMPORT_IDENTITY), ("peer_certificates", 0)),
            f"verified TLSv1.3 {suite.removeprefix('TLS13_')}, imported identity {IMPORT_IDENTITY} "
            f"context {IMPORT_CONTEXT} target_protocol 0x0304 target_kdf {kdf}",
            # A browntls server loads a certificate it does not send.
            pki=ECDSA if role == "server" else None, version="TLSv1_3",
        )
        for short, cipher, suite, kdf in IMPORT_SUITES
        for role in ("client", "server")
    ),
    # The control: another importer context gives other identities and
    # keys, so the browntls server, which requires an external PSK, finds
    # none it holds in the Botan client's offer and refuses it with
    # decrypt_error, as a wrong key would be (unknown identities hidden).
    Scenario(
        "tls13-psk-importer-context-mismatch-refused", "botan", "server",
        imported_psk("another context"),
        botan("client", "psk-import", "AES-128/GCM", IMPORT_CONTEXT), (), "",
        peer_error="received alert decrypt_error",
        browntls_error="ExternalPskRequired",
    ),
    # RFC 8492: TLS-Attacker computes the password element, commits and
    # pwd_protect itself; RFC 8492's example user, password and salt.
    # browntls reports no key-exchange group for TLS-PWD: the curve is
    # checked by the peer, which names the one it selected.
    *(
        Scenario(
            f"tls-pwd-{short}-{role}", "tlsattacker-pwd", role,
            tls_pwd(suite, group) + (("--pwd-salt", PWD_SALT) if role == "server" else ()),
            tlsattacker(other(role), suite, group),
            (("suite", suite), ("peer_certificates", 0),
             *((("pwd_username", PWD_USER),) if role == "server" else ())),
            f"verified TLSv1.2 {suite} on {group.upper()}, user {PWD_USER} in pwd_clear",
            pki=None,
        )
        for short, suite, group in PWD_CASES
        for role in ("client", "server")
    ),
    # pwd_protect: the TLS-Attacker client encrypts the name under the
    # browntls server's protection key.
    Scenario(
        "tls-pwd-protected-username-server", "tlsattacker-pwd", "server",
        tls_pwd(PWD_CASES[0][1], "secp256r1")
        + ("--pwd-salt", PWD_SALT, "--pwd-protect-key", f"{PWD}/protect.key"),
        tlsattacker("client", PWD_CASES[0][1], "secp256r1", "protect", *pwd_point()),
        (("suite", PWD_CASES[0][1]), ("pwd_username", PWD_USER), ("peer_certificates", 0)),
        f"verified TLSv1.2 {PWD_CASES[0][1]} on SECP256R1, user {PWD_USER} in pwd_protect",
        pki=None,
    ),
    # The control: a TLS-Attacker client with another password fails the
    # browntls server's Finished check.
    Scenario(
        "tls-pwd-wrong-password-refused", "tlsattacker-pwd", "server",
        tls_pwd(PWD_CASES[0][1], "secp256r1") + ("--pwd-salt", PWD_SALT),
        tlsattacker("client", PWD_CASES[0][1], "secp256r1", password="wilma"),
        (), "", pki=None,
        peer_error="the workflow did not run as planned",
        browntls_error="cannot decrypt peer's message",
    ),
    # RFC 4681: the GnuTLS client's hint reaches the browntls server, which
    # requires its certificate; a browntls client's hint reaches the GnuTLS
    # server (and one with a user principal name alone).
    Scenario(
        "user-mapping-hint-received", "gnutls-supplemental", "server",
        ("--tls", "1.2", "--suite", ECDSA_SUITE, "--client-ca", f"{ECDSA}/ca.pem",
         "--accept-user-mapping"),
        gnutls("client", "user-mapping"),
        (("suite", ECDSA_SUITE), ("peer_certificates", 1),
         ("user_mapping_hint", GNUTLS_HINT), ("peer_authorization_data", "")),
        f"verified TLSv1.2 TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, user_mapping "
        f"acknowledged, upn_domain_hint {GNUTLS_HINT} sent",
    ),
    *(
        Scenario(
            f"user-mapping-hint-sent{suffix}", "gnutls-supplemental", "client",
            ("--tls", "1.2", "--suite", ECDSA_SUITE, "--user-mapping-hint", hint),
            gnutls("server", "user-mapping"),
            (("suite", ECDSA_SUITE), ("user_mapping_hint_sent", True),
             ("peer_authorization_data", "")),
            f"verified TLSv1.2 TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, user_mapping "
            f"upn_domain_hint {hint} received, client certificate verified",
        )
        for suffix, hint in (("", GNUTLS_HINT), ("-upn-only", "bob@example.test,"))
    ),
    # RFC 5878 both ways in one handshake: each side sends one format and
    # takes the other's; URL entries carry the SHA-256 of the URL, which
    # the receiver checks.
    Scenario(
        "authz-data-exchanged-browntls-server", "gnutls-supplemental", "server",
        ("--tls", "1.2", "--suite", ECDSA_SUITE, "--authz-accept", "saml_assertion",
         "--authz-provide", f"saml_assertion_url:{BROWNTLS_URL}"),
        gnutls("client", "authz"),
        (("suite", ECDSA_SUITE),
         ("peer_authorization_data", f"saml_assertion:{GNUTLS_ASSERTION.encode().hex()}")),
        "verified TLSv1.2 TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, sent saml_assertion, "
        f"received saml_assertion_url {BROWNTLS_URL} (SHA-256 checked)",
    ),
    Scenario(
        "authz-data-exchanged-browntls-client", "gnutls-supplemental", "client",
        ("--tls", "1.2", "--suite", ECDSA_SUITE,
         "--authz-provide", f"x509_attr_cert:{BROWNTLS_ATTR_CERT}",
         "--authz-accept", "x509_attr_cert_url", "--authz-accept", "saml_assertion_url"),
        gnutls("server", "authz"),
        (("suite", ECDSA_SUITE), ("user_mapping_hint_sent", False),
         ("peer_authorization_data", url_entry("x509_attr_cert_url", GNUTLS_URL))),
        "verified TLSv1.2 TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, sent x509_attr_cert_url, "
        f"received x509_attr_cert {BROWNTLS_ATTR_CERT}",
    ),
    # RFC 6091: OpenPGP certificates both ways, with GnuTLS allowing no
    # other type. Each side pins or keyrings the other's key alone. In the
    # `-fingerprint-*` cases one side sends only its key's fingerprint and
    # the other finds the key by it (browntls in its --openpgp-peer file,
    # GnuTLS in its keyring); GnuTLS servers always send the key.
    *(
        Scenario(
            f"openpgp-mutual-browntls-{role}{suffix}", "gnutls-openpgp", role,
            openpgp_options(role) + browntls_extra,
            ("gnutls-openpgp", "client" if role == "server" else "server", SERVER_NAME,
             str(PORT), *peer_extra),
            (("suite", RSA_SUITE), ("certificate_type", "OpenPGP"),
             ("peer_openpgp_user_id", "gnutls-peer"), ("peer_certificates", 0),
             # Whether browntls looked the GnuTLS key up by fingerprint.
             ("openpgp_fingerprint_resolved", bool(peer_extra))),
            "verified TLSv1.2 ECDHE_RSA_AES_128_GCM_SHA256, OpenPGP both ways, peer key "
            f"{BROWNTLS_PGP[role][1]} self-signed and in the keyring"
            + (", user ID matches the server name" if role == "server" else "")
            # What GnuTLS saw on the wire each way (its handshake hook).
            + ", peer key received "
            + ("as its fingerprint" if browntls_extra else "in full")
            + ", own key sent "
            + ("as its fingerprint" if peer_extra else "in full"),
            # A browntls server needs an X.509 chain as well; the client
            # presents its OpenPGP certificate alone.
            pki=RSA if role == "server" else None,
        )
        for role, suffix, browntls_extra, peer_extra in (
            ("server", "", (), ()),
            ("client", "", (), ()),
            ("server", "-fingerprint-from-gnutls", (), ("fingerprint",)),
            ("server", "-fingerprint-from-browntls", ("--openpgp-send-fingerprint",), ()),
            ("client", "-fingerprint-from-browntls", ("--openpgp-send-fingerprint",), ()),
        )
    ),
    # RFC 9345: tlslite-ng accepts the browntls server's delegated
    # credential (BoringSSL checks the browntls client, boringssl_dc.py).
    Scenario(
        "delegated-credential-server", "tlslite-dc", "server",
        ("--tls", "1.3", "--suite", "TLS13_AES_128_GCM_SHA256", "--group", "X25519",
         "--delegated-credentials"),
        ("tlslite-dc-client", SERVER_NAME, str(PORT), f"{DC_PKI}/ecdsa-p256/server.pem"),
        (("suite", "TLS13_AES_128_GCM_SHA256"), ("peer_certificates", 0)),
        "verified TLSv1.3 TLS_AES_128_GCM_SHA256, delegated credential "
        f"ecdsa_secp256r1_sha256 verified under the certificate {DC_PKI}/ecdsa-p256/server.pem",
        pki=f"{DC_PKI}/ecdsa-p256", version="TLSv1_3",
    ),
    # The control: without one, the tlslite-ng client refuses the server.
    Scenario(
        "delegated-credential-server-missing-refused", "tlslite-dc", "server",
        ("--tls", "1.3", "--group", "X25519"),
        ("tlslite-dc-client", SERVER_NAME, str(PORT), f"{DC_PKI}/ecdsa-p256/server.pem"),
        (), "", pki=f"{DC_PKI}/ecdsa-p256",
        peer_error="the server sent no delegated credential",
    ),
    # RFC 9261 with Fizz (patched, see peer/fizz.Dockerfile): each side
    # requests an authenticator of the other and validates it, after the
    # handshake and before the data, over the connection itself. The
    # authenticators present the RSA certificates, not the handshake's.
    Scenario(
        "exported-authenticator-browntls-client-requests", "fizz", "client",
        ea_browntls("client", "request"),
        fizz("server", "--ea", "answer", *ea_identity("server")),
        ea_validated(),
        f"{FIZZ_VERIFIED}, sent authenticator signed with {FIZZ_RSA_PSS}",
        version="TLSv1_3",
    ),
    Scenario(
        "exported-authenticator-browntls-client-answers", "fizz", "client",
        ea_browntls("client", "answer"),
        fizz("server", "--ea", "request"),
        (("exported_authenticator", "answered"),),
        f"{FIZZ_VERIFIED}, validated authenticator: {FIZZ_EA_CLIENT}, {FIZZ_EA_REQUESTED}",
        version="TLSv1_3",
    ),
    Scenario(
        "exported-authenticator-browntls-server-requests", "fizz", "server",
        ea_browntls("server", "request"),
        fizz("client", "--ea", "answer", *ea_identity("client")),
        ea_validated(),
        f"{FIZZ_VERIFIED}, sent authenticator signed with {FIZZ_RSA_PSS}",
        version="TLSv1_3",
    ),
    Scenario(
        "exported-authenticator-browntls-server-answers", "fizz", "server",
        ea_browntls("server", "answer"),
        fizz("client", "--ea", "request"),
        (("exported_authenticator", "answered"),),
        f"{FIZZ_VERIFIED}, validated authenticator: {FIZZ_EA_SERVER}, {FIZZ_EA_REQUESTED}",
        version="TLSv1_3",
    ),
    # RFC 9261 §4 and §7.1: a request's certificate_request_context has 0
    # to 255 octets, so an empty one is requested and answered both ways.
    *(scenario
      for role in ("client", "server")
      for scenario in (
          Scenario(
              f"exported-authenticator-browntls-{role}-requests-empty-context", "fizz", role,
              ea_browntls(role, "request", "--ea-empty-context"),
              fizz(other(role), "--ea", "answer", *ea_identity(other(role))),
              ea_validated(),
              f"{FIZZ_VERIFIED}, sent authenticator signed with {FIZZ_RSA_PSS}, "
              "empty context",
              version="TLSv1_3",
          ),
          Scenario(
              f"exported-authenticator-browntls-{role}-answers-empty-context", "fizz", role,
              ea_browntls(role, "answer"),
              fizz(other(role), "--ea", "request", "--ea-empty-context"),
              (("exported_authenticator", "answered"),),
              f"{FIZZ_VERIFIED}, validated authenticator: "
              f"{FIZZ_EA_SERVER if role == 'server' else FIZZ_EA_CLIENT}, "
              f"{FIZZ_EA_REQUESTED_EMPTY}",
              version="TLSv1_3",
          ),
      )),
    # A server's authenticator without a request, both ways.
    Scenario(
        "exported-authenticator-browntls-server-spontaneous", "fizz", "server",
        ea_browntls("server", "spontaneous"),
        fizz("client", "--ea", "receive"),
        (("exported_authenticator", "sent"),),
        f"{FIZZ_VERIFIED}, validated spontaneous authenticator: {FIZZ_EA_SERVER}, "
        f"{FIZZ_EA_SPONTANEOUS}",
        version="TLSv1_3",
    ),
    Scenario(
        "exported-authenticator-fizz-server-spontaneous", "fizz", "client",
        ea_browntls("client", "receive"),
        fizz("server", "--ea", "spontaneous", *ea_identity("server")),
        ea_validated(),
        f"{FIZZ_VERIFIED}, sent spontaneous authenticator signed with {FIZZ_RSA_PSS}",
        version="TLSv1_3",
    ),
    # Empty authenticators (RFC 9261 §6), each side declining the other.
    *(
        Scenario(
            f"exported-authenticator-browntls-{role}-declines", "fizz", role,
            ea_browntls(role, "decline"),
            fizz(other(role), "--ea", "request-empty"),
            (("exported_authenticator", "declined"),),
            f"{FIZZ_VERIFIED}, validated empty authenticator",
            version="TLSv1_3",
        )
        for role in ("client", "server")
    ),
    *(
        Scenario(
            f"exported-authenticator-fizz-{other(role)}-declines", "fizz", role,
            ea_browntls(role, "request"),
            fizz(other(role), "--ea", "decline"),
            (("exported_authenticator", "empty"),),
            f"{FIZZ_VERIFIED}, sent empty authenticator",
            version="TLSv1_3",
        )
        for role in ("client", "server")
    ),
    # A request allowing ECDSA alone: Fizz, holding an RSA identity,
    # declines (it signed with RSA-PSS anyway before the patch) ...
    Scenario(
        "exported-authenticator-unrequested-scheme-declined", "fizz", "client",
        ea_browntls("client", "request", "--ea-scheme", "ECDSA_NISTP256_SHA256"),
        fizz("server", "--ea", "answer", *ea_identity("server")),
        (("exported_authenticator", "empty"),),
        f"{FIZZ_VERIFIED}, sent authenticator (empty)",
        version="TLSv1_3",
    ),
    # ... and an authenticator signed that way, with a valid Finished, is
    # rejected by browntls, as is one with a corrupted Finished.
    Scenario(
        "exported-authenticator-unrequested-scheme-rejected", "fizz", "client",
        ea_browntls("client", "request", "--ea-scheme", "ECDSA_NISTP256_SHA256"),
        fizz("server", "--ea", "wrong-scheme", *ea_identity("server")),
        (("exported_authenticator", "rejected"),
         ("exported_authenticator_error", EA_REJECTED_SCHEME)),
        f"{FIZZ_VERIFIED}, sent authenticator signed with unrequested {FIZZ_RSA_PSS}",
        version="TLSv1_3",
    ),
    *(
        Scenario(
            f"exported-authenticator-corrupt-finished-browntls-{role}-rejects", "fizz", role,
            ea_browntls(role, "request"),
            fizz(other(role), "--ea", "corrupt", *ea_identity(other(role))),
            (("exported_authenticator", "rejected"),
             ("exported_authenticator_error", EA_REJECTED_FINISHED)),
            f"{FIZZ_VERIFIED}, sent authenticator signed with {FIZZ_RSA_PSS}, "
            "Finished corrupted",
            version="TLSv1_3",
        )
        for role in ("client", "server")
    ),
    # RFC 9345 §4.1.2 client delegated credentials with Fizz: the Fizz
    # server asks for them in its CertificateRequest and verifies the
    # browntls client's through its DelegatedCredentialFactory; the Fizz
    # client generates its own with DelegatedCredentialUtils and sends it
    # when the browntls server asks.
    Scenario(
        "client-delegated-credential-browntls-client", "fizz", "client",
        (*TLS13, "--ca", f"{DC_ECDSA}/ca.pem", "--delegated-credentials"),
        fizz("server", "--request-dc", FIZZ_DC_ECDSA, pki=DC_ECDSA, ca=f"{DC_ECDSA}/ca.pem"),
        (("delegated_credential", False),),
        f"{FIZZ_VERIFIED}, client certificate tls-client with delegated credential "
        f"{FIZZ_DC_ECDSA}",
        pki=DC_ECDSA, version="TLSv1_3",
    ),
    # The controls: a Fizz server that does not ask, or asks for a scheme
    # the credential is not for, gets the certificate alone (the client
    # MUST NOT send one, §4.1.2).
    *(
        Scenario(
            f"client-delegated-credential-browntls-client-{suffix}", "fizz", "client",
            (*TLS13, "--ca", f"{DC_ECDSA}/ca.pem", "--delegated-credentials"),
            fizz("server", *extra, pki=DC_ECDSA, ca=f"{DC_ECDSA}/ca.pem"),
            (("delegated_credential", False),),
            f"{FIZZ_VERIFIED}, client certificate tls-client without delegated credential",
            pki=DC_ECDSA, version="TLSv1_3",
        )
        for suffix, extra in (("not-requested", ("--client-auth",)),
                              ("other-scheme", ("--request-dc", "ed25519")))
    ),
    Scenario(
        "client-delegated-credential-browntls-server", "fizz", "server",
        (*TLS13, "--client-ca", f"{DC_ECDSA}/ca.pem", "--delegated-credentials"),
        fizz("client", "--dc", pki=DC_ECDSA, ca=f"{DC_ECDSA}/ca.pem"),
        (("delegated_credential", True),),
        f"{FIZZ_VERIFIED}, client certificate sent with delegated credential {FIZZ_DC_ECDSA}",
        pki=DC_ECDSA, version="TLSv1_3",
    ),
    # The control: a browntls server that does not ask gets none.
    Scenario(
        "client-delegated-credential-browntls-server-not-requested", "fizz", "server",
        (*TLS13, "--client-ca", f"{DC_ECDSA}/ca.pem"),
        fizz("client", "--dc", pki=DC_ECDSA, ca=f"{DC_ECDSA}/ca.pem"),
        (("delegated_credential", False),),
        f"{FIZZ_VERIFIED}, client certificate sent",
        pki=DC_ECDSA, version="TLSv1_3",
    ),
    # RFC 8844: browntls and the patched Go each send their identity
    # assertion hash and tls-id and check the other's.
    *(
        Scenario(
            f"external-binding-tls{tls.replace('.', '')}-{role}", "go-ext", role,
            ("--tls", tls, *browntls_binding()),
            go_ext(other(role), "binding", tls, *go_binding()),
            (("peer_external_id_hash", GO_ID_HASH), ("peer_external_session_id", GO_TLS_ID)),
            binding_marker(tls), pki=ECDSA if role == "server" else None,
            version=f"TLSv1_{tls[-1]}",
        )
        for tls in ("1.3", "1.2")
        for role in ("client", "server")
    ),
    # A Go client without an identity assertion sends an empty
    # external_id_hash (support only).
    Scenario(
        "external-binding-empty-hash-server", "go-ext", "server",
        ("--tls", "1.3", "--external-id-hash", BROWNTLS_ID_HASH, "--external-session-id",
         BROWNTLS_TLS_ID, "--peer-external-session-id", GO_TLS_ID),
        go_ext("client", "binding", "1.3", "-id-hash", "empty", "-session-id", GO_TLS_ID,
               "-peer-id-hash", BROWNTLS_ID_HASH, "-peer-session-id", BROWNTLS_TLS_ID,
               "-require"),
        (("peer_external_id_hash", "empty"), ("peer_external_session_id", GO_TLS_ID)),
        binding_marker("1.3", sent_hash="empty"), version="TLSv1_3",
    ),
    # Refusals: a binding that differs (illegal_parameter) and a hash of
    # the wrong length (decode_error), each side detecting one.
    Scenario(
        "external-binding-id-hash-mismatch-client-refused", "go-ext", "client",
        ("--tls", "1.3", *browntls_binding(peer_hash=hashlib.sha256(b"other").hexdigest())),
        go_ext("server", "binding", "1.3", *go_binding()),
        (), "", pki=None, peer_error="remote error: tls: illegal parameter",
        browntls_error="ExternalIdHashMismatch",
    ),
    Scenario(
        "external-binding-session-id-mismatch-server-refused", "go-ext", "server",
        ("--tls", "1.3", *browntls_binding()),
        go_ext("client", "binding", "1.3", *go_binding(peer_id="another-tls-id-0123456789")),
        (), "", peer_error="does not match the expected tls-id",
        browntls_error="received fatal alert: IllegalParameter",
    ),
    Scenario(
        "external-binding-short-hash-client-refused", "go-ext", "client",
        ("--tls", "1.2", *browntls_binding()),
        go_ext("server", "binding", "1.2", *go_binding(own_hash="00" * 16)),
        (), "", pki=None, peer_error="remote error: tls: error decoding message",
        browntls_error="InvalidExternalIdHash",
    ),
    # RFC 7924, TLS 1.2: the second connection's Certificate (and
    # CertificateRequest) travel as fingerprints of what the client cached
    # on the first.
    Scenario(
        "cached-info-cert-client", "go-ext", "client",
        ("--tls", "1.2", "--cached-info-store"),
        go_ext("server", "cached-info", "1.2", "-types", "cert", "-connections", "2",
               "-expect", "cert"),
        (("cached_info_replaced", "cert"),),
        "verified TLSv1.2, connection 2 of 2: cert sent as fingerprints (before: none)",
        pki=None, connections=2,
    ),
    Scenario(
        "cached-info-cert-req-client", "go-ext", "client",
        ("--tls", "1.2", "--cached-info-store"),
        go_ext("server", "cached-info", "1.2", "-types", "cert,cert_req", "-client-auth",
               "-connections", "2", "-expect", "cert,cert_req"),
        (("cached_info_replaced", "cert,cert_req"),),
        "verified TLSv1.2, connection 2 of 2: cert,cert_req sent as fingerprints (before: none)",
        connections=2,
    ),
    Scenario(
        "cached-info-cert-req-server", "go-ext", "server",
        ("--tls", "1.2", "--cached-info", "cert,cert_req", "--client-ca", f"{ECDSA}/ca.pem"),
        go_ext("client", "cached-info", "1.2", "-client-auth", "-connections", "2",
               "-expect", "cert,cert_req"),
        (("cached_info_replaced", "cert,cert_req"),),
        "verified TLSv1.2, connection 2 of 2: cert,cert_req restored from the cache and "
        "verified (before: none)",
        connections=2,
    ),
    # A stale cache entry (another chain): the server sends the full
    # message, which the client verifies.
    Scenario(
        "cached-info-stale-client", "go-ext", "client",
        ("--tls", "1.2", "--cached-info-seed", STALE_CHAIN),
        go_ext("server", "cached-info", "1.2", "-types", "cert", "-expect", "none"),
        (("cached_info_replaced", "none"),),
        "verified TLSv1.2, connection 1 of 1: offered cert (stale), nothing replaced, "
        "full messages", pki=None,
    ),
    Scenario(
        "cached-info-stale-server", "go-ext", "server",
        ("--tls", "1.2", "--cached-info", "cert"),
        go_ext("client", "cached-info", "1.2", "-seed", STALE_CHAIN, "-expect", "none"),
        (("cached_info_replaced", "none"),),
        "verified TLSv1.2, connection 1 of 1: nothing replaced, full messages verified",
    ),
    # Refusal: a server that answers a stale fingerprint as if it matched.
    Scenario(
        "cached-info-stale-replaced-client-refused", "go-ext", "client",
        ("--tls", "1.2", "--cached-info-seed", STALE_CHAIN),
        go_ext("server", "cached-info", "1.2", "-types", "cert", "-replace-stale"),
        (), "", pki=None, peer_error="remote error: tls: illegal parameter",
        browntls_error="UnofferedCachedInfoFingerprint",
    ),
    # RFC 6066 §5, TLS 1.2: the client sends URLs of its chain in place of
    # the Certificate message; the server fetches them over HTTP and checks
    # their SHA-1 hashes, the chain and CertificateVerify.
    Scenario(
        "certificate-url-individual-client", "go-ext", "client",
        ("--tls", "1.2", "--certificate-url", f"{CERT_URL_BASE}/client.der={ECDSA}/client.pem",
         "--certificate-url", f"{CERT_URL_BASE}/ca.der={ECDSA}/ca.pem"),
        go_ext("server", "cert-url", "1.2"), (),
        "verified TLSv1.2, CertificateURL individual_certs received, client.der ca.der fetched "
        f"from {SERVER_NAME} with matching SHA-1 hashes, client chain and CertificateVerify "
        "verified",
    ),
    Scenario(
        "certificate-url-pkipath-client", "go-ext", "client",
        ("--tls", "1.2", "--certificate-url-pkipath",
         f"{CERT_URL_BASE}/client.pkipath={ECDSA}/client.pem,{ECDSA}/ca.pem"),
        go_ext("server", "cert-url", "1.2"), (),
        "verified TLSv1.2, CertificateURL pkipath received, client.pkipath fetched "
        f"from {SERVER_NAME} with matching SHA-1 hashes, client chain and CertificateVerify "
        "verified",
    ),
    *(
        Scenario(
            f"certificate-url-{kind}-server", "go-ext", "server",
            ("--tls", "1.2", "--client-ca", f"{ECDSA}/ca.pem", "--accept-certificate-url"),
            go_ext("client", "cert-url", "1.2", "-type", kind),
            (("client_certificate_url", field),),
            f"verified TLSv1.2, CertificateURL {name} sent in place of the Certificate "
            f"message ({urls}), handshake completed",
        )
        for kind, field, name, urls in (
            ("individual", "individual_certs:2", "individual_certs", "client.der ca.der"),
            ("pkipath", "pkipath:1", "pkipath", "client.pkipath"),
        )
    ),
    # Refusals: an object whose SHA-1 hash differs from the one sent
    # (bad_certificate_hash_value), each side detecting one.
    Scenario(
        "certificate-url-bad-hash-client-refused", "go-ext", "client",
        ("--tls", "1.2", "--certificate-url", f"{CERT_URL_BASE}/ca.der={ECDSA}/client.pem"),
        go_ext("server", "cert-url", "1.2"), (), "",
        peer_error="does not have the SHA-1 hash the client sent",
        browntls_error="received fatal alert: BadCertificateHashValue",
    ),
    Scenario(
        "certificate-url-bad-hash-server-refused", "go-ext", "server",
        ("--tls", "1.2", "--client-ca", f"{ECDSA}/ca.pem", "--accept-certificate-url"),
        go_ext("client", "cert-url", "1.2", "-bad-hash"), (), "",
        peer_error="remote error: tls: bad certificate hash value",
        browntls_error="a fetched object does not have the hash the client sent",
    ),
    # RFC 9162: two logs' SCTs, inclusion proofs and signed tree heads for
    # the server certificate (ct_logs), sent in transparency_info and
    # verified by the other side against the logs' keys.
    *(
        Scenario(
            f"transparency-info-tls{tls.replace('.', '')}-{role}", "go-ext", role,
            (("--tls", tls, *CT_LOGS) if role == "client"
             else ("--tls", tls, "--transparency-info", f"{CT}/tls-list.bin")),
            (go_ext("server", "ct", tls, "-list", f"{CT}/tls-list.bin") if role == "client"
             else go_ext("client", "ct", tls)),
            (("transparency", "scts=2,logs=2,inclusion=2"),) if role == "client" else (),
            (f"verified TLSv{tls}, transparency_info sent (tls-list.bin)" if role == "client"
             else f"verified TLSv{tls}, transparency_info: 2 SCTs from 2 logs verified over "
                  "the leaf, inclusion proven for 2 against 2 verified signed tree heads"),
            pki=ECDSA if role == "server" else None, version=f"TLSv1_{tls[-1]}",
        )
        for tls in ("1.3", "1.2")
        for role in ("client", "server")
    ),
    # Without inclusion, a list of the two SCTs alone counts both: the
    # control of the refusal below, which differs only in the timestamps.
    Scenario(
        "transparency-info-scts-only-client", "go-ext", "client",
        ("--tls", "1.3", *CT_KEYS),
        go_ext("server", "ct", "1.3", "-list", f"{CT}/scts-list.bin"),
        (("transparency", "scts=2,logs=2,inclusion=0"),),
        "verified TLSv1.3, transparency_info sent (scts-list.bin)", pki=None,
        version="TLSv1_3",
    ),
    # Refusals: SCTs whose timestamps were changed after signing, so only
    # their signatures fail. RFC 9162 names no alert for a client that
    # refuses the server's SCTs; browntls sends certificate_unknown.
    Scenario(
        "transparency-info-tampered-client-refused", "go-ext", "client",
        ("--tls", "1.3", *CT_KEYS),
        go_ext("server", "ct", "1.3", "-list", f"{CT}/tampered-list.bin"),
        (), "", pki=None, peer_error="remote error: tls: unknown certificate",
        browntls_error="InsufficientTransparency { counted_scts: 0, distinct_logs: 0 }",
        version="TLSv1_3",
    ),
    Scenario(
        "transparency-info-tampered-server-refused", "go-ext", "server",
        ("--tls", "1.3", "--transparency-info", f"{CT}/tampered-list.bin"),
        go_ext("client", "ct", "1.3"), (), "",
        peer_error="SCT signature of log", browntls_error="received fatal alert: BadCertificate",
        version="TLSv1_3",
    ),
    # RFC 9963 with BoringSSL, each side opted in: a BoringSSL client
    # whose key signs with rsa_pkcs1_sha256_legacy alone authenticates to
    # the browntls server, and the browntls client's legacy-only key signs
    # with the one legacy scheme BoringSSL's request lists.
    Scenario(
        "rsa-pkcs1-legacy-browntls-server", "boringssl-rfc9963", "server",
        (*TLS13, "--client-ca", f"{RSA}/ca.pem", "--rsa-pkcs1-legacy"),
        bssl("client", legacy=True),
        (("peer_certificates", 1), ("client_signature_scheme", "RSA_PKCS1_SHA256_LEGACY")),
        bssl_client_marker(True, BSSL_LEGACY), version="TLSv1_3",
    ),
    Scenario(
        "rsa-pkcs1-legacy-browntls-client", "boringssl-rfc9963", "client",
        (*TLS13, "--rsa-pkcs1-legacy"),
        bssl("server", legacy=True),
        (("peer_certificates", 1), ("client_signature_scheme", "RSA_PKCS1_SHA256_LEGACY")),
        bssl_server_marker(BSSL_LEGACY), pki=RSA, version="TLSv1_3",
    ),
    # The controls: a key that can sign with RSASSA-PSS keeps doing so
    # with the scheme offered (RFC 9963 section 3), on either side.
    Scenario(
        "rsa-pkcs1-legacy-browntls-server-pss-client", "boringssl-rfc9963", "server",
        (*TLS13, "--client-ca", f"{RSA}/ca.pem", "--rsa-pkcs1-legacy"),
        bssl("client", legacy=False),
        (("peer_certificates", 1), ("client_signature_scheme", "RSA_PSS_SHA256")),
        bssl_client_marker(True, "rsa_pss_rsae_sha256 (0x0804)"), version="TLSv1_3",
    ),
    Scenario(
        "rsa-pkcs1-legacy-browntls-client-pss-key", "boringssl-rfc9963", "client",
        TLS13,
        bssl("server", legacy=True),
        (("peer_certificates", 1),),
        bssl_server_marker("rsa_pss_rsae_sha512 (0x0806)"), pki=RSA, version="TLSv1_3",
    ),
    # Refusals: a side that did not opt in. The BoringSSL client finds no
    # scheme in common with the browntls server's request and aborts with
    # handshake_failure; the browntls client, offered no legacy scheme,
    # sends no certificate, and the BoringSSL server requires one
    # (certificate_required).
    Scenario(
        "rsa-pkcs1-legacy-browntls-server-not-opted-in-refused", "boringssl-rfc9963", "server",
        (*TLS13, "--client-ca", f"{RSA}/ca.pem"),
        bssl("client", legacy=True), (), "",
        peer_error="NO_COMMON_SIGNATURE_ALGORITHMS",
        browntls_error="received fatal alert: HandshakeFailure", version="TLSv1_3",
    ),
    Scenario(
        "rsa-pkcs1-legacy-browntls-client-not-opted-in-refused", "boringssl-rfc9963", "client",
        (*TLS13, "--rsa-pkcs1-legacy"),
        bssl("server", legacy=False), (), "",
        peer_error="PEER_DID_NOT_RETURN_A_CERTIFICATE",
        browntls_error="received fatal alert: CertificateRequired", pki=RSA,
        version="TLSv1_3",
    ),
)


def browntls_command(sc: Scenario) -> list[str]:
    if sc.role == "server":
        cmd = ["server", "--listen", f"0.0.0.0:{PORT}"]
        if sc.pki:
            cmd += ["--cert", f"{sc.pki}/server.pem", "--key", f"{sc.pki}/server.key"]
        if sc.connections > 1:
            cmd += ["--accept", str(sc.connections)]
        return cmd + list(sc.browntls)
    # The ECDSA root: the wolfSSL servers present the ECDSA chain (a PSK
    # server none).
    cmd = ["client", "--connect", f"{SERVER_NAME}:{PORT}", "--server-name", SERVER_NAME,
           "--ca", f"{ECDSA}/ca.pem", "--message", REQUEST]
    if sc.pki:
        cmd += ["--cert", f"{sc.pki}/client.pem", "--key", f"{sc.pki}/client.key"]
    if sc.connections > 1:
        cmd += ["--connections", str(sc.connections)]
    return cmd + list(sc.browntls)


def problems(sc: Scenario, brown_out: str, peer_out: str, peer_err: str = "",
             peer_exit: int | None = 0) -> list[str]:
    """What the two sides' output lacks for `sc`."""
    found = []
    records = [e for e in events(brown_out) if e.get("event") == "connection"]
    if sc.peer_error is not None:
        if peer_exit in (0, None) or sc.peer_error not in peer_err:
            found.append(f"peer did not fail with {sc.peer_error!r} (exit {peer_exit})")
        if records:
            found.append("browntls completed a connection the peer must refuse")
        if sc.browntls_error is not None and not any(
                sc.browntls_error in str(e.get("message", ""))
                for e in events(brown_out) if e.get("event") == "error"):
            found.append(f"browntls did not fail with {sc.browntls_error!r}")
        return found
    if len(records) != sc.connections:
        return [f"browntls reported {len(records)} connections, expected {sc.connections}"]
    r = records[-1]
    sent, received = (REQUEST, REPLY) if sc.role == "client" else (REPLY, REQUEST)
    expected = (("role", sc.role), ("version", sc.version), ("sent", sent),
                ("received", received), *sc.record)
    for key, value in expected:
        if r.get(key) != value:
            found.append(f"browntls {key} {r.get(key)!r}, expected {value!r}")
    if sc.marker not in peer_out.splitlines():
        found.append(f"peer did not print {sc.marker!r}")
    return found


def run_scenario(run: Run, sc: Scenario) -> bool:
    print(f"{sc.name}: browntls {sc.role} against {PEERS[sc.peer].description}", flush=True)
    brown_cmd = browntls_command(sc)
    server_image, server_cmd = ((run.image, brown_cmd) if sc.role == "server"
                                else (run.peer, list(sc.command)))
    client_image, client_cmd = ((run.image, brown_cmd) if sc.role == "client"
                                else (run.peer, list(sc.command)))
    server = run.start_server(server_image, server_cmd, {}, alias=SERVER_NAME)
    if not run.wait_for_log(server, "listening", 20):
        server = run.finish_server(server, 1)
        print(f"server did not become ready (exit {server.exit_code})", file=sys.stderr)
        print(output_tail(server.stdout, server.stderr), file=sys.stderr)
        return False
    client = run.run_client(client_image, client_cmd, {})
    server = run.finish_server(server, 10)
    brown, peer = (server, client) if sc.role == "server" else (client, server)
    found = problems(sc, brown.stdout, peer.stdout, peer.stderr, peer.exit_code)
    if sc.peer_error is None and (brown.exit_code != 0 or peer.exit_code != 0):
        found.insert(0, f"exit codes: browntls {brown.exit_code}, peer {peer.exit_code}")
    if found:
        for problem in found:
            print(f"  {problem}", file=sys.stderr)
        for role, container in (("server", server), ("client", client)):
            print(f"{role} (exit {container.exit_code})", file=sys.stderr)
            print(output_tail(container.stdout, container.stderr), file=sys.stderr)
        return False
    if sc.peer_error is None:
        print(f"  browntls: {summarize(brown, sc.role)}", flush=True)
        print(f"  peer: {sc.marker}", flush=True)
    else:
        print(f"  peer refused as expected: {sc.peer_error}", flush=True)
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", default="amd64", choices=sorted(ARCHES))
    parser.add_argument("--image", help="browntls E2E image (default: the arch's tag)")
    parser.add_argument("--peer", action="append", choices=sorted(PEERS),
                        help="only this peer's scenarios (repeatable)")
    parser.add_argument("--exclude-peer", action="append", default=[], choices=sorted(PEERS),
                        help="not this peer's scenarios (repeatable; CI runs Fizz apart)")
    parser.add_argument("--scenario", action="append", default=[], help="only this scenario")
    parser.add_argument("--skip-peer-build", action="store_true")
    parser.add_argument("--tlsattacker-pwd-artifacts", type=Path, metavar="DIR",
                        help="use this dependency bundle when building the TLS-PWD peer")
    parser.add_argument("--list", action="store_true", help="print the scenarios and exit")
    args = parser.parse_args(argv)
    selected = [sc for sc in SCENARIOS
                if (not args.peer or sc.peer in args.peer)
                and sc.peer not in args.exclude_peer
                and (not args.scenario or sc.name in args.scenario)]
    if args.list:
        for sc in selected:
            print(f"{sc.name}\t{sc.peer}\tbrowntls {sc.role}")
        return 0
    if not selected:
        parser.error("no scenario selected")
    image = args.image or image_tag(args.arch)
    results = []
    try:
        if not image_exists(image):
            raise DockerError(f"browntls image {image} is missing; build it with e2e.py")
        for name in dict.fromkeys(sc.peer for sc in selected):
            suite = PEERS[name]
            if not args.skip_peer_build:
                context = None
                if suite.peer_image == "tlsattacker-pwd" and args.tlsattacker_pwd_artifacts:
                    context = "tls-pwd-artifacts", args.tlsattacker_pwd_artifacts
                build_peer_image(suite.peer_image, build_context=context)
            run = Run(ARCHES[args.arch], suite, image)
            if not image_exists(run.peer):
                raise DockerError(f"{suite.description} image {run.peer} is missing")
            with run:
                run.generate_pki(SERVER_NAME)
                if name in PEER_SETUP:
                    PEER_SETUP[name](run)
                results.extend(run_scenario(run, sc) for sc in selected if sc.peer == name)
    except DockerError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(f"{sum(results)} of {len(results)} scenarios passed", flush=True)
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
