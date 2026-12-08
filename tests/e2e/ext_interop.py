#!/usr/bin/env python3
"""Interoperability of TLS extensions and suites that the peers of the main
matrix do not implement, each against the one external peer that does.

Every scenario is one TLS connection with browntls in one role and the peer
in the other, over the run's own Docker network, with the PKI of
peer/gen-pki.sh. browntls must report the scenario's fields and the data
exchange (request one way, the reversed request back); the peer must print
the scenario's success line, which names what it verified itself.

tests/e2e/README.md describes the peers and what each scenario shows.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import sys

from collections.abc import Callable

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


def openpgp_keys(run: Run) -> None:
    """The GnuTLS peer's gpg key, then browntls's two certificates."""
    docker("run", "--rm", *run.label(), "-v", f"{run.volume}:/pki", "--entrypoint",
           "gnutls-openpgp-keygen", run.peer, PGP, timeout=300)
    for role, (key, user_id) in BROWNTLS_PGP.items():
        docker("run", "--rm", *run.label(), "--user", "0:0", "-v", f"{run.volume}:/pki",
               run.image, "openpgp-cert", "--key", f"{RSA}/{key}.key", "--user-id", user_id,
               "--out", f"{PGP}/browntls-{role}.pgp", timeout=300)


# RFC 9345: a PKI whose end-entity certificates carry DelegationUsage.
DC_PKI = "/pki/dc"


def dc_pki(run: Run) -> None:
    docker("run", "--rm", *run.label(), "-v", f"{run.volume}:/pki", "--entrypoint", "sh",
           run.peer, "-c", f"sh {SHARE}/gen-pki.sh {DC_PKI} {SERVER_NAME} --delegated-credentials",
           timeout=600)


# Per-peer steps after the PKI.
PEER_SETUP: dict[str, Callable[[Run], None]] = {
    "gnutls-openpgp": openpgp_keys,
    "tlslite-dc": dc_pki,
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
)


def browntls_command(sc: Scenario) -> list[str]:
    if sc.role == "server":
        cmd = ["server", "--listen", f"0.0.0.0:{PORT}"]
        if sc.pki:
            cmd += ["--cert", f"{sc.pki}/server.pem", "--key", f"{sc.pki}/server.key"]
        return cmd + list(sc.browntls)
    # The ECDSA root: the wolfSSL servers present the ECDSA chain (a PSK
    # server none).
    cmd = ["client", "--connect", f"{SERVER_NAME}:{PORT}", "--server-name", SERVER_NAME,
           "--ca", f"{ECDSA}/ca.pem", "--message", REQUEST]
    if sc.pki:
        cmd += ["--cert", f"{sc.pki}/client.pem", "--key", f"{sc.pki}/client.key"]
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
    if len(records) != 1:
        return [f"browntls reported {len(records)} connections"]
    r = records[0]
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
    parser.add_argument("--scenario", action="append", default=[], help="only this scenario")
    parser.add_argument("--skip-peer-build", action="store_true")
    parser.add_argument("--list", action="store_true", help="print the scenarios and exit")
    args = parser.parse_args(argv)
    selected = [sc for sc in SCENARIOS
                if (not args.peer or sc.peer in args.peer)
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
                build_peer_image(suite.peer_image)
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
