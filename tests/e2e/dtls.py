#!/usr/bin/env python3
"""Run full mutual DTLS exchanges with wolfSSL, OpenSSL, Mbed TLS and Pion in containers."""

import argparse
import dataclasses
import ipaddress
import sys
from collections.abc import Callable
from urllib.parse import urlsplit

from dtls_srtp import BROWNTLS_SRTP, OPENSSL_MODES, SRTP_PROFILE, srtp_matches

from e2e import (
    ARCHES,
    DockerError,
    Run,
    Suite,
    build_peer_image,
    events,
    image_exists,
    image_tag,
    output_tail,
    summarize,
)

SUITES = {
    "wolfssl": Suite("dtls13", "wolfSSL DTLS 1.3", "wolfssl", "wolfssl", frozenset()),
    "openssl": Suite("dtls12", "OpenSSL DTLS 1.2", "openssl", "openssl-dtls", frozenset()),
}
PQC_SUITE = Suite("dtls13-pqc", "wolfSSL DTLS 1.3 RFC 10024", "wolfssl-pqc", "wolfssl", frozenset())
CID_SUITE = Suite("dtls-cid", "wolfSSL DTLS CID", "wolfssl-cid", "wolfssl", frozenset())
PION_SUITE = Suite("dtls-migration", "Pion DTLS migration", "pion", "pion", frozenset())
MBEDTLS_SUITE = Suite("dtls12-cbc", "Mbed TLS DTLS 1.2", "mbedtls", "mbedtls-dtls", frozenset())
FEATURE_SUITE = Suite("dtls13-features", "wolfSSL DTLS 1.3 features", "wolfssl-features",
                      "wolfssl", frozenset())
# The Pion version pinned in peer/pion/go.mod validates remote moves in
# both DTLS versions. AddPath is DTLS 1.3 only.
PION_CASES = (("client", "1.2", "basic"), ("client", "1.3", "basic"),
              ("server", "1.3", "basic"), ("server", "1.3", "enhanced"))
REBIND = "hello after rebind"
PQC_GROUPS = ("X25519MLKEM768", "secp256r1MLKEM768", "secp384r1MLKEM1024")
TLS12_SUITE = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
PORT = "4433"
SERVER_NAME = "dtls-server.test"
PKI = "/pki/ecdsa-p256"
REQUEST = "hello from browntls"
REPLY = REQUEST[::-1]
ECH_DIR = "/pki/ech/current"

# DTLS 1.2 CBC suites, which browntls negotiates with Encrypt-then-MAC only
# (RFC 7366): (peer argument, browntls suite, RFC 9146 connection IDs). The
# OpenSSL peer takes its mode name, the Mbed TLS peer the IANA code point
# and `cid`. OpenSSL implements no DTLS connection ID; Mbed TLS implements
# them together with the CBC suites (RFC 9146 §5.2 MAC).
CBC_CASES = {
    "openssl": (
        ("cbc-sha", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", False),
        ("cbc-sha256", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", False),
        ("cbc-sha384", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", False),
    ),
    "mbedtls": (
        ("c023", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", False),
        ("c009", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", True),
        ("c023", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", True),
        ("c024", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", True),
        # An AEAD suite with connection IDs, as a reference for the CBC ones.
        ("c02b", TLS12_SUITE, True),
    ),
}
OPENSSL_NAMES = {"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA": "ECDHE-ECDSA-AES128-SHA",
                 "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256": "ECDHE-ECDSA-AES128-SHA256",
                 "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384": "ECDHE-ECDSA-AES256-SHA384"}


def cbc_marker(implementation: str, suite: str, cid: bool) -> str:
    """The success line of the OpenSSL or Mbed TLS peer for a CBC_CASES case."""
    tail = "mTLS, full handshake, payloads and close_notify"
    if implementation == "openssl":
        return f"verified DTLSv1.2, {OPENSSL_NAMES[suite]}, EMS, EtM, {tail}"
    etm = "" if "_GCM_" in suite else ", EtM"
    return (f"verified DTLSv1.2, {suite.replace('_', '-')}{etm}"
            f"{', bidirectional CID' if cid else ''}, {tail}")


@dataclasses.dataclass(frozen=True)
class Feature:
    """A DTLS 1.3 feature case of the wolfSSL peer, run in both browntls roles."""

    browntls: dict[str, tuple[str, ...]]  # options by browntls role
    peer: tuple[str, ...]  # wolfssl-dtls options in either role
    # Fields of each connection browntls reports, in order, by its role. A
    # connection without a "handshake" field must be a full handshake.
    records: dict[str, tuple[dict, ...]]
    marker: dict[str, str]  # wolfssl-dtls success line, by browntls role
    # Checks the browntls connection records against the peer's output and
    # role, beyond the fixed record fields.
    peer_check: Callable[[list[dict], str, str], bool] | None = None


def verified(what: str) -> str:
    return f"verified DTLSv1.3, {what}, payloads and close_notify"


# wolfSSL 5.9.6 does not support Encrypted Client Hello over DTLS 1.3 (an
# endpoint with ECH configurations fails), so ECH is checked with GREASE
# offers only.
FEATURES = {
    # RFC 9147 §5.8.4: the server asks for the client certificate after an
    # application datagram, and replies once it has been verified.
    "post-handshake-auth": Feature(
        browntls={"client": ("--post-handshake-auth",), "server": ("--post-handshake-auth",)},
        peer=("--post-handshake-auth",),
        records={"client": ({"post_handshake_auth_responses": 1},),
                 "server": ({"post_handshake_auth": "Authenticated"},)},
        marker={"client": verified("post-handshake client authentication requested"),
                "server": verified("post-handshake client authentication offered")},
    ),
    # RFC 9849 §6.2: a browntls server with ECH keys rejects a GREASE offer;
    # a wolfSSL server, which cannot hold ECH keys over DTLS, ignores it
    # (§7). Retry configurations are not checked; a GREASE client ignores
    # them.
    "ech-grease": Feature(
        browntls={"client": ("--ech-grease",),
                  "server": ("--ech-config", f"{ECH_DIR}/ech-config",
                             "--ech-key", f"{ECH_DIR}/ech-key")},
        peer=("--ech-grease",),
        records={"client": ({"ech": "Grease"},),
                 "server": ({"ech": "Rejected", "server_name": SERVER_NAME},)},
        marker={"client": verified("ECH GREASE ignored by a server without ECH keys"),
                "server": verified("ECH GREASE offered")},
    ),
    # RFC 9147 §5.6: the second connection resumes the first one's ticket and
    # carries the request as 0-RTT data. wolfSSL skips its resumption
    # HelloRetryRequest and browntls its cookie exchange (RFC 9147 §5.1), so
    # the peer address is not validated before the early data is accepted.
    "early-data": Feature(
        browntls={"client": ("--early-data", "--connections", "2"),
                  "server": ("--early-data", "--accept", "2")},
        peer=("--early-data",),
        records={"client": ({"index": 0, "early_data_accepted": False},
                            {"index": 1, "handshake": "Resumed", "early_data_sent": len(REQUEST),
                             "early_data_accepted": True}),
                 "server": ({"index": 0},
                            {"index": 1, "handshake": "Resumed", "early_data": REQUEST,
                             "early_data_accepted": True})},
        marker={"client": verified("0-RTT request received, resumption"),
                "server": verified("0-RTT request accepted, resumption")},
    ),
    # RFC 9147 §8: browntls sends a KeyUpdate ahead of its request or reply,
    # through the blocking and then the Tokio adapters. Once that payload
    # arrived, wolfSSL checks that it processed a KeyUpdate: the epoch it
    # expects from browntls moved past 3.
    **{
        name: Feature(
            browntls={"client": ("--key-update", *io), "server": ("--key-update", *io)},
            peer=("--key-update",),
            records={"client": (fields,), "server": (fields,)},
            marker={"client": verified("KeyUpdate received"),
                    "server": verified("KeyUpdate received")},
        )
        for name, io, fields in (
            ("key-update", (), {"key_update": True}),
            ("key-update-tokio", ("--async",), {"key_update": True, "io": "tokio-dtls"}),
        )
    },
}
# RFC 5764 in DTLS 1.3 EncryptedExtensions: both sides export the same SRTP
# keys (see dtls_srtp.py).
FEATURES["srtp"] = Feature(
    browntls={"client": ("--srtp", BROWNTLS_SRTP), "server": ("--srtp", BROWNTLS_SRTP)},
    peer=("--srtp",),
    records={"client": ({"srtp_profile": SRTP_PROFILE},),
             "server": ({"srtp_profile": SRTP_PROFILE},)},
    marker={"client": verified("DTLS-SRTP keys exported"),
            "server": verified("DTLS-SRTP keys exported")},
    peer_check=srtp_matches,
)
FEATURE_CASES = tuple((feature, role) for feature in FEATURES for role in ("client", "server"))


def version_sets(suite: Suite) -> tuple[tuple[str, ...], ...]:
    # OpenSSL supports DTLS 1.2 only; the second case explicitly offers both
    # versions on browntls and must still select 1.2 in each browntls role.
    if suite.implementation == "openssl":
        return (("1.2",), ("1.2", "1.3"))
    return (("1.2",), ("1.3",)) if suite.implementation == "wolfssl-cid" else (("1.3",),)


def resumption_records(stdout: str, role: str, mechanism: str, *, oracle: bool) -> bool:
    records = [record for record in events(stdout) if record.get("event") == "connection"]
    sent, received = (REPLY, REQUEST) if role == "server" else (REQUEST, REPLY)
    return len(records) == 2 and all(
        record.get("role") == role
        and record.get("index") == index
        and record.get("mechanism") == mechanism
        and record.get("version") == "DTLSv1_2"
        and record.get("suite") == TLS12_SUITE
        and record.get("handshake") == ("Full" if index == 0 else "Resumed")
        and record.get("peer_certificates", 0) > 0
        and record.get("sent") == sent
        and record.get("received") == received
        and record.get("closed") is True
        and (not oracle or record.get("ems") is True)
        for index, record in enumerate(records)
    )


def migration_records(brown: dict, stdout: str, role: str, version: str, mode: str) -> bool:
    records = [event for event in events(stdout) if event.get("event") == "migration"]
    if len(records) != 1:
        return False
    peer = records[0]
    server = role == "server"
    side = "peer" if server else "local"
    if not (
        peer.get("role") == ("client" if server else "server")
        and peer.get("version") == version
        and brown.get("bidirectional_cid") is True
        and brown.get("rrc") is True
        and brown.get("mode") == mode
        and brown.get("rebind_received") == (REBIND if server else REBIND[::-1])
        and brown.get("rebind_sent") == (REBIND[::-1] if server else REBIND)
        and (bool(brown.get("handle")) if server else brown.get("old_socket_dropped") is True)
    ):
        return False
    # A local socket may report its wildcard IP. Its UDP port must agree
    # with the remote endpoint's independent observation on the Docker bridge.
    def endpoint(value):
        parsed = urlsplit("//" + value)
        return ipaddress.ip_address(parsed.hostname), parsed.port

    try:
        ports = set()
        for stage, key in (("initial", "before"), ("rebound", "after")):
            brown_ip, brown_port = endpoint(brown[f"{stage}_{side}"])
            peer_ip, peer_port = endpoint(peer[key])
            if not brown_port or brown_port != peer_port:
                return False
            if brown_ip != peer_ip and not (brown_ip.is_unspecified or peer_ip.is_unspecified):
                return False
            ports.add(brown_port)
        return len(ports) == 2
    except (KeyError, TypeError, ValueError):
        return False


def exchange(run: Run, browntls_role: str, versions: tuple[str, ...],
             mechanism: str | None = None, group: str | None = None, mode: str | None = None,
             srtp: str | None = None) -> bool:
    """One exchange; `srtp` names the single DTLS-SRTP profile of the
    OpenSSL peer, which browntls's list also holds."""
    if srtp is not None and (run.suite.implementation != "openssl" or versions != ("1.2",)
                             or mechanism is not None or srtp not in OPENSSL_MODES):
        raise ValueError("DTLS-SRTP requires OpenSSL, DTLS 1.2, no resumption "
                         "and a profile of OPENSSL_MODES")
    if mechanism is not None and (
        run.suite.implementation != "openssl" or versions != ("1.2",)
        or mechanism not in ("session-id", "ticket")
    ):
        raise ValueError("resumption requires OpenSSL, DTLS 1.2 and session-id|ticket")
    pion = run.suite == PION_SUITE
    if pion != (mode is not None) or (pion and (
        len(versions) != 1 or (browntls_role, versions[0], mode) not in PION_CASES
    )):
        raise ValueError("unsupported Pion migration case")
    browntls_server = browntls_role == "server"
    pqc = run.suite.implementation == "wolfssl-pqc"
    if pqc != (group is not None) or (group is not None and group not in PQC_GROUPS):
        raise ValueError("RFC 10024 requires one of the three named hybrid groups")
    server_image = run.image if browntls_server else run.peer
    client_image = run.peer if browntls_server else run.image
    openssl = run.suite.implementation == "openssl"
    cid = run.suite.implementation == "wolfssl-cid"
    peer_command = ["openssl-dtls" if openssl else "wolfssl-dtls"]
    browntls_args = [arg for version in versions for arg in ("--tls", version)]
    browntls_args += ["--group", group or "secp256r1"]
    if pion:
        peer_command = ["pion-dtls"]
        browntls_args += ["--dtls-rebind", mode]
    if cid:
        browntls_args += ["--dtls-cid"]
    if openssl:
        browntls_args += ["--suite", TLS12_SUITE]
        if "1.3" in versions:
            # Keep both protocol versions usable in the mixed configuration.
            browntls_args += ["--suite", "TLS13_AES_128_GCM_SHA256"]
    peer_args = ["--group", group] if pqc else []
    if pion:
        peer_args = [versions[0]]
    server_command = (
        ["dtls-server", "--listen", f"0.0.0.0:{PORT}", "--cert", f"{PKI}/server.pem",
         "--key", f"{PKI}/server.key", "--client-ca", f"{PKI}/ca.pem", *browntls_args]
        if browntls_server else [*peer_command, "server", SERVER_NAME, PORT,
                                 *(["--cid", versions[0]] if cid else []), *peer_args]
    )
    client_command = (
        [*peer_command, "client", SERVER_NAME, PORT, *(["--cid", versions[0]] if cid else []), *peer_args]
        if browntls_server else
        ["dtls-client", "--connect", f"{SERVER_NAME}:{PORT}", "--server-name", SERVER_NAME,
         "--ca", f"{PKI}/ca.pem", "--cert", f"{PKI}/client.pem", "--key", f"{PKI}/client.key",
         *browntls_args]
    )
    brown_command, oracle_command = ((server_command, client_command) if browntls_server
                                     else (client_command, server_command))
    if mechanism:
        brown_command += ["--dtls12-resumption", mechanism,
                          "--accept" if browntls_server else "--connections", "2"]
        oracle_command.append(mechanism)
    if srtp:
        brown_command += ["--srtp", BROWNTLS_SRTP]
        oracle_command.append(OPENSSL_MODES[srtp])
    print(f"{run.suite.description}, browntls {browntls_role} permitting {versions}"
          f"{', ' + group if group else ''}"
          f"{', ' + mode if mode else ''}"
          f"{', resumption ' + mechanism if mechanism else ''}"
          f"{', DTLS-SRTP ' + srtp if srtp else ''}", flush=True)
    server = run.start_server(server_image, server_command, {}, alias=SERVER_NAME)
    if not run.wait_for_log(server, "listening", 10):
        server = run.finish_server(server, 1)
        print(f"server did not become ready (exit {server.exit_code})", file=sys.stderr)
        print(output_tail(server.stdout, server.stderr), file=sys.stderr)
        return False
    client = run.run_client(client_image, client_command, {})
    server = run.finish_server(server, 8)
    brown, peer = (server, client) if browntls_server else (client, server)
    records = [record for record in events(brown.stdout) if record.get("event") == "connection"]
    sent, received = (REPLY, REQUEST) if browntls_server else (REQUEST, REPLY)
    handshakes = ("Full", "FullWithHelloRetryRequest")
    if pqc:
        marker = f"verified DTLSv1.3, {group}, mTLS, full handshake, payloads and close_notify"
        handshakes = ("FullWithHelloRetryRequest",)
    elif cid:
        marker = (f"verified DTLSv1.{versions[0][-1]}, bidirectional CID, mTLS, "
                  "full handshake, payloads and close_notify")
    elif openssl:
        marker = ("verified DTLSv1.2, ECDHE-ECDSA-AES128-GCM-SHA256, EMS, mTLS, "
                  "full handshake, payloads and close_notify")
    else:
        marker = "verified DTLSv1.3, payloads and close_notify"
    passed = (
        brown.exit_code == peer.exit_code == 0
        and (pion or marker in peer.stdout.splitlines())
        and len(records) == 1
        and records[0].get("role") == browntls_role
        and records[0].get("version") == ("DTLSv1_2" if openssl or versions == ("1.2",) else "DTLSv1_3")
        and (not openssl or records[0].get("suite") == TLS12_SUITE)
        and records[0].get("handshake") in handshakes
        and records[0].get("peer_certificates", 0) > 0
        and (group is None or records[0].get("group") == group)
        and records[0].get("sent") == sent
        and records[0].get("received") == received
        and records[0].get("closed") is True
    )
    if pion and passed:
        passed = migration_records(records[0], peer.stdout, browntls_role, versions[0], mode)
    if srtp and passed:
        passed = srtp_matches(records, peer.stdout, "client" if browntls_server else "server",
                              srtp)
    if mechanism:
        passed = (
            brown.exit_code == peer.exit_code == 0
            and resumption_records(brown.stdout, browntls_role, mechanism, oracle=False)
            and resumption_records(peer.stdout, "client" if browntls_server else "server",
                                   mechanism, oracle=True)
        )
    for role, container in (("server", server), ("client", client)):
        if passed:
            if pion and container is peer:
                migration = next(e for e in events(peer.stdout) if e.get("event") == "migration")
                print(f"{role}: Pion DTLS {migration['version']}, "
                      f"{migration['before']} -> {migration['after']}", flush=True)
            else:
                print(f"{role}: {summarize(container, role)}", flush=True)
        else:
            print(f"{role} (exit {container.exit_code})", file=sys.stderr)
            print(output_tail(container.stdout, container.stderr), file=sys.stderr)
    return passed


def cbc_exchange(run: Run, browntls_role: str, peer_arg: str, suite: str, cid: bool) -> bool:
    """One mutually authenticated DTLS 1.2 exchange with a CBC_CASES case."""
    implementation = run.suite.implementation
    browntls_server = browntls_role == "server"
    browntls_args = ["--tls", "1.2", "--group", "secp256r1", "--suite", suite,
                     *(["--dtls-cid"] if cid else [])]
    peer_role = "client" if browntls_server else "server"
    peer_command = [f"{implementation}-dtls", peer_role, SERVER_NAME, PORT, peer_arg,
                    *(["cid"] if cid else [])]
    server_command, client_command = (
        (["dtls-server", "--listen", f"0.0.0.0:{PORT}", "--cert", f"{PKI}/server.pem",
          "--key", f"{PKI}/server.key", "--client-ca", f"{PKI}/ca.pem", *browntls_args],
         peer_command)
        if browntls_server else
        (peer_command,
         ["dtls-client", "--connect", f"{SERVER_NAME}:{PORT}", "--server-name", SERVER_NAME,
          "--ca", f"{PKI}/ca.pem", "--cert", f"{PKI}/client.pem", "--key", f"{PKI}/client.key",
          *browntls_args])
    )
    print(f"{run.suite.description}, browntls {browntls_role}, {suite}"
          f"{', connection IDs' if cid else ''}", flush=True)
    server = run.start_server(run.image if browntls_server else run.peer, server_command, {},
                              alias=SERVER_NAME)
    if not run.wait_for_log(server, "listening", 10):
        server = run.finish_server(server, 1)
        print(f"server did not become ready (exit {server.exit_code})", file=sys.stderr)
        print(output_tail(server.stdout, server.stderr), file=sys.stderr)
        return False
    client = run.run_client(run.peer if browntls_server else run.image, client_command, {})
    server = run.finish_server(server, 8)
    brown, peer = (server, client) if browntls_server else (client, server)
    records = [record for record in events(brown.stdout) if record.get("event") == "connection"]
    sent, received = (REPLY, REQUEST) if browntls_server else (REQUEST, REPLY)
    passed = (
        brown.exit_code == peer.exit_code == 0
        and cbc_marker(implementation, suite, cid) in peer.stdout.splitlines()
        and len(records) == 1
        and records[0].get("role") == browntls_role
        and records[0].get("version") == "DTLSv1_2"
        and records[0].get("suite") == suite
        and records[0].get("handshake") == "Full"
        and records[0].get("peer_certificates", 0) > 0
        and records[0].get("sent") == sent
        and records[0].get("received") == received
        and records[0].get("closed") is True
    )
    for role, container in (("server", server), ("client", client)):
        if passed:
            print(f"{role}: {summarize(container, role) if container is brown else peer_command[0]}",
                  flush=True)
        else:
            print(f"{role} (exit {container.exit_code})", file=sys.stderr)
            print(output_tail(container.stdout, container.stderr), file=sys.stderr)
    return passed


def feature_exchange(run: Run, browntls_role: str, name: str) -> bool:
    """One mutually authenticated DTLS 1.3 exchange with a FEATURES case."""
    feature = FEATURES[name]
    browntls_server = browntls_role == "server"
    browntls_args = ["--tls", "1.3", "--group", "secp256r1", *feature.browntls[browntls_role]]
    peer_role = "client" if browntls_server else "server"
    peer_command = ["wolfssl-dtls", peer_role, SERVER_NAME, PORT, *feature.peer]
    server_command, client_command = (
        (["dtls-server", "--listen", f"0.0.0.0:{PORT}", "--cert", f"{PKI}/server.pem",
          "--key", f"{PKI}/server.key", "--client-ca", f"{PKI}/ca.pem", *browntls_args],
         peer_command)
        if browntls_server else
        (peer_command,
         ["dtls-client", "--connect", f"{SERVER_NAME}:{PORT}", "--server-name", SERVER_NAME,
          "--ca", f"{PKI}/ca.pem", "--cert", f"{PKI}/client.pem", "--key", f"{PKI}/client.key",
          *browntls_args])
    )
    print(f"{run.suite.description}, browntls {browntls_role}, {name}", flush=True)
    server = run.start_server(run.image if browntls_server else run.peer, server_command, {},
                              alias=SERVER_NAME)
    if not run.wait_for_log(server, "listening", 10):
        server = run.finish_server(server, 1)
        print(f"server did not become ready (exit {server.exit_code})", file=sys.stderr)
        print(output_tail(server.stdout, server.stderr), file=sys.stderr)
        return False
    client = run.run_client(run.peer if browntls_server else run.image, client_command, {})
    server = run.finish_server(server, 8)
    brown, peer = (server, client) if browntls_server else (client, server)
    records = [record for record in events(brown.stdout) if record.get("event") == "connection"]
    sent, received = (REPLY, REQUEST) if browntls_server else (REQUEST, REPLY)
    expected = feature.records[browntls_role]
    passed = (
        brown.exit_code == peer.exit_code == 0
        and feature.marker[browntls_role] in peer.stdout.splitlines()
        and len(records) == len(expected)
        and all(
            record.get("role") == browntls_role
            and record.get("version") == "DTLSv1_3"
            and record.get("handshake") in (
                (fields["handshake"],) if "handshake" in fields
                else ("Full", "FullWithHelloRetryRequest"))
            and record.get("peer_certificates", 0) > 0
            and record.get("sent") == sent
            and record.get("received") == received
            and record.get("closed") is True
            and all(record.get(key) == value for key, value in fields.items())
            for record, fields in zip(records, expected))
        and (feature.peer_check is None or feature.peer_check(records, peer.stdout, peer_role))
    )
    for role, container in (("server", server), ("client", client)):
        if passed:
            print(f"{role}: {summarize(container, role) if container is brown else 'wolfSSL'}",
                  flush=True)
        else:
            print(f"{role} (exit {container.exit_code})", file=sys.stderr)
            print(output_tail(container.stdout, container.stderr), file=sys.stderr)
    return passed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=sorted(ARCHES))
    parser.add_argument("--image", help="browntls E2E image for the selected architecture")
    parser.add_argument("--suite", choices=["all", *SUITES, "wolfssl-cid", "wolfssl-pqc",
                                            "wolfssl-features", "pion", "mbedtls"],
                        default="all")
    parser.add_argument("--resumption", action="store_true",
                        help="only four DTLS 1.2 ID/ticket resumption cases (requires --suite openssl)")
    parser.add_argument("--srtp", action="store_true",
                        help="only the four DTLS-SRTP cases (requires --suite openssl)")
    parser.add_argument("--cbc", action="store_true",
                        help="only the DTLS 1.2 CBC cases (requires --suite openssl or mbedtls)")
    parser.add_argument("--skip-peer-build", action="store_true")
    parser.add_argument("--peer-image", help="use this local peer image with --skip-peer-build")
    args = parser.parse_args()
    if args.peer_image and (not args.skip_peer_build or args.suite == "all"):
        parser.error("--peer-image requires --skip-peer-build and one --suite")
    if args.resumption and args.suite != "openssl":
        parser.error("--resumption requires --suite openssl")
    if args.srtp and (args.suite != "openssl" or args.resumption):
        parser.error("--srtp requires --suite openssl and no --resumption")
    if args.cbc and (args.suite not in ("openssl", "mbedtls") or args.resumption or args.srtp):
        parser.error("--cbc requires --suite openssl or mbedtls, without --resumption or --srtp")
    if args.suite == "mbedtls" and not args.cbc:
        parser.error("--suite mbedtls runs the CBC cases only: pass --cbc")
    image = args.image or image_tag(args.arch)
    suites = (list(SUITES.values()) if args.suite == "all" else
              [PION_SUITE if args.suite == "pion" else
               MBEDTLS_SUITE if args.suite == "mbedtls" else
               CID_SUITE if args.suite == "wolfssl-cid" else
               PQC_SUITE if args.suite == "wolfssl-pqc" else
               FEATURE_SUITE if args.suite == "wolfssl-features" else SUITES[args.suite]])
    try:
        if not image_exists(image):
            raise DockerError(f"browntls image {image} is missing; build it with e2e.py")
        results = []
        for suite in suites:
            run = Run(ARCHES[args.arch], suite, image)
            if args.peer_image:
                run.peer = args.peer_image
            if not args.skip_peer_build:
                build_peer_image(suite.peer_image)
            if not image_exists(run.peer):
                raise DockerError(f"{suite.description} image {run.peer} is missing")
            with run:
                run.generate_pki(SERVER_NAME)
                if args.cbc:
                    results.extend(cbc_exchange(run, role, *case)
                                   for case in CBC_CASES[suite.implementation]
                                   for role in ("client", "server"))
                elif args.srtp:
                    results.extend(exchange(run, role, ("1.2",), srtp=profile)
                                   for profile in OPENSSL_MODES
                                   for role in ("client", "server"))
                elif args.resumption:
                    results.extend(exchange(run, role, ("1.2",), mechanism)
                                   for mechanism in ("session-id", "ticket")
                                   for role in ("client", "server"))
                elif suite == PION_SUITE:
                    results.extend(exchange(run, role, (version,), mode=mode)
                                   for role, version, mode in PION_CASES)
                elif suite == FEATURE_SUITE:
                    run.generate_ech_keys()
                    results.extend(feature_exchange(run, role, feature)
                                   for feature, role in FEATURE_CASES)
                elif suite == PQC_SUITE:
                    results.extend(exchange(run, role, ("1.3",), group=group)
                                   for group in PQC_GROUPS
                                   for role in ("client", "server"))
                else:
                    results.extend(exchange(run, role, versions)
                                   for versions in version_sets(suite)
                                   for role in ("client", "server"))
        return 0 if all(results) else 1
    except DockerError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
