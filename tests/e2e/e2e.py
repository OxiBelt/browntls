#!/usr/bin/env python3
"""Docker end-to-end interoperability matrix for browntls.

Each matrix entry pairs a target architecture with a peer suite. A run
starts the `browntls-e2e` image (tests/e2e/Dockerfile) and a peer image on a
run-specific Docker network, runs every scenario in both directions where it
applies, and checks what the browntls side negotiated (protocol version,
cipher suite, key exchange group, handshake kind) together with the
application data exchanged.

The Encrypted Client Hello scenarios (RFC 9849) use one server in shared
mode, or two in split mode: a browntls client-facing server, which decrypts
the ClientHello and relays the connection, and a browntls back-end server,
which terminates it.

The QUIC-TLS scenarios (RFC 9001) run `quic-client` and `quic-server` over a
test transport on TCP that carries CRYPTO data by encryption level, test
packets and closes, but no QUIC (see crates/browntls-e2e/src/quic_wire.rs);
both sides print exporter values, transport parameters and the outcome of
opening each other's test packets, which the harness compares.

Commands (run from the repository root; see tests/e2e/README.md):

    python3 tests/e2e/e2e.py matrix images|e2e     GitHub Actions matrix JSON
    python3 tests/e2e/e2e.py list [--suite S]      scenarios
    python3 tests/e2e/e2e.py build --arch A [--save TAR]
    python3 tests/e2e/e2e.py build-peer --suite S [--save TAR]
    python3 tests/e2e/e2e.py run --arch A --suite S [--scenario N]...

Only resources labelled with the run's identifier are created and removed.
Certificates are generated per run inside a Docker volume, so the commands
also work against a remote Docker daemon (no bind mounts).
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Iterable, Sequence

REPO_ROOT = Path(__file__).resolve().parents[2]
E2E_DIR = Path(__file__).resolve().parent

LABEL = "org.oxibelt.browntls-e2e.run"
SERVER_ALIAS = "tls-server"
# Encrypted Client Hello: the back-end server of split mode, the public name
# (with its own certificate, see peer/gen-pki.sh) and the per-run keys.
BACKEND_ALIAS = "ech-backend"
ECH_PUBLIC_NAME = "ech-public.test"
ECH_KEYS = {"current": 1, "stale": 2}
PORT = 4433
MESSAGE = "browntls end-to-end check"
# The request of the heartbeat scenarios: `gnutls-serv` takes it as a
# command, sends a HeartbeatRequest of its own, waits for the response, and
# replies with GNUTLS_COMMAND_DONE (also when the extension was not
# negotiated); it closes the connection instead when no response came.
HEARTBEAT_COMMAND = "**HEARTBEAT**"
GNUTLS_COMMAND_DONE = "Successfully executed command"

# The TLS 1.2 PSK of the `tls12-psk` scenarios (RFC 4279): a fixed test key
# for the isolated test network. `generate_pki` writes it to
# TLS12_PSK_FILE for browntls; OpenSSL takes it in hex on its command line.
TLS12_PSK_IDENTITY = "browntls-e2e-tls12-psk"
TLS12_PSK_KEY = bytes(range(0x40, 0x60))
TLS12_PSK_FILE = "/pki/tls12-psk.bin"
# How long a client may retry connecting while the server starts up, and how
# long a single scenario may take before it is abandoned.
CONNECT_WAIT = 30
SCENARIO_TIMEOUT = 120
SHARE = "/usr/local/share/browntls-e2e"


# ------------------------------------------------------------------ targets


@dataclasses.dataclass(frozen=True)
class Arch:
    name: str
    label: str
    platform: str
    runner: str
    rust_target: str
    rustflags: tuple[str, ...] = ()
    # Algorithm families (as `browntls-e2e info` names them) that must use an
    # accelerated backend on this target, so that a silent fallback to the
    # portable code fails the run instead of passing unnoticed.
    accelerated: tuple[str, ...] = ()
    # QEMU CPU model when the target runs under user-mode emulation on an
    # x86-64 runner (QEMU_CPU for the binfmt_misc interpreter).
    qemu_cpu: str | None = None


ARCHES: dict[str, Arch] = {
    a.name: a
    for a in (
        # x86-64-v3 is the minimum supported x86-64 level.
        Arch(
            "amd64",
            "x86-64-v3",
            "linux/amd64",
            "ubuntu-26.04",
            "x86_64-unknown-linux-musl",
            ("-C", "target-cpu=x86-64-v3"),
            accelerated=("AES", "GHASH", "SHA-256", "ChaCha20", "Poly1305", "X25519", "P-256"),
        ),
        # The GitHub Arm runners implement the Armv8 AES, PMULL and SHA2
        # extensions.
        Arch(
            "arm64",
            "aarch64",
            "linux/arm64",
            "ubuntu-26.04-arm",
            "aarch64-unknown-linux-musl",
            accelerated=("AES", "GHASH", "SHA-256"),
        ),
        # RISE native RISC-V runners (RV64GC hardware without RVV 1.0, so
        # mostly the portable backends).
        Arch(
            "riscv64",
            "riscv64",
            "linux/riscv64",
            "ubuntu-24.04-riscv",
            "riscv64gc-unknown-linux-musl",
        ),
        # RVV 1.0 with the vector crypto extensions under QEMU user-mode
        # emulation. QEMU's riscv_hwprobe does not report the vector crypto
        # extensions, so the build asserts them (as scripts/cross-test.sh does
        # for its zvk profiles).
        Arch(
            "riscv64-zvk",
            "riscv64 RVV+Zvk (QEMU)",
            "linux/riscv64",
            "ubuntu-26.04",
            "riscv64gc-unknown-linux-musl",
            tuple(
                arg
                for ext in ("v", "zvkned", "zvknhb", "zvkg", "zvbc", "zvbb", "zvkb")
                for arg in ("--cfg", f'browntls_assume_riscv="{ext}"')
            ),
            accelerated=("AES", "GHASH", "SHA-256", "SHA-512", "ChaCha20"),
            qemu_cpu=(
                "rv64,v=true,vlen=256,zbb=true,zvkned=true,zvknha=true,zvknhb=true,"
                "zvkg=true,zvbc=true,zvbb=true,zvkb=true,zvkt=true"
            ),
        ),
    )
}


@dataclasses.dataclass(frozen=True)
class Suite:
    """A peer implementation and the image that provides it."""

    name: str
    description: str
    implementation: str  # "openssl", "gnutls", "go" or "browntls"
    peer_image: str  # Dockerfile under tests/e2e/peer/ (also used for PKI)
    # "mlkem": X25519MLKEM768; "openssl-35": OpenSSL 3.5 hybrid groups;
    # "etm-toggle": a peer without Encrypt-then-MAC;
    # "ech": Encrypted Client Hello; "ech-only": nothing but ECH scenarios;
    # "browntls-ech-client": the scenarios whose client must be browntls
    # (GREASE and random configuration identifiers in split mode);
    # "mldsa": ML-DSA certificates from gen-pki.sh (OpenSSL 3.5 or later in
    # the peer image) and TLS 1.3 ML-DSA authentication (mldsa44/65/87,
    # draft-ietf-tls-mldsa-06) in the peer;
    # "early-data": a peer client that resumes and sends TLS 1.3 0-RTT data
    # (`s_client -sess_in -early_data`);
    # "tls12-psk": the TLS 1.2 PSK suites of RFC 5487, RFC 5489, RFC 6655
    # and RFC 7905 (`-psk`); "tls12-psk-rfc8442": also the ECDHE_PSK AES-GCM
    # and AES-CCM suites of RFC 8442, which only browntls implements;
    # "quic": a QUIC-TLS client and server (`quic-client`, `quic-server`);
    # QUIC-TLS scenarios run only against suites with it, "ech-only" or not.
    # "go-quic-client": the independent Go QUIC-TLS client used for split
    # ECH 0-RTT relay qualification.
    # "heartbeat-option": the peer's command line takes `--heartbeat` (RFC
    # 6520); "heartbeat": its library also negotiates the extension (the
    # Alpine GnuTLS is built without `--enable-heartbeat-support`, so its
    # `--heartbeat` sends and accepts nothing; the gnutls-heartbeat image
    # builds GnuTLS with it); "heartbeat-only": nothing but the heartbeat
    # scenarios.
    features: frozenset[str]
    # Architectures (`Arch.name`) whose runner cannot run the peer image.
    skip_arches: frozenset[str] = frozenset()

    def runs_on(self, arch: Arch) -> bool:
        return arch.name not in self.skip_arches


SUITES: dict[str, Suite] = {
    s.name: s
    for s in (
        Suite(
            "openssl",
            "OpenSSL 3.5+ (Alpine 3.25)",
            "openssl",
            "alpine",
            frozenset(
                {"mlkem", "openssl-35", "etm-toggle", "mldsa", "early-data", "tls12-psk"}
            ),
        ),
        Suite(
            "openssl-3.0",
            "OpenSSL 3.0 (Ubuntu 24.04)",
            "openssl",
            "ubuntu",
            frozenset({"etm-toggle", "early-data", "tls12-psk"}),
        ),
        # The current Ubuntu LTS release. Its riscv64 image requires RVA23,
        # which the native riscv64 runner lacks (peers run natively).
        Suite(
            "openssl-ubuntu-26.04",
            "OpenSSL 3.5 (Ubuntu 26.04)",
            "openssl",
            "ubuntu-26.04",
            frozenset(
                {"mlkem", "openssl-35", "etm-toggle", "mldsa", "early-data", "tls12-psk"}
            ),
            skip_arches=frozenset({"riscv64"}),
        ),
        Suite(
            "gnutls",
            "GnuTLS 3.8 (Alpine 3.25)",
            "gnutls",
            "alpine",
            frozenset({"etm-toggle", "rsl-gnutls", "heartbeat-option"}),
        ),
        # GnuTLS built from the upstream release with heartbeat support, for
        # the heartbeat scenarios only. The source build is left to the
        # native x86-64 and Arm runners: RFC 6520 handling has no
        # architecture-specific code in either implementation.
        Suite(
            "gnutls-heartbeat",
            "GnuTLS 3.8.14 with RFC 6520 heartbeats (source build)",
            "gnutls",
            "gnutls-heartbeat",
            frozenset({"heartbeat-option", "heartbeat", "heartbeat-only"}),
            skip_arches=frozenset({"riscv64", "riscv64-zvk"}),
        ),
        Suite(
            "browntls",
            "browntls client and server in separate containers",
            "browntls",
            "alpine",
            frozenset(
                {
                    "mlkem",
                    "ech",
                    "browntls-ech-client",
                    "mldsa",
                    "quic",
                    "heartbeat-option",
                    "heartbeat",
                    "tls12-psk",
                    "tls12-psk-rfc8442",
                }
            ),
        ),
        # Go implements ECH as a client and as a shared-mode server; its
        # client also drives the browntls split-mode servers. Its QUIC API
        # (tls.QUICClient, tls.QUICServer) is the external QUIC-TLS peer.
        Suite(
            "go",
            "Go crypto/tls ECH and QUIC-TLS client and server",
            "go",
            "go",
            frozenset({"ech", "ech-only", "quic", "go-quic-client"}),
        ),
    )
}


def peer_image_tag(peer_image: str) -> str:
    return f"browntls-e2e-peer:{peer_image}"


def image_tag(arch: str) -> str:
    return f"browntls-e2e:{arch}"


# ---------------------------------------------------------------- scenarios

# browntls cipher suite name -> (OpenSSL name, GnuTLS priority elements).
SUITE_NAMES: dict[str, tuple[str, str]] = {
    "TLS13_AES_128_GCM_SHA256": ("TLS_AES_128_GCM_SHA256", "+AES-128-GCM:+AEAD"),
    "TLS13_AES_256_GCM_SHA384": ("TLS_AES_256_GCM_SHA384", "+AES-256-GCM:+AEAD"),
    "TLS13_CHACHA20_POLY1305_SHA256": (
        "TLS_CHACHA20_POLY1305_SHA256",
        "+CHACHA20-POLY1305:+AEAD",
    ),
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256": (
        "ECDHE-ECDSA-AES128-GCM-SHA256",
        "+AES-128-GCM:+AEAD:+ECDHE-ECDSA",
    ),
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384": (
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "+AES-256-GCM:+AEAD:+ECDHE-ECDSA",
    ),
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": (
        "ECDHE-RSA-AES128-GCM-SHA256",
        "+AES-128-GCM:+AEAD:+ECDHE-RSA",
    ),
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384": (
        "ECDHE-RSA-AES256-GCM-SHA384",
        "+AES-256-GCM:+AEAD:+ECDHE-RSA",
    ),
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256": (
        "ECDHE-RSA-CHACHA20-POLY1305",
        "+CHACHA20-POLY1305:+AEAD:+ECDHE-RSA",
    ),
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256": (
        "ECDHE-RSA-AES128-SHA256",
        "+AES-128-CBC:+SHA256:+ECDHE-RSA",
    ),
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA": (
        "ECDHE-ECDSA-AES256-SHA",
        "+AES-256-CBC:+SHA1:+ECDHE-ECDSA",
    ),
    # TLS 1.2 PSK suites (RFC 5487, RFC 5489), run against OpenSSL only.
    "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256": (
        "ECDHE-PSK-AES128-CBC-SHA256",
        "+AES-128-CBC:+SHA256:+ECDHE-PSK",
    ),
    "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA": (
        "ECDHE-PSK-AES256-CBC-SHA",
        "+AES-256-CBC:+SHA1:+ECDHE-PSK",
    ),
    "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384": (
        "ECDHE-PSK-AES256-CBC-SHA384",
        "+AES-256-CBC:+SHA384:+ECDHE-PSK",
    ),
    "TLS_PSK_WITH_AES_128_GCM_SHA256": ("PSK-AES128-GCM-SHA256", "+AES-128-GCM:+AEAD:+PSK"),
    "TLS_PSK_WITH_AES_256_GCM_SHA384": ("PSK-AES256-GCM-SHA384", "+AES-256-GCM:+AEAD:+PSK"),
    "TLS_PSK_WITH_AES_128_CBC_SHA256": (
        "PSK-AES128-CBC-SHA256",
        "+AES-128-CBC:+SHA256:+PSK",
    ),
    # TLS 1.2 PSK suites of RFC 7905 (ChaCha20-Poly1305) and RFC 6655
    # (AES-CCM), run against OpenSSL too.
    "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256": (
        "PSK-CHACHA20-POLY1305",
        "+CHACHA20-POLY1305:+AEAD:+PSK",
    ),
    "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256": (
        "ECDHE-PSK-CHACHA20-POLY1305",
        "+CHACHA20-POLY1305:+AEAD:+ECDHE-PSK",
    ),
    "TLS_PSK_WITH_AES_128_CCM": ("PSK-AES128-CCM", "+AES-128-CCM:+AEAD:+PSK"),
    "TLS_PSK_WITH_AES_256_CCM": ("PSK-AES256-CCM", "+AES-256-CCM:+AEAD:+PSK"),
    # OpenSSL 3.2 and later rate the CCM_8 suites at 64 bits and so leave
    # them out at security level 1 and above: the peer is asked for level 0.
    "TLS_PSK_WITH_AES_128_CCM_8": (
        "PSK-AES128-CCM8:@SECLEVEL=0",
        "+AES-128-CCM-8:+AEAD:+PSK",
    ),
    "TLS_PSK_WITH_AES_256_CCM_8": (
        "PSK-AES256-CCM8:@SECLEVEL=0",
        "+AES-256-CCM-8:+AEAD:+PSK",
    ),
    # The RFC 8442 suites, which OpenSSL and GnuTLS lack: browntls only.
    "TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256": ("ECDHE-PSK-AES128-GCM-SHA256", ""),
    "TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384": ("ECDHE-PSK-AES256-GCM-SHA384", ""),
    "TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256": ("ECDHE-PSK-AES128-CCM-SHA256", ""),
    "TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256": ("ECDHE-PSK-AES128-CCM8-SHA256", ""),
}

# browntls group name -> (OpenSSL name, GnuTLS priority element).
GROUP_NAMES: dict[str, tuple[str, str | None]] = {
    "X25519": ("X25519", "+GROUP-X25519"),
    "secp256r1": ("P-256", "+GROUP-SECP256R1"),
    "secp384r1": ("P-384", "+GROUP-SECP384R1"),
    # GnuTLS builds without a post-quantum backend lack the hybrid group;
    # scenarios that use it require the "mlkem" suite feature.
    "X25519MLKEM768": ("X25519MLKEM768", None),
    "secp256r1MLKEM768": ("SecP256r1MLKEM768", None),
    "secp384r1MLKEM1024": ("SecP384r1MLKEM1024", None),
    # Pure ML-KEM (draft-ietf-tls-mlkem), opt-in on both sides: OpenSSL 3.5
    # or later.
    "MLKEM512": ("MLKEM512", None),
    "MLKEM768": ("MLKEM768", None),
    "MLKEM1024": ("MLKEM1024", None),
}

# The pure ML-KEM groups, which browntls offers only when asked to.
PURE_MLKEM_GROUPS = ("MLKEM512", "MLKEM768", "MLKEM1024")

ROLES = ("client", "server")

# The order of the opt-in `native::COMPAT_KX_GROUPS` without the RFC 9846
# optional groups, which the peers are not asked about: for a browntls side
# that must also reach peers without post-quantum groups.
COMPAT_GROUPS = ("X25519MLKEM768", "X25519", "secp256r1", "secp384r1")


@dataclasses.dataclass(frozen=True)
class Ech:
    """An Encrypted Client Hello (RFC 9849) setup.

    `topology` is "shared" (one server decrypts and terminates) or "split"
    (a browntls client-facing server decrypts and relays to a browntls
    back-end server). The client offers the current configuration
    ("enable"), one whose key no server holds ("stale"; with `retry` it
    retries once with the retry configurations), or GREASE ("grease").
    `random_config_id` has the client randomize the configuration identifier
    and the servers use trial decryption and check the public name. `hrr`
    restricts the terminating server to P-256, for a HelloRetryRequest.
    """

    topology: str
    client: str = "enable"
    retry: bool = False
    random_config_id: bool = False
    hrr: bool = False

    @property
    def connections(self) -> int:
        return 2 if self.retry else 1

    @property
    def forwarded(self) -> int:
        """Connections the client-facing server forwards in split mode."""
        return 0 if self.client == "grease" else 1

    @property
    def server_name(self) -> str:
        """The client's server name: the public name for GREASE in split
        mode, which the client-facing server completes itself."""
        if self.client == "grease" and self.topology == "split":
            return ECH_PUBLIC_NAME
        return SERVER_ALIAS


@dataclasses.dataclass(frozen=True)
class Quic:
    """A QUIC-TLS (RFC 9001) exchange over the test transport.

    `ech` is the client's Encrypted Client Hello offer: the current
    configuration ("enable"), one no server holds ("stale": the client
    closes with ech_required, then retries once with the retry
    configurations) or GREASE ("grease"). `resumption` adds a second
    connection that resumes the first; `zero_rtt` makes it send a test
    packet under 0-RTT keys, which the server must accept and open, or,
    with `refuse_zero_rtt`, refuse after its 0-RTT check and drop, the
    resumption going on without 0-RTT. `hrr`
    restricts the server to P-256, for a HelloRetryRequest. With
    `alpn_mismatch` the client offers another protocol and the server must
    close with no_application_protocol (CRYPTO_ERROR 0x0178).
    `extended_key_update` enables Extended Key Update on each browntls
    peer. With Go, the handshake and packet exchange proceed without it.
    `v2` selects QUIC v2 at both endpoints and includes Version Information
    in their transport parameters. `multipath` tests paths 0 and 1 on
    both sides of a packet key update.

    `split` (with `ech`) puts ECH split mode between the client and the
    server: a browntls client-facing server (`quic-client-facing`) forwards
    each connection it can decrypt to a browntls back-end server
    (`quic-server --ech-backend`) and completes a stale offer itself, with
    the retry configurations.
    """

    ech: str | None = None
    resumption: bool = False
    zero_rtt: bool = False
    refuse_zero_rtt: bool = False
    hrr: bool = False
    alpn_mismatch: bool = False
    split: bool = False
    extended_key_update: bool = False
    v2: bool = False
    multipath: bool = False

    @property
    def connections(self) -> int:
        """Connections that complete."""
        return 2 if self.resumption or self.zero_rtt else 1

    @property
    def accept(self) -> int:
        """Connections the server accepts: one more after a rejection."""
        return self.connections + (1 if self.ech == "stale" else 0)


@dataclasses.dataclass(frozen=True)
class Scenario:
    """One handshake configuration.

    `groups` restricts both sides unless `server_only_groups` is set, in
    which case only the server is restricted and the browntls client keeps
    its default groups (and key shares). Expected values of `None` are not
    checked.
    """

    name: str
    key: str
    tls: str | None = None
    suite: str | None = None
    groups: tuple[str, ...] = ()
    server_only_groups: bool = False
    # An explicit client list can offer a different first share to force HRR.
    client_groups: tuple[str, ...] = ()
    # Groups for the browntls side alone, in both roles, while the peer
    # stays on its defaults (overridden by `groups` and `client_groups`).
    browntls_groups: tuple[str, ...] = ()
    client_auth: bool = False
    connections: int = 1
    # "default", "peer-disabled" (refused) or "peer-disabled-allowed"
    etm: str = "default"
    # browntls turns on the optional extensions: ticket_request (RFC 9149)
    # and padding (RFC 7685) as a client, and GREASE (RFC 8701) and a small
    # record_size_limit (RFC 8449) on either side. A browntls server sends
    # GREASE in its TLS 1.3 NewSessionTicket and CertificateRequest
    # messages; the latter needs `client_auth`.
    optional_extensions: bool = False
    roles: tuple[str, ...] = ROLES
    requires: frozenset[str] = frozenset()
    excludes: frozenset[str] = frozenset()
    expect_version: str | None = None
    expect_suite: str | None = None
    expect_group: str | None = None
    expect_handshake: str | None = "Full"
    ech: Ech | None = None
    quic: Quic | None = None
    # The browntls side runs its connections through browntls-tokio
    # (`--async`), which its output must confirm (`"io":"async"`).
    async_io: bool = False
    # The browntls side runs through the unbuffered streams of browntls-tokio
    # (`--unbuffered`, `"io":"tokio-unbuffered"`).
    unbuffered_io: bool = False
    # A resumed connection carries the request as 0-RTT data: the peer
    # client sends it with `-early_data`, and the browntls server
    # (`--early-data`) must read it before the handshake completes and send
    # the reply as 0.5-RTT data (`"early_data"` and `"half_rtt"`).
    early_data: bool = False
    # The browntls server splits each connection with the unbuffered
    # stream's `into_split` (`--split`, with `unbuffered_io`): the read
    # half reads the request (with `early_data`, from the early data) and
    # the write half replies. Its output must report `"split":true`.
    split_io: bool = False
    # browntls sends a KeyUpdate that asks the peer to update too
    # (`--key-update`, RFC 9846 §4.7.3) after the handshake, ahead of its
    # request or reply, which the new keys protect; its output must report
    # `"key_update":true` (the call succeeded). Only an OpenSSL peer proves
    # the update went out: it logs its messages (`-msg`) and must show the
    # update it received, and as a server its own answer.
    key_update: bool = False
    # ML-DSA authentication (`key` is mldsa44, mldsa65 or mldsa87): browntls
    # runs with its defaults, which include ML-DSA, and an OpenSSL peer is
    # restricted to the key's signature scheme (`-sigalgs`), so the scheme
    # is the one under test.
    ml_dsa: bool = False
    # RFC 6520 heartbeats (`--heartbeat` on both sides): browntls offers
    # `peer_allowed_to_send`, and against a peer that negotiates the
    # extension each side sends one request and must see it answered
    # (`heartbeat_answered`); a `gnutls-serv` peer also sends one of its
    # own, which browntls must answer for the reply to come (see
    # HEARTBEAT_COMMAND). Against a peer that does not negotiate it, the
    # extension must stay unnegotiated and the exchange unaffected.
    heartbeat: bool = False
    # Error fragments of a handshake that must fail for a reason other than
    # Encrypt-then-MAC (see `refusal`); empty when it must succeed.
    refused_for: tuple[str, ...] = ()
    # Focused qualification inputs for asymmetric RFC 8449 exchanges.
    message: str | None = None
    browntls_record_size_limit: int | None = None
    peer_record_size_limit: int | None = None
    # A TLS 1.2 PSK suite (RFC 4279): both sides hold TLS12_PSK_KEY, the
    # server has no certificate, and browntls reports the key's identity.
    tls12_psk: bool = False
    # Focused two-container regression for buffered 0.5-RTT output followed
    # by a traffic-key refresh while the client still owes Finished.
    half_rtt_refresh: str | None = None
    # A fresh unbuffered server is passed to the load-aware routing before
    # its handshake, with `send_half_rtt_data` set to this value. Routing is
    # inactive and secret extraction is disabled, so it must stay in
    # userspace and finish the handshake before the protected exchange.
    routed_half_rtt: bool | None = None

    @property
    def refused(self) -> bool:
        return self.etm == "peer-disabled" or bool(self.refused_for)

    @property
    def refusal(self) -> tuple[str, ...]:
        """Error fragments that show a refused handshake failed for its reason.

        A browntls client reports the missing extension; a browntls server
        cannot select a CBC suite without it.
        """
        if self.refused_for:
            return self.refused_for
        return ("EncryptThenMacExtensionRequired", "NoCipherSuitesInCommon")

    def applies_to(self, suite: Suite) -> bool:
        if self.half_rtt_refresh is not None:
            return suite.name == "browntls"
        if self.routed_half_rtt is not None:
            return suite.name in {"browntls", "openssl"}
        if "heartbeat-only" in suite.features and not self.heartbeat:
            return False
        if self.quic is not None:
            if "quic" not in suite.features:
                return False
        elif (self.ech is None and "ech-only" in suite.features) or (
            self.ech is not None and "ech" not in suite.features
        ):
            return False
        return self.requires <= suite.features and not (self.excludes & suite.features)

    def roles_for(self, suite: Suite) -> tuple[str, ...]:
        """The browntls roles to run against `suite`.

        Against itself one run covers both: browntls is client and server,
        and both sides are checked.
        """
        return ("client",) if suite.implementation == "browntls" else self.roles


def _tls13(name: str, suite: str, group: str, key: str, **kw) -> Scenario:
    kw.setdefault("expect_group", group)
    return Scenario(
        name,
        key,
        tls="1.3",
        suite=suite,
        groups=(group,),
        expect_version="TLSv1_3",
        expect_suite=suite,
        **kw,
    )


def _tls12(name: str, suite: str, groups: tuple[str, ...], key: str, **kw) -> Scenario:
    kw.setdefault("expect_group", groups[0])
    return Scenario(
        name,
        key,
        tls="1.2",
        suite=suite,
        groups=groups,
        expect_version="TLSv1_2",
        expect_suite=suite,
        **kw,
    )


def _tls12_psk(name: str, suite: str, groups: tuple[str, ...], **kw) -> Scenario:
    """A TLS 1.2 PSK scenario: `groups` is empty for the `PSK` suites, which
    have no key exchange group."""
    kw.setdefault("requires", frozenset({"tls12-psk"}))
    return Scenario(
        name,
        "ecdsa-p256",
        tls="1.2",
        suite=suite,
        groups=groups,
        expect_version="TLSv1_2",
        expect_suite=suite,
        expect_group=groups[0] if groups else "none",
        tls12_psk=True,
        **kw,
    )


def _ech(name: str, ech: Ech, **kw) -> Scenario:
    # Split mode always has browntls servers: the peer can only be the client.
    kw.setdefault("roles", ("server",) if ech.topology == "split" else ROLES)
    return Scenario(
        name,
        "ecdsa-p256",
        tls="1.3",
        connections=ech.connections,
        ech=ech,
        expect_version="TLSv1_3",
        expect_handshake="FullWithHelloRetryRequest" if ech.hrr else "Full",
        **kw,
    )


QUIC_SUITE = "TLS13_AES_128_GCM_SHA256"


def _quic(name: str, quic: Quic, suite: str = QUIC_SUITE, **kw) -> Scenario:
    # Both sides are pinned to an AES-GCM suite: Go cannot restrict its
    # TLS 1.3 suites and has no public ChaCha20-Poly1305 for the packet
    # check.
    if quic.hrr:
        handshake = "FullWithHelloRetryRequest"
    else:
        handshake = "Full"
    return Scenario(
        name,
        "ecdsa-p256",
        tls="1.3",
        suite=suite,
        connections=quic.connections,
        quic=quic,
        expect_version="TLSv1_3",
        expect_suite=suite,
        expect_group="secp256r1" if quic.hrr else None,
        expect_handshake=handshake,
        **kw,
    )


SCENARIOS: tuple[Scenario, ...] = (
    # Both sides on their defaults, as most deployments are. browntls
    # enables TLS 1.3, its three AEAD suites and X25519MLKEM768 alone.
    Scenario(
        "defaults-pq",
        "ecdsa-p256",
        requires=frozenset({"mlkem"}),
        expect_version="TLSv1_3",
        expect_group="X25519MLKEM768",
    ),
    # A peer without post-quantum groups shares no group with the browntls
    # defaults: a browntls server finds none in common, a browntls client
    # receives the peer's alert.
    Scenario(
        "defaults-classical-refused",
        "ecdsa-p256",
        excludes=frozenset({"mlkem"}),
        refused_for=("NoKxGroupsInCommon", "HandshakeFailure", "InsufficientSecurity"),
    ),
    # With the opt-in COMPAT_KX_GROUPS order the browntls client also sends
    # an X25519 key share: no HelloRetryRequest for a peer without
    # post-quantum groups.
    Scenario(
        "compat-groups-classical",
        "ecdsa-p256",
        browntls_groups=COMPAT_GROUPS,
        excludes=frozenset({"mlkem"}),
        expect_version="TLSv1_3",
        expect_group="X25519",
    ),
    Scenario(
        "compat-groups-pq",
        "ecdsa-p256",
        browntls_groups=COMPAT_GROUPS,
        requires=frozenset({"mlkem"}),
        expect_version="TLSv1_3",
        expect_group="X25519MLKEM768",
    ),
    _tls13("tls13-aes128gcm-x25519", "TLS13_AES_128_GCM_SHA256", "X25519", "ecdsa-p256"),
    _tls13("tls13-aes256gcm-p384-rsa", "TLS13_AES_256_GCM_SHA384", "secp384r1", "rsa-2048"),
    _tls13(
        "tls13-chacha20-p256-ed25519",
        "TLS13_CHACHA20_POLY1305_SHA256",
        "secp256r1",
        "ed25519",
    ),
    _tls13(
        "tls13-x25519mlkem768",
        "TLS13_AES_128_GCM_SHA256",
        "X25519MLKEM768",
        "ecdsa-p256",
        requires=frozenset({"mlkem"}),
    ),
    *(
        _tls13(
            f"tls13-{group.lower()}",
            "TLS13_AES_128_GCM_SHA256",
            group,
            "ecdsa-p256",
            requires=frozenset({"mlkem", "openssl-35"}),
        )
        for group in ("secp256r1MLKEM768", "secp384r1MLKEM1024")
    ),
    *(
        _tls13(
            f"tls13-{group.lower()}",
            "TLS13_AES_128_GCM_SHA256",
            group,
            "ecdsa-p256",
            requires=frozenset({"openssl-35"}),
        )
        for group in PURE_MLKEM_GROUPS
    ),
    # In both roles, the client offers an X25519 share first while the
    # server accepts only the target hybrid group. OpenSSL's configured
    # group order predicts the first share for its client role.
    *(
        Scenario(
            f"tls13-{group.lower()}-hello-retry-request",
            "ecdsa-p256",
            tls="1.3",
            suite="TLS13_AES_128_GCM_SHA256",
            groups=(group,),
            client_groups=("X25519", group),
            requires=frozenset({"mlkem", "openssl-35"}),
            expect_version="TLSv1_3",
            expect_suite="TLS13_AES_128_GCM_SHA256",
            expect_group=group,
            expect_handshake="FullWithHelloRetryRequest",
        )
        for group in (
            "X25519MLKEM768",
            "secp256r1MLKEM768",
            "secp384r1MLKEM1024",
        )
    ),
    # The same forced retry onto each pure ML-KEM group.
    *(
        Scenario(
            f"tls13-{group.lower()}-hello-retry-request",
            "ecdsa-p256",
            tls="1.3",
            suite="TLS13_AES_128_GCM_SHA256",
            groups=(group,),
            client_groups=("X25519", group),
            requires=frozenset({"openssl-35"}),
            expect_version="TLSv1_3",
            expect_suite="TLS13_AES_128_GCM_SHA256",
            expect_group=group,
            expect_handshake="FullWithHelloRetryRequest",
        )
        for group in PURE_MLKEM_GROUPS
    ),
    # The browntls client's key shares (COMPAT_KX_GROUPS order) do not
    # include P-256.
    Scenario(
        "tls13-hello-retry-request",
        "ecdsa-p256",
        tls="1.3",
        groups=("secp256r1",),
        client_groups=COMPAT_GROUPS,
        server_only_groups=True,
        roles=("client",),
        expect_version="TLSv1_3",
        expect_group="secp256r1",
        expect_handshake="FullWithHelloRetryRequest",
    ),
    _tls13(
        "tls13-client-auth",
        "TLS13_AES_256_GCM_SHA384",
        "X25519",
        "ecdsa-p256",
        client_auth=True,
    ),
    _tls13(
        "tls13-resumption",
        "TLS13_AES_128_GCM_SHA256",
        "X25519",
        "ecdsa-p256",
        connections=2,
        roles=("client",),
    ),
    # The optional extensions, each peer's limit (RFC 8449) respected by
    # the other where the peer implements it.
    _tls13(
        "tls13-optional-extensions",
        "TLS13_AES_128_GCM_SHA256",
        "X25519",
        "ecdsa-p256",
        optional_extensions=True,
    ),
    # A browntls server's GREASE CertificateRequest (RFC 8701 §4.1): the
    # client ignores its unknown values and sends its certificate.
    _tls13(
        "tls13-optional-extensions-client-auth",
        "TLS13_AES_256_GCM_SHA384",
        "X25519",
        "ecdsa-p256",
        client_auth=True,
        optional_extensions=True,
    ),
    _tls13(
        "tls13-optional-extensions-resumption",
        "TLS13_AES_256_GCM_SHA384",
        "X25519",
        "ecdsa-p256",
        connections=2,
        roles=("client",),
        optional_extensions=True,
    ),
    *(
        Scenario(
            f"tls{tls.replace('.', '')}-rsl-asymmetric",
            "ecdsa-p256",
            tls=tls,
            suite=(
                "TLS13_AES_128_GCM_SHA256"
                if tls == "1.3"
                else "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
            ),
            # The Alpine GnuTLS has no post-quantum groups.
            browntls_groups=COMPAT_GROUPS,
            requires=frozenset({"rsl-gnutls"}),
            expect_version="TLSv1_3" if tls == "1.3" else "TLSv1_2",
            expect_suite=(
                "TLS13_AES_128_GCM_SHA256"
                if tls == "1.3"
                else "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
            ),
            expect_group="X25519",
            message="r" * 4096,
            browntls_record_size_limit=1024,
            peer_record_size_limit=512,
        )
        for tls in ("1.2", "1.3")
    ),
    _tls12(
        "tls12-ecdsa-aes128gcm",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        # OpenSSL requires the certificate's curve among the groups in
        # TLS 1.2 (RFC 8422 §5.1.1).
        ("X25519", "secp256r1"),
        "ecdsa-p256",
    ),
    _tls12(
        "tls12-rsa-chacha20",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        ("secp256r1",),
        "rsa-2048",
    ),
    _tls12(
        "tls12-rsa-aes256gcm-p384",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        ("secp384r1",),
        "rsa-2048",
    ),
    _tls12(
        "tls12-rsa-aes128cbc-sha256-etm",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        ("X25519",),
        "rsa-2048",
    ),
    _tls12(
        "tls12-ecdsa-aes256cbc-sha-etm",
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        ("secp256r1",),
        "ecdsa-p256",
    ),
    # A peer without Encrypt-then-MAC: refused by default, MAC-then-encrypt
    # when explicitly allowed.
    _tls12(
        "tls12-cbc-without-etm-refused",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        ("X25519",),
        "rsa-2048",
        etm="peer-disabled",
        requires=frozenset({"etm-toggle"}),
    ),
    _tls12(
        "tls12-cbc-without-etm-allowed",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        ("X25519",),
        "rsa-2048",
        etm="peer-disabled-allowed",
        requires=frozenset({"etm-toggle"}),
    ),
    _tls12(
        "tls12-client-auth",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        ("secp256r1",),
        "ecdsa-p256",
        client_auth=True,
    ),
    _tls12(
        "tls12-optional-extensions",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        ("X25519", "secp256r1"),
        "ecdsa-p256",
        optional_extensions=True,
    ),
    _tls12(
        "tls12-resumption",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        ("X25519",),
        "rsa-2048",
        connections=2,
        roles=("client",),
    ),
    # TLS 1.2 PSK suites (RFC 4279): ECDHE_PSK (RFC 5489) and PSK (RFC
    # 5487), the browntls server without a certificate; then through the
    # buffered and the unbuffered browntls-tokio streams.
    _tls12_psk(
        "tls12-psk-ecdhe-aes128cbc-sha256",
        "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256",
        ("X25519",),
    ),
    _tls12_psk("tls12-psk-ecdhe-aes256cbc-sha", "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA", ("secp256r1",)),
    _tls12_psk("tls12-psk-aes256gcm", "TLS_PSK_WITH_AES_256_GCM_SHA384", ()),
    _tls12_psk("tls12-psk-aes128cbc-sha256", "TLS_PSK_WITH_AES_128_CBC_SHA256", ()),
    _tls12_psk(
        "async-tls12-psk-ecdhe-aes256cbc-sha384",
        "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384",
        ("secp384r1",),
        async_io=True,
    ),
    _tls12_psk(
        "unbuffered-tls12-psk-aes128gcm",
        "TLS_PSK_WITH_AES_128_GCM_SHA256",
        (),
        unbuffered_io=True,
    ),
    # RFC 7905 (`PSK` and `ECDHE_PSK` with ChaCha20-Poly1305) and RFC 6655
    # (`PSK` with AES-CCM, 16- and 8-byte tags), against OpenSSL too.
    _tls12_psk("tls12-psk-chacha20", "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256", ()),
    _tls12_psk(
        "tls12-psk-ecdhe-chacha20",
        "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
        ("X25519",),
    ),
    *(
        _tls12_psk(f"tls12-psk-{short}", suite, ())
        for short, suite in (
            ("aes128ccm", "TLS_PSK_WITH_AES_128_CCM"),
            ("aes256ccm", "TLS_PSK_WITH_AES_256_CCM"),
            ("aes128ccm8", "TLS_PSK_WITH_AES_128_CCM_8"),
            ("aes256ccm8", "TLS_PSK_WITH_AES_256_CCM_8"),
        )
    ),
    # RFC 8442: no other implementation in the matrix has these suites.
    *(
        _tls12_psk(
            f"tls12-psk-rfc8442-{short}",
            suite,
            ("X25519",),
            requires=frozenset({"tls12-psk-rfc8442"}),
        )
        for short, suite in (
            ("aes128gcm", "TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256"),
            ("aes256gcm", "TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384"),
            ("aes128ccm", "TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256"),
            ("aes128ccm8", "TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256"),
        )
    ),
    # The asynchronous streams of browntls-tokio on a Tokio runtime: TLS 1.3
    # with client authentication, TLS 1.2, and TLS 1.3 resumption.
    _tls13(
        "async-tls13-client-auth",
        "TLS13_AES_128_GCM_SHA256",
        "X25519",
        "ecdsa-p256",
        client_auth=True,
        async_io=True,
    ),
    _tls12(
        "async-tls12",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        ("secp256r1",),
        "ecdsa-p256",
        async_io=True,
    ),
    _tls13(
        "async-tls13-resumption",
        "TLS13_CHACHA20_POLY1305_SHA256",
        "X25519",
        "ed25519",
        connections=2,
        roles=("client",),
        async_io=True,
    ),
    # The unbuffered streams of browntls-tokio as a TLS 1.3 server that
    # takes 0-RTT data: the peer client's second connection resumes and
    # sends its request as early data, which the server answers as 0.5-RTT
    # data, ahead of the client's Finished.
    _tls13(
        "unbuffered-tls13-early-data",
        "TLS13_AES_128_GCM_SHA256",
        "X25519",
        "ecdsa-p256",
        connections=2,
        roles=("server",),
        requires=frozenset({"early-data"}),
        unbuffered_io=True,
        early_data=True,
    ),
    # The same, with the server's stream split into halves: the read half
    # reads the early data, the write half sends the 0.5-RTT reply.
    _tls13(
        "unbuffered-split-tls13-early-data",
        "TLS13_AES_128_GCM_SHA256",
        "X25519",
        "ecdsa-p256",
        connections=2,
        roles=("server",),
        requires=frozenset({"early-data"}),
        unbuffered_io=True,
        early_data=True,
        split_io=True,
    ),
    # The server's transport buffers 32 KiB. It queues a half-RTT reply and
    # immediately refreshes keys while the low-level client withholds Finished.
    _tls13(
        "buffered-half-rtt-refresh",
        "TLS13_AES_128_GCM_SHA256",
        "X25519",
        "ecdsa-p256",
        roles=("client",),
        half_rtt_refresh="buffered",
    ),
    _tls13(
        "buffered-half-rtt-refresh-flush-control",
        "TLS13_AES_128_GCM_SHA256",
        "X25519",
        "ecdsa-p256",
        roles=("client",),
        half_rtt_refresh="flush-control",
    ),
    # Route a fresh unbuffered server before its handshake. With routing
    # inactive and extraction disabled it stays in userspace and completes
    # the handshake, whether or not 0.5-RTT output is configured.
    _tls13(
        "routed-unbuffered-half-rtt",
        "TLS13_AES_128_GCM_SHA256",
        "X25519",
        "ecdsa-p256",
        roles=("server",),
        routed_half_rtt=True,
    ),
    _tls13(
        "routed-unbuffered-half-rtt-disabled-control",
        "TLS13_AES_128_GCM_SHA256",
        "X25519",
        "ecdsa-p256",
        roles=("server",),
        routed_half_rtt=False,
    ),
    # A KeyUpdate that browntls sends after the handshake, through the
    # blocking, buffered Tokio and unbuffered Tokio streams. Two browntls
    # peers both send one.
    *(
        _tls13(
            f"{prefix}tls13-key-update",
            "TLS13_AES_128_GCM_SHA256",
            "X25519",
            "ecdsa-p256",
            key_update=True,
            async_io=prefix == "async-",
            unbuffered_io=prefix == "unbuffered-",
        )
        for prefix in ("", "async-", "unbuffered-")
    ),
    # RFC 6520 heartbeats over TLS 1.2 and 1.3, against GnuTLS and browntls.
    _tls12(
        "tls12-heartbeat",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        ("X25519", "secp256r1"),
        "ecdsa-p256",
        heartbeat=True,
        message=HEARTBEAT_COMMAND,
        requires=frozenset({"heartbeat-option"}),
    ),
    _tls13(
        "tls13-heartbeat",
        "TLS13_AES_128_GCM_SHA256",
        "X25519",
        "ecdsa-p256",
        heartbeat=True,
        message=HEARTBEAT_COMMAND,
        requires=frozenset({"heartbeat-option"}),
    ),
    # TLS 1.3 authentication with ML-DSA certificates
    # (draft-ietf-tls-mldsa-06): each parameter set with browntls as the
    # client, ML-DSA-65 in both roles, and mutual authentication.
    *(
        _tls13(
            f"tls13-{key}",
            "TLS13_AES_128_GCM_SHA256",
            "X25519",
            key,
            ml_dsa=True,
            roles=ROLES if key == "mldsa65" else ("client",),
            requires=frozenset({"mldsa"}),
        )
        for key in ("mldsa44", "mldsa65", "mldsa87")
    ),
    _tls13(
        "tls13-mldsa65-client-auth",
        "TLS13_AES_256_GCM_SHA384",
        "X25519",
        "mldsa65",
        client_auth=True,
        ml_dsa=True,
        requires=frozenset({"mldsa"}),
    ),
    # Encrypted Client Hello (RFC 9849). Shared mode: the peer is client or
    # server. Split mode: the servers are browntls, the client the peer.
    _ech("ech-shared", Ech("shared")),
    _ech("ech-shared-hello-retry-request", Ech("shared", hrr=True)),
    _ech("ech-shared-retry-configs", Ech("shared", client="stale", retry=True)),
    _ech("ech-shared-grease", Ech("shared", client="grease"), roles=("client",)),
    _ech("ech-split", Ech("split")),
    _ech("ech-split-hello-retry-request", Ech("split", hrr=True)),
    _ech("ech-split-retry-configs", Ech("split", client="stale", retry=True)),
    _ech(
        "ech-split-grease",
        Ech("split", client="grease"),
        requires=frozenset({"browntls-ech-client"}),
    ),
    _ech(
        "ech-split-random-config-id",
        Ech("split", random_config_id=True),
        requires=frozenset({"browntls-ech-client"}),
    ),
    # The client-facing server over the buffered and unbuffered Tokio
    # streams (`browntls::tokio::ech_split`): a relayed HelloRetryRequest, a
    # rejection completed locally before the retry is relayed, and a GREASE
    # connection completed locally.
    *(
        _ech(f"{prefix}-{name}", ech, **kw, **{io: True})
        for prefix, io in (("async", "async_io"), ("unbuffered", "unbuffered_io"))
        for name, ech, kw in (
            ("ech-split-hello-retry-request", Ech("split", hrr=True), {}),
            ("ech-split-retry-configs", Ech("split", client="stale", retry=True), {}),
            (
                "ech-split-grease",
                Ech("split", client="grease"),
                {"requires": frozenset({"browntls-ech-client"})},
            ),
        )
    ),
    # QUIC-TLS (RFC 9001) over the test transport: both suites with a
    # SHA-256 and a SHA-384 key schedule, a HelloRetryRequest, resumption,
    # 0-RTT through the server's 0-RTT check, the CRYPTO_ERROR of a failed
    # ALPN negotiation, and ECH over QUIC (accepted, with resumption,
    # rejected with retry configurations then retried, and GREASE, which
    # only browntls sends).
    _quic("quic-tls", Quic()),
    _quic("quic-tls-v2", Quic(v2=True)),
    _quic("quic-tls-v2-0rtt", Quic(v2=True, zero_rtt=True)),
    _quic("quic-tls-multipath", Quic(multipath=True)),
    _quic("quic-tls-v2-multipath", Quic(v2=True, multipath=True)),
    _quic("quic-tls-extended-key-update", Quic(extended_key_update=True, multipath=True)),
    _quic("quic-tls-aes256", Quic(), suite="TLS13_AES_256_GCM_SHA384"),
    _quic("quic-tls-hello-retry-request", Quic(hrr=True)),
    _quic("quic-tls-resumption", Quic(resumption=True)),
    _quic("quic-tls-0rtt", Quic(zero_rtt=True)),
    _quic("quic-tls-0rtt-refused", Quic(zero_rtt=True, refuse_zero_rtt=True)),
    _quic("quic-tls-alpn-mismatch", Quic(alpn_mismatch=True)),
    _quic("quic-tls-ech", Quic(ech="enable")),
    _quic("quic-tls-ech-resumption", Quic(ech="enable", resumption=True)),
    _quic("quic-tls-ech-retry-configs", Quic(ech="stale")),
    _quic("quic-tls-ech-grease", Quic(ech="grease"), roles=("client",)),
    # Split mode has browntls servers only: the peer can only be the client.
    _quic("quic-tls-ech-split", Quic(ech="enable", split=True), roles=("server",)),
    _quic(
        "quic-tls-ech-split-0rtt",
        Quic(ech="enable", split=True, zero_rtt=True),
        roles=("server",),
        requires=frozenset({"go-quic-client"}),
    ),
    _quic(
        "quic-tls-ech-split-retry-configs",
        Quic(ech="stale", split=True),
        roles=("server",),
    ),
    _quic(
        "quic-tls-ech-split-hello-retry-request",
        Quic(ech="enable", split=True, hrr=True),
        roles=("server",),
    ),
)


def scenarios_for(suite: Suite) -> list[Scenario]:
    return [s for s in SCENARIOS if s.applies_to(suite)]


# ------------------------------------------------------- command generation


# A record size limit well below the default, so that a peer implementing
# RFC 8449 has to fragment for it.
OPTIONAL_RECORD_SIZE_LIMIT = 512


def pki(key: str, name: str) -> str:
    return f"/pki/{key}/{name}"


def browntls_args(sc: Scenario, role: str) -> list[str]:
    """Arguments for the browntls side of `sc` acting as `role`."""
    if role == "server":
        if sc.routed_half_rtt is None:
            command = "server"
        elif sc.routed_half_rtt:
            command = "routed-half-rtt-server"
        else:
            command = "routed-half-rtt-control-server"
        args = [command, "--listen", f"0.0.0.0:{PORT}"]
        # A PSK server has no certificate (`with_tls12_psks_only`).
        if not sc.tls12_psk:
            args += ["--cert", pki(sc.key, "server.pem"), "--key", pki(sc.key, "server.key")]
        args += ["--accept", str(sc.connections)]
        if sc.client_auth:
            args += ["--client-ca", pki(sc.key, "ca.pem")]
    else:
        args = [
            "client",
            "--connect",
            f"{SERVER_ALIAS}:{PORT}",
            "--server-name",
            SERVER_ALIAS,
            "--ca",
            pki(sc.key, "ca.pem"),
            "--message",
            sc.message or MESSAGE,
            "--connections",
            str(sc.connections),
            "--wait",
            str(CONNECT_WAIT),
        ]
        if sc.client_auth:
            args += ["--cert", pki(sc.key, "client.pem"), "--key", pki(sc.key, "client.key")]
    if sc.tls:
        args += ["--tls", sc.tls]
    if sc.suite:
        args += ["--suite", sc.suite]
    groups = sc.groups or sc.browntls_groups
    if role == "client":
        groups = sc.client_groups or (
            sc.browntls_groups if sc.server_only_groups else groups
        )
    for group in groups:
        args += ["--group", group]
    if sc.etm == "peer-disabled-allowed":
        args.append("--allow-mac-then-encrypt")
    if sc.optional_extensions:
        args += ["--record-size-limit", str(OPTIONAL_RECORD_SIZE_LIMIT), "--grease"]
        if role == "client":
            args += ["--ticket-request", "1,1", "--padding", "1024"]
    if sc.browntls_record_size_limit is not None:
        args += ["--record-size-limit", str(sc.browntls_record_size_limit)]
    if sc.async_io:
        args.append("--async")
    if sc.unbuffered_io:
        args.append("--unbuffered")
    if sc.early_data and role == "server":
        args.append("--early-data")
    if sc.split_io and role == "server":
        args.append("--split")
    if sc.key_update:
        args.append("--key-update")
    if sc.heartbeat:
        args.append("--heartbeat")
    if sc.tls12_psk:
        args += ["--tls12-psk-file", TLS12_PSK_FILE, "--tls12-psk-identity", TLS12_PSK_IDENTITY]
    return args


def openssl_protocol_args(
    sc: Scenario, predict_client_share: bool = False
) -> list[str]:
    args: list[str] = []
    if sc.tls == "1.3":
        args.append("-tls1_3")
        if sc.suite:
            args += ["-ciphersuites", SUITE_NAMES[sc.suite][0]]
    elif sc.tls == "1.2":
        args.append("-tls1_2")
        if sc.suite:
            args += ["-cipher", SUITE_NAMES[sc.suite][0]]
    if predict_client_share and sc.client_groups:
        first, *rest = (GROUP_NAMES[g][0] for g in sc.client_groups)
        args += ["-groups", ":".join((f"*{first}", *rest))]
    elif sc.groups:
        args += ["-groups", ":".join(GROUP_NAMES[g][0] for g in sc.groups)]
    return args


def openssl_psk_args() -> list[str]:
    """The TLS 1.2 PSK (`-psk` takes hex) and its identity: the server
    warns about any other identity, the client sends it."""
    return ["-psk", TLS12_PSK_KEY.hex(), "-psk_identity", TLS12_PSK_IDENTITY]


def gnutls_priority(sc: Scenario) -> str:
    parts = ["NORMAL"]
    if sc.tls:
        parts += ["-VERS-ALL", f"+VERS-TLS{sc.tls}"]
    if sc.suite:
        parts += ["-CIPHER-ALL", "-MAC-ALL", "-KX-ALL", SUITE_NAMES[sc.suite][1]]
    if sc.groups:
        parts.append("-GROUP-ALL")
        for g in sc.groups:
            element = GROUP_NAMES[g][1]
            if element is None:
                raise ValueError(f"GnuTLS has no priority element for {g}")
            parts.append(element)
    if sc.etm != "default":
        parts.append("%NO_ETM")
    return ":".join(parts)


def peer_env(sc: Scenario, implementation: str) -> dict[str, str]:
    if implementation == "openssl" and sc.etm != "default":
        return {"OPENSSL_CONF": f"{SHARE}/no-etm.cnf"}
    return {}


def peer_server_command(sc: Scenario, implementation: str) -> list[str]:
    cert, key, ca = (pki(sc.key, n) for n in ("server.pem", "server.key", "ca.pem"))
    if implementation == "openssl":
        cmd = ["openssl", "s_server", "-accept", str(PORT), "-naccept", str(sc.connections)]
        cmd.append("-rev")
        if sc.tls12_psk:
            cmd += openssl_psk_args()
            cmd.append("-nocert")
        else:
            cmd += ["-cert", cert, "-key", key]
        cmd += openssl_protocol_args(sc)
        if sc.key_update:
            cmd.append("-msg")
        if sc.ml_dsa:
            cmd += ["-sigalgs", sc.key]
        if sc.client_auth:
            cmd += ["-Verify", "1", "-verify_return_error", "-CAfile", ca]
        return cmd
    if implementation == "gnutls":
        cmd = ["gnutls-serv", "--echo", "--port", str(PORT)]
        if sc.peer_record_size_limit is not None:
            cmd += ["--debug", "4"]
        cmd += ["--x509certfile", cert, "--x509keyfile", key]
        cmd += ["--priority", gnutls_priority(sc)]
        if sc.peer_record_size_limit is not None:
            cmd += ["--recordsize", str(sc.peer_record_size_limit)]
        if sc.client_auth:
            cmd += ["--require-client-cert", "--verify-client-cert", "--x509cafile", ca]
        if sc.heartbeat:
            cmd.append("--heartbeat")
        return cmd
    raise ValueError(implementation)


def peer_client_command(sc: Scenario, implementation: str) -> list[str]:
    """A shell command: the peer clients read the message from standard input."""
    cert, key, ca = (pki(sc.key, n) for n in ("client.pem", "client.key", "ca.pem"))
    line = shlex.quote(sc.message or MESSAGE)
    if implementation == "openssl":
        # `-quiet` implies `-ign_eof`: s_client keeps the connection open
        # until the browntls server closes it after replying.
        cmd = ["openssl", "s_client", "-connect", f"{SERVER_ALIAS}:{PORT}"]
        cmd += ["-servername", SERVER_ALIAS, "-verify_hostname", SERVER_ALIAS]
        cmd += ["-CAfile", ca, "-verify_return_error", "-quiet"]
        cmd += openssl_protocol_args(sc, predict_client_share=True)
        if sc.tls12_psk:
            cmd += openssl_psk_args()
        if sc.key_update:
            # With `-quiet`, the message log goes to standard output, where
            # the reply keeps its own line.
            cmd.append("-msg")
        if sc.ml_dsa:
            cmd += ["-sigalgs", sc.key]
        if sc.client_auth:
            cmd += ["-cert", cert, "-key", key]
        if sc.early_data:
            # The first connection saves the session; the second resumes it
            # and sends the request as early data, with nothing after the
            # handshake.
            first = shlex.join([*cmd, "-sess_out", "/tmp/session"])
            second = shlex.join(
                [*cmd, "-sess_in", "/tmp/session", "-early_data", "/tmp/early"]
            )
            script = (
                f"printf '%s\\n' {line} > /tmp/early"
                f" && printf '%s\\n' {line} | {first}"
                f" && {second} < /dev/null"
            )
        else:
            script = f"printf '%s\\n' {line} | {shlex.join(cmd)}"
    elif implementation == "gnutls":
        # gnutls-cli ends the session at end of input: keep standard input
        # open until the browntls server has replied and closed.
        cmd = ["gnutls-cli", "--port", str(PORT), "--x509cafile", ca]
        if sc.peer_record_size_limit is not None:
            cmd += ["--debug", "4"]
        cmd += ["--priority", gnutls_priority(sc)]
        if sc.peer_record_size_limit is not None:
            cmd += ["--recordsize", str(sc.peer_record_size_limit)]
        if sc.client_auth:
            cmd += ["--x509certfile", cert, "--x509keyfile", key]
        if sc.heartbeat:
            cmd.append("--heartbeat")
        cmd.append(SERVER_ALIAS)
        if sc.peer_record_size_limit is not None:
            # gnutls-cli can consume more bytes from stdin in one read than
            # a single gnutls_record_send call accepts at this peer limit.
            # Feed the line in small writes after the handshake starts.
            message = sc.message or MESSAGE
            chunk = max(1, (sc.peer_record_size_limit - 1) // 2)
            writes = "; ".join(
                f"printf '%s' {shlex.quote(message[at:at + chunk])}; sleep 0.15"
                for at in range(0, len(message), chunk)
            )
            script = f"{{ sleep 2; {writes}; printf '\\n'; sleep 4; }} | {shlex.join(cmd)}"
        else:
            script = f"{{ printf '%s\\n' {line}; sleep 4; }} | {shlex.join(cmd)}"
    else:
        raise ValueError(implementation)
    # Wait for the server: the peer clients do not retry connecting.
    return ["sh", "-c", script]


def expected_reply(server_impl: str, sc: Scenario) -> str:
    """What a client receives for this scenario's request."""
    message = sc.message or MESSAGE
    if server_impl == "gnutls":
        return GNUTLS_COMMAND_DONE if message == HEARTBEAT_COMMAND else message
    return message[::-1]


# `openssl -msg` lines of a TLS 1.3 KeyUpdate, each followed by its bytes:
# handshake type 24, length 1, then whether the sender asks for an update.
OPENSSL_KEY_UPDATE = "TLS 1.3, Handshake [length 0005], KeyUpdate"


def check_openssl_key_update(sc: Scenario, implementation: str, peer_role: str,
                             peer: Container) -> list[str]:
    """The KeyUpdate an OpenSSL peer logged: the one browntls sent, asking
    for an update, and as a server the answer that does not ask again."""
    if not sc.key_update or implementation != "openssl":
        return []
    lines = [line.strip() for line in peer.stdout.splitlines()]
    logged = {(line[:3], after) for line, after in zip(lines, lines[1:])
              if line.endswith(OPENSSL_KEY_UPDATE)}
    expected = {("<<<", "18 00 00 01 01")}
    if peer_role == "server":
        expected.add((">>>", "18 00 00 01 00"))
    return [f"OpenSSL {peer_role} logged no KeyUpdate {direction} {data}"
            for direction, data in sorted(expected - logged)]


def check_gnutls_record_size_limit(sc: Scenario, peer: Container) -> list[str]:
    if sc.peer_record_size_limit is None:
        return []
    log = peer.stdout + peer.stderr
    negotiated = f"record_size_limit {sc.browntls_record_size_limit} negotiated"
    if negotiated not in log:
        return [f"GnuTLS did not report negotiated record_size_limit: expected {negotiated!r}"]
    return []


# ------------------------------------------------------------------- docker


class DockerError(RuntimeError):
    pass


# Lines of a timed-out command's output kept in its error.
TIMEOUT_TAIL_LINES = 60


def output_tail(*streams: str | bytes | None, lines: int = TIMEOUT_TAIL_LINES) -> str:
    """The last `lines` lines of what a command wrote before it was stopped."""
    text = "".join(
        s.decode("utf-8", "replace") if isinstance(s, bytes) else s for s in streams if s
    )
    return "\n".join(text.rstrip().splitlines()[-lines:])


def docker(
    *args: str,
    timeout: float | None = 120,
    check: bool = True,
    stdin: str | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    try:
        proc = subprocess.run(
            ["docker", *args],
            input=stdin,
            stdin=None if stdin is not None else subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=None if env is None else {**os.environ, **env},
        )
    except subprocess.TimeoutExpired as e:
        # What the command wrote so far says where it stalled (for a build,
        # the step it was in and how long the earlier ones took).
        tail = output_tail(e.stdout, e.stderr)
        raise DockerError(
            f"docker {args[0]} timed out after {timeout}s"
            + (f"; its last output:\n{tail}" if tail else "")
        ) from e
    if check and proc.returncode != 0:
        raise DockerError(f"docker {shlex.join(args)} failed:\n{proc.stderr.strip()}")
    return proc


def qemu_env(arch: Arch) -> list[str]:
    return ["-e", f"QEMU_CPU={arch.qemu_cpu}"] if arch.qemu_cpu else []


def image_exists(tag: str) -> bool:
    return docker("image", "inspect", tag, check=False).returncode == 0


def build_peer_image(peer_image: str, *, build_context: tuple[str, Path] | None = None) -> None:
    dockerfile = E2E_DIR / "peer" / f"{peer_image}.Dockerfile"
    print(f"building {peer_image_tag(peer_image)} from {dockerfile.relative_to(REPO_ROOT)}",
          flush=True)
    started = time.monotonic()
    context_args = []
    if build_context is not None:
        name, path = build_context
        context_args = ["--build-context", f"{name}={path.resolve()}"]
    docker(
        "build",
        "--pull",
        *context_args,
        "-t",
        peer_image_tag(peer_image),
        "-f",
        str(dockerfile),
        str(E2E_DIR / "peer"),
        timeout=1800,
        # Plain progress lines name each step with its duration, which the
        # error of a timed-out build quotes.
        env={"BUILDKIT_PROGRESS": "plain"},
    )
    print(f"built {peer_image_tag(peer_image)} in {time.monotonic() - started:.0f}s", flush=True)


@dataclasses.dataclass
class Container:
    name: str
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""


class Run:
    """Docker resources of one run, all labelled with the run identifier."""

    def __init__(self, arch: Arch, suite: Suite, image: str) -> None:
        self.arch = arch
        self.suite = suite
        self.image = image
        self.peer = peer_image_tag(suite.peer_image)
        self.id = f"browntls-e2e-{os.getpid()}-{secrets.token_hex(4)}"
        self.network = self.id
        self.volume = f"{self.id}-pki"
        self.counter = 0

    def label(self) -> list[str]:
        return ["--label", f"{LABEL}={self.id}"]

    def __enter__(self) -> "Run":
        docker("network", "create", *self.label(), self.network)
        docker("volume", "create", *self.label(), self.volume)
        return self

    def __exit__(self, *exc: object) -> None:
        self.cleanup()

    def cleanup(self) -> None:
        names = docker(
            "ps", "-aq", "--filter", f"label={LABEL}={self.id}", check=False
        ).stdout.split()
        if names:
            docker("rm", "-f", *names, check=False)
        docker("network", "rm", self.network, check=False)
        docker("volume", "rm", "-f", self.volume, check=False)

    def generate_pki(self, server_name: str = SERVER_ALIAS) -> None:
        docker(
            "run",
            "--rm",
            *self.label(),
            "-v",
            f"{self.volume}:/pki",
            "--entrypoint",
            "sh",
            self.peer,
            "-c",
            # The TLS 1.2 PSK as octal escapes, which every `printf` takes.
            f"sh {SHARE}/gen-pki.sh /pki {shlex.quote(server_name)} && printf "
            + shlex.quote("".join(f"\\{b:03o}" for b in TLS12_PSK_KEY))
            + f" > {TLS12_PSK_FILE}",
            timeout=600,
        )

    def generate_ech_keys(self) -> None:
        """ECH keys for the public name: the servers' current key and a
        stale one no server holds (`browntls-e2e ech-keygen`)."""
        for which, config_id in ECH_KEYS.items():
            docker(
                "run",
                "--rm",
                *self.label(),
                "--user",
                "0:0",
                "-v",
                f"{self.volume}:/pki",
                "--platform",
                self.arch.platform,
                *qemu_env(self.arch),
                self.image,
                "ech-keygen",
                "--out",
                f"/pki/ech/{which}",
                "--public-name",
                ECH_PUBLIC_NAME,
                "--config-id",
                str(config_id),
                timeout=300,
            )

    def generate_half_rtt_refresh_psk(self) -> None:
        """Create a fresh 32-byte external PSK inside this run's volume."""
        docker(
            "run",
            "--rm",
            *self.label(),
            "-v",
            f"{self.volume}:/pki",
            "--entrypoint",
            "openssl",
            self.peer,
            "rand",
            "-out",
            "/pki/half-rtt-refresh-psk",
            "32",
            timeout=30,
        )

    def _common(self, name: str, browntls: bool) -> list[str]:
        args = ["--name", name, *self.label(), "--network", self.network]
        args += ["-v", f"{self.volume}:/pki:ro"]
        if browntls:
            args += ["--platform", self.arch.platform, *qemu_env(self.arch)]
        return args

    def next_name(self, what: str) -> str:
        self.counter += 1
        return f"{self.id}-{self.counter}-{what}"

    def start_server(
        self, image: str, cmd: Sequence[str], env: dict[str, str], alias: str = SERVER_ALIAS
    ) -> Container:
        browntls = image == self.image
        name = self.next_name("server" if alias == SERVER_ALIAS else alias)
        args = ["run", "-d", *self._common(name, browntls)]
        args += ["--network-alias", alias]
        for k, v in env.items():
            args += ["-e", f"{k}={v}"]
        if not browntls:
            args += ["--entrypoint", cmd[0]]
            cmd = cmd[1:]
        docker(*args, image, *cmd)
        return Container(name)

    def run_client(self, image: str, cmd: Sequence[str], env: dict[str, str]) -> Container:
        browntls = image == self.image
        name = self.next_name("client")
        args = ["run", *self._common(name, browntls)]
        for k, v in env.items():
            args += ["-e", f"{k}={v}"]
        if not browntls:
            args += ["--entrypoint", cmd[0]]
            cmd = cmd[1:]
        c = Container(name)
        try:
            proc = docker(*args, image, *cmd, timeout=SCENARIO_TIMEOUT, check=False)
            c.exit_code, c.stdout, c.stderr = proc.returncode, proc.stdout, proc.stderr
        except DockerError as e:
            c.stderr = str(e)
        docker("rm", "-f", name, check=False)
        return c

    def wait_for_log(self, c: Container, needle: str, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            logs = docker("logs", c.name, check=False)
            if needle in logs.stdout:
                return True
            state = docker("inspect", "-f", "{{.State.Running}}", c.name, check=False)
            if state.stdout.strip() == "false":
                return False
            time.sleep(0.2)
        return False

    def finish_server(self, c: Container, wait: float) -> Container:
        """Waits up to `wait` seconds for the server to exit, then stops it."""
        try:
            proc = docker("wait", c.name, timeout=wait, check=False)
            if proc.returncode == 0 and proc.stdout.strip():
                c.exit_code = int(proc.stdout.strip())
        except DockerError:
            docker("kill", c.name, check=False)
        logs = docker("logs", c.name, check=False)
        c.stdout, c.stderr = logs.stdout, logs.stderr
        docker("rm", "-f", c.name, check=False)
        return c


# ----------------------------------------------------------------- checking


def events(output: str) -> list[dict]:
    out = []
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


def check_browntls(sc: Scenario, role: str, c: Container, reply: str | None) -> list[str]:
    """Problems with the browntls side's output; empty when it passed."""
    evs = events(c.stdout)
    conns = [e for e in evs if e.get("event") == "connection" and e.get("role") == role]
    errors = [e.get("message", "") for e in evs if e.get("event") == "error"]
    if sc.refused:
        problems = []
        if conns:
            problems.append(f"browntls {role} completed a handshake that must be refused")
        if c.exit_code == 0:
            problems.append(f"browntls {role} exited successfully")
        if not any(r in m for m in errors for r in sc.refusal):
            problems.append(
                f"browntls {role} did not fail for the expected reason "
                f"({' or '.join(sc.refusal)}): {errors}"
            )
        return problems
    problems = [f"browntls {role} error: {m}" for m in errors]
    if c.exit_code != 0:
        problems.append(f"browntls {role} exit status {c.exit_code}")
    if len(conns) != sc.connections:
        problems.append(f"browntls {role}: {len(conns)} connections, expected {sc.connections}")
    for e in conns:
        first = e.get("index") == 0
        want = {
            "version": sc.expect_version,
            "suite": sc.expect_suite,
            "handshake": sc.expect_handshake if first else "Resumed",
        }
        # A resumed TLS 1.2 handshake has no key exchange.
        if first or sc.tls != "1.2":
            want["group"] = sc.expect_group
        for k, v in want.items():
            if v is not None and e.get(k) != v:
                problems.append(f"browntls {role} #{e.get('index')}: {k}={e.get(k)!r}, expected {v!r}")
        if sc.browntls_record_size_limit is not None and e.get(
            "record_size_limit_configured"
        ) != str(sc.browntls_record_size_limit):
            problems.append(
                f"browntls {role} did not report its configured record size limit "
                f"{sc.browntls_record_size_limit}"
            )
        if sc.tls12_psk:
            # The key authenticates both sides; no certificate is sent.
            if e.get("external_psk_identity") != TLS12_PSK_IDENTITY:
                problems.append(
                    f"browntls {role} #{e.get('index')} did not use the TLS 1.2 PSK: "
                    f"{e.get('external_psk_identity')!r}"
                )
            if e.get("peer_certificates", 0) != 0:
                problems.append(f"browntls {role} saw a certificate in a PSK handshake")
        elif role == "client" and e.get("peer_certificates", 0) < 1:
            problems.append("browntls client saw no server certificate")
        if role == "server" and sc.client_auth and e.get("peer_certificates", 0) < 1:
            problems.append("browntls server saw no client certificate")
        if role == "client" and reply is not None and e.get("received") != reply:
            problems.append(f"browntls client received {e.get('received')!r}, expected {reply!r}")
        if role == "server" and e.get("received") != (sc.message or MESSAGE):
            problems.append(f"browntls server received {e.get('received')!r}")
        if sc.async_io and e.get("io") != "async":
            problems.append(f"browntls {role} #{e.get('index')} did not use the asynchronous streams")
        if sc.unbuffered_io and e.get("io") != "tokio-unbuffered":
            problems.append(f"browntls {role} #{e.get('index')} did not use the unbuffered streams")
        if sc.split_io and role == "server" and e.get("split") is not True:
            problems.append(f"browntls server #{e.get('index')} did not split its stream")
        if sc.key_update and e.get("key_update") is not True:
            problems.append(f"browntls {role} #{e.get('index')} sent no KeyUpdate")
        if sc.early_data and role == "server":
            # The resumed connection's request came as early data and was
            # answered before the handshake completed.
            early = not first
            for k in ("early_data", "half_rtt"):
                if e.get(k) is not early:
                    problems.append(
                        f"browntls server #{e.get('index')}: {k}={e.get(k)!r}, expected {early!r}"
                    )
        if sc.routed_half_rtt is not None and role == "server":
            want_route = {
                "io": "routed-unbuffered",
                "place": "Userspace",
                "routing_active": False,
                "secret_extraction": False,
                "send_half_rtt_data": sc.routed_half_rtt,
                "handshake_complete": True,
                "sent": (sc.message or MESSAGE)[::-1],
            }
            for key, value in want_route.items():
                if e.get(key) != value:
                    problems.append(
                        f"browntls server #{e.get('index')}: {key}={e.get(key)!r}, "
                        f"expected {value!r}"
                    )
    return problems


def check_heartbeat(sc: Scenario, role: str, c: Container, peer_negotiates: bool) -> list[str]:
    """Problems with the heartbeat outcome of the browntls side.

    Against a peer that negotiates RFC 6520 the peer allows requests and
    answered ours; against one that does not, nothing was negotiated.
    """
    if not sc.heartbeat or sc.refused:
        return []
    want_mode = "peer_allowed_to_send" if peer_negotiates else "none"
    problems = []
    for e in events(c.stdout):
        if e.get("event") != "connection" or e.get("role") != role:
            continue
        if e.get("heartbeat_peer_mode") != want_mode:
            problems.append(
                f"browntls {role} #{e.get('index')}: heartbeat_peer_mode="
                f"{e.get('heartbeat_peer_mode')!r}, expected {want_mode!r}"
            )
        if e.get("heartbeat_answered") is not peer_negotiates:
            problems.append(
                f"browntls {role} #{e.get('index')}: heartbeat_answered="
                f"{e.get('heartbeat_answered')!r}, expected {peer_negotiates!r}"
            )
    return problems


def summarize(c: Container, role: str) -> str:
    conns = [e for e in events(c.stdout) if e.get("event") == "connection" and e.get("role") == role]
    if not conns:
        return "-"
    return ", ".join(
        f"{e.get('version')} {e.get('suite')} {e.get('group')} {e.get('handshake')}" for e in conns
    )


@dataclasses.dataclass
class Result:
    scenario: str
    role: str
    passed: bool
    seconds: float
    negotiated: str
    problems: list[str]


def run_scenario(run: Run, sc: Scenario, role: str, artifacts: Path | None) -> Result:
    """Runs `sc` with browntls in `role` against the suite's peer."""
    if sc.half_rtt_refresh is not None:
        return run_half_rtt_refresh(run, sc, role, artifacts)
    impl = run.suite.implementation
    start = time.monotonic()
    env = peer_env(sc, impl)
    problems: list[str] = []

    if sc.quic is not None:
        problems, containers = run_quic_scenario(run, sc, role)
        negotiated = summarize_quic(containers, role)
    elif sc.ech is not None:
        problems, containers = run_ech_scenario(run, sc, role)
        negotiated = summarize_ech(containers)
    elif role == "client":
        if impl == "browntls":
            server = run.start_server(run.image, browntls_args(sc, "server"), {})
            server_impl = "browntls"
        else:
            server = run.start_server(run.peer, peer_server_command(sc, impl), env)
            server_impl = impl
        client = run.run_client(run.image, browntls_args(sc, "client"), {})
        # gnutls-serv keeps running; the other servers exit after the
        # expected number of connections.
        server = run.finish_server(server, wait=1 if impl == "gnutls" else 20)
        problems += check_browntls(sc, "client", client, expected_reply(server_impl, sc))
        problems += check_heartbeat(sc, "client", client, "heartbeat" in run.suite.features)
        if impl == "gnutls":
            problems += check_gnutls_record_size_limit(sc, server)
        problems += check_openssl_key_update(sc, impl, "server", server)
        if impl == "browntls":
            problems += check_browntls(sc, "server", server, None)
            problems += check_heartbeat(sc, "server", server, True)
        negotiated = summarize(client, "client")
    else:
        server = run.start_server(run.image, browntls_args(sc, "server"), {})
        if not run.wait_for_log(server, '"event":"listening"', CONNECT_WAIT):
            problems.append("browntls server did not start listening")
            client = Container("-")
        else:
            client = run.run_client(run.peer, peer_client_command(sc, impl), env)
        server = run.finish_server(server, wait=20)
        problems += check_browntls(sc, "server", server, None)
        problems += check_heartbeat(sc, "server", server, "heartbeat" in run.suite.features)
        if impl == "gnutls":
            problems += check_gnutls_record_size_limit(sc, client)
        problems += check_openssl_key_update(sc, impl, "client", client)
        reply = expected_reply("browntls", sc)
        replies = sum(line.strip() == reply for line in client.stdout.splitlines())
        if sc.refused:
            if replies:
                problems.append(f"{impl} client received data although the handshake must fail")
        else:
            if not replies:
                problems.append(f"{impl} client did not print the reply {reply!r}")
            elif sc.early_data and replies < sc.connections:
                # The early request has its own reply too.
                problems.append(
                    f"{impl} client printed the reply {replies} times, "
                    f"expected {sc.connections}"
                )
            if client.exit_code != 0:
                problems.append(f"{impl} client exit status {client.exit_code}")
        negotiated = summarize(server, "server")
    if sc.ech is None and sc.quic is None:
        containers = {"server": server, "client": client}

    seconds = time.monotonic() - start
    if artifacts is not None:
        d = artifacts / f"{sc.name}--browntls-{role}"
        d.mkdir(parents=True, exist_ok=True)
        for who, c in containers.items():
            (d / f"{who}.stdout").write_text(c.stdout)
            (d / f"{who}.stderr").write_text(c.stderr)
        (d / "problems.txt").write_text("\n".join(problems) + ("\n" if problems else ""))
    return Result(sc.name, role, not problems, seconds, negotiated, problems)


def run_half_rtt_refresh(
    run: Run, sc: Scenario, role: str, artifacts: Path | None
) -> Result:
    """Runs the client and server peers in separate browntls containers."""
    start = time.monotonic()
    mode = sc.half_rtt_refresh
    server = run.start_server(
        run.image,
        ["half-rtt-refresh-server", f"0.0.0.0:{PORT}", "/pki/half-rtt-refresh-psk", mode],
        {},
    )
    problems: list[str] = []
    if not run.wait_for_log(server, '"event":"listening"', CONNECT_WAIT):
        problems.append("half-RTT refresh server did not start listening")
        client = Container("-")
    else:
        client = run.run_client(
            run.image,
            ["half-rtt-refresh-client", f"{SERVER_ALIAS}:{PORT}",
             "/pki/half-rtt-refresh-psk", mode],
            {},
        )
    server = run.finish_server(server, wait=SCENARIO_TIMEOUT)
    client_events = events(client.stdout)
    server_events = events(server.stdout)
    errors = [e.get("message", "") for e in client_events + server_events
              if e.get("event") == "error"]
    problems.extend(f"half-RTT refresh peer error: {message}" for message in errors)
    client_names = [e.get("event") for e in client_events]
    server_names = [e.get("event") for e in server_events]
    expected_client = [
        "half_rtt_reply_before_finished",
        "client_finished_sent",
        "post_handshake_reply_verified",
    ]
    if not _ordered(client_names, expected_client):
        problems.append("client did not verify half-RTT data before Finished and protected reply")
    expected_server = [
        "early_request_read",
        "half_rtt_reply_queued",
        "refresh_complete_after_finished",
        "post_handshake_reply_sent",
    ]
    if mode == "flush-control":
        expected_server.insert(2, "control_reply_flushed")
    if not _ordered(server_names, expected_server):
        problems.append("server did not complete the early-data and refresh phases in order")
    for who, container in (("client", client), ("server", server)):
        if container.exit_code != 0:
            problems.append(f"half-RTT refresh {who} exit status {container.exit_code}")
    if mode not in {"buffered", "flush-control"}:
        problems.append("unknown half-RTT refresh flush mode")
    containers = {"server": server, "client": client}
    if artifacts is not None:
        directory = artifacts / f"{sc.name}--browntls-{role}"
        directory.mkdir(parents=True, exist_ok=True)
        for who, container in containers.items():
            (directory / f"{who}.stdout").write_text(container.stdout)
            (directory / f"{who}.stderr").write_text(container.stderr)
        (directory / "problems.txt").write_text("\n".join(problems) + ("\n" if problems else ""))
    return Result(sc.name, role, not problems, time.monotonic() - start,
                  "TLS 1.3 external PSK; half-RTT and post-handshake data", problems)


def _ordered(actual: list[str | None], expected: list[str]) -> bool:
    """Whether all expected event names occur in order."""
    position = 0
    for event in actual:
        if event == expected[position]:
            position += 1
            if position == len(expected):
                return True
    return False



# ------------------------------------------------------ encrypted client hello


def ech_file(which: str, name: str) -> str:
    return f"/pki/ech/{which}/{name}"


def ech_terminating_server_args(sc: Scenario, accept: int, backend: bool) -> list[str]:
    """A browntls server that terminates ECH connections: shared mode (with
    the keys, and the public name's certificate for rejections) or the
    back-end server of split mode."""
    ech = sc.ech
    assert ech is not None
    args = ["server", "--listen", f"0.0.0.0:{PORT}", "--accept", str(accept), "--tls", "1.3"]
    args += ["--cert", pki(sc.key, "server.pem"), "--key", pki(sc.key, "server.key")]
    if backend:
        args.append("--ech-backend")
    else:
        args += [
            "--sni-cert",
            f"{ECH_PUBLIC_NAME},{pki(sc.key, 'public.pem')},{pki(sc.key, 'public.key')}",
            "--ech-config",
            ech_file("current", "ech-config"),
            "--ech-key",
            ech_file("current", "ech-key"),
        ]
        if ech.random_config_id:
            args += ["--ech-trial-decryption", "--ech-public-name-check"]
    if ech.hrr:
        args += ["--group", "secp256r1"]
    return args


def ech_client_facing_args(sc: Scenario) -> list[str]:
    """The browntls client-facing server of split mode: the public name's
    certificate for the connections it completes itself."""
    ech = sc.ech
    assert ech is not None
    args = ["client-facing", "--listen", f"0.0.0.0:{PORT}", "--accept", str(ech.connections)]
    args += ["--cert", pki(sc.key, "public.pem"), "--key", pki(sc.key, "public.key")]
    args += ["--ech-config", ech_file("current", "ech-config")]
    args += ["--ech-key", ech_file("current", "ech-key")]
    args += ["--backend", f"{SERVER_ALIAS}={BACKEND_ALIAS}:{PORT}", "--tls", "1.3"]
    args += ["--wait", str(CONNECT_WAIT)]
    if ech.random_config_id:
        args += ["--ech-trial-decryption", "--ech-public-name-check"]
    if sc.async_io:
        args.append("--async")
    if sc.unbuffered_io:
        args.append("--unbuffered")
    return args


def ech_client_list(ech: Ech) -> str:
    return ech_file("stale" if ech.client == "stale" else "current", "ech-config-list")


def ech_browntls_client_args(sc: Scenario) -> list[str]:
    ech = sc.ech
    assert ech is not None
    args = ["client", "--connect", f"{SERVER_ALIAS}:{PORT}", "--server-name", ech.server_name]
    args += ["--ca", pki(sc.key, "ca.pem"), "--message", MESSAGE, "--tls", "1.3"]
    args += ["--wait", str(CONNECT_WAIT)]
    if ech.client == "grease":
        args.append("--ech-grease")
    else:
        args += ["--ech-config-list", ech_client_list(ech)]
    if ech.retry:
        args.append("--ech-retry")
    if ech.random_config_id:
        args.append("--ech-random-config-id")
    if ech.hrr:
        # A P-256 server answers the X25519MLKEM768 share with a retry.
        args += ["--group", "X25519MLKEM768", "--group", "secp256r1"]
    return args


def ech_go_server_command(sc: Scenario) -> list[str]:
    ech = sc.ech
    assert ech is not None
    cmd = ["go-peer", "server", "-listen", f":{PORT}", "-accept", str(ech.connections)]
    for who in ("server", "public"):
        cmd += ["-cert", pki(sc.key, f"{who}.pem"), "-key", pki(sc.key, f"{who}.key")]
    cmd += ["-ech-config", ech_file("current", "ech-config")]
    cmd += ["-ech-key", ech_file("current", "ech-key")]
    if ech.hrr:
        cmd.append("-p256-only")
    return cmd


def ech_go_client_command(sc: Scenario) -> list[str]:
    ech = sc.ech
    assert ech is not None
    cmd = ["go-peer", "client", "-connect", f"{SERVER_ALIAS}:{PORT}"]
    cmd += ["-server-name", ech.server_name, "-ca", pki(sc.key, "ca.pem")]
    cmd += ["-ech-config-list", ech_client_list(ech), "-message", MESSAGE]
    cmd += ["-wait", str(CONNECT_WAIT)]
    if ech.retry:
        cmd.append("-retry")
    return cmd


def check_ech_client(sc: Scenario, impl: str, c: Container) -> list[str]:
    """The client's view: the ECH outcome, the handshake kind, the reply,
    and one rejection before a retry."""
    ech = sc.ech
    assert ech is not None
    evs = events(c.stdout)
    problems = [f"{impl} client error: {e.get('message')}" for e in evs if e.get("event") == "error"]
    if c.exit_code != 0:
        problems.append(f"{impl} client exit status {c.exit_code}")
    rejected = [e for e in evs if e.get("event") == "ech-rejected"]
    if len(rejected) != (1 if ech.retry else 0):
        problems.append(f"{impl} client: {len(rejected)} ECH rejections")
    if ech.retry and rejected and not rejected[0].get("retry_configs"):
        problems.append(f"{impl} client: the rejection carried no retry configurations")
    conns = [e for e in evs if e.get("event") == "connection" and e.get("role") == "client"]
    if len(conns) != 1:
        problems.append(f"{impl} client: {len(conns)} connections, expected 1")
    for e in conns:
        if impl == "go":
            if e.get("ech_accepted") is not True:
                problems.append("go client: ECH not accepted")
        else:
            want = "Grease" if ech.client == "grease" else "Accepted"
            if e.get("ech") != want:
                problems.append(f"browntls client: ech={e.get('ech')!r}, expected {want!r}")
        for k, v in (("version", sc.expect_version), ("handshake", sc.expect_handshake)):
            if v is not None and e.get(k) != v:
                problems.append(f"{impl} client: {k}={e.get(k)!r}, expected {v!r}")
        if e.get("received") != MESSAGE[::-1]:
            problems.append(f"{impl} client received {e.get('received')!r}")
    return problems


def check_ech_server(
    sc: Scenario, impl: str, what: str, c: Container, accepted: int, refused: int, rejected: int
) -> list[str]:
    """A terminating server's view: `accepted` connections with the inner
    server name and ECH confirmed, `rejected` completed with the outer
    hello (GREASE), and `refused` ended by the client's `ech_required`."""
    evs = events(c.stdout)
    problems = [f"{what} error: {e.get('message')}" for e in evs if e.get("event") == "error"]
    if c.exit_code != 0:
        problems.append(f"{what} exit status {c.exit_code}")
    required = [e for e in evs if e.get("event") == "ech-required"]
    if len(required) != refused:
        problems.append(f"{what}: {len(required)} ech_required alerts, expected {refused}")
    conns = [e for e in evs if e.get("event") == "connection" and e.get("role") == "server"]
    if len(conns) != accepted + rejected:
        problems.append(f"{what}: {len(conns)} connections, expected {accepted + rejected}")
    for e in conns:
        ok = e.get("ech_accepted") if impl == "go" else e.get("ech") == "Accepted"
        if bool(ok) != (accepted > 0):
            problems.append(f"{what}: ECH status {e.get('ech', e.get('ech_accepted'))!r}")
        if e.get("received") != MESSAGE:
            problems.append(f"{what} received {e.get('received')!r}")
        if accepted and e.get("server_name") != SERVER_ALIAS:
            problems.append(f"{what} saw server name {e.get('server_name')!r}")
        if accepted and sc.expect_handshake and e.get("handshake") != sc.expect_handshake:
            problems.append(f"{what}: handshake={e.get('handshake')!r}")
    return problems


def check_client_facing(sc: Scenario, c: Container) -> list[str]:
    """The client-facing server's decisions: a rejected first attempt is
    completed locally, an accepted offer forwarded for the inner name."""
    ech = sc.ech
    assert ech is not None
    refused = 1 if ech.retry else 0
    expected = []
    if ech.retry or ech.client == "grease":
        expected.append(("Local", "Rejected"))
    if ech.client != "grease":
        expected.append(("Forward", "Accepted"))
    evs = events(c.stdout)
    decisions = [(e.get("decision"), e.get("ech")) for e in evs if e.get("event") == "client-facing"]
    # The connections it completes itself, if any; otherwise just errors.
    if ech.client == "grease":
        problems = check_ech_server(sc, "browntls", "client-facing server", c, 0, 0, 1)
    else:
        problems = check_ech_server(sc, "browntls", "client-facing server", c, 0, refused, 0)
    if decisions != expected:
        problems.append(f"client-facing decisions {decisions}, expected {expected}")
    for e in evs:
        if e.get("event") == "client-facing" and e.get("decision") == "Forward":
            if e.get("server_name") != SERVER_ALIAS:
                problems.append(f"client-facing forwarded {e.get('server_name')!r}")
    # Over Tokio every decision, completion, refusal and relay names its
    # streams, and each forwarded connection ends with a `relayed` event:
    # bytes both ways, or a peer that reset the connection at its end.
    io = "async" if sc.async_io else "tokio-unbuffered" if sc.unbuffered_io else None
    if io is not None:
        kinds = ("client-facing", "connection", "ech-required", "relayed")
        for e in evs:
            if e.get("event") in kinds and e.get("io") != io:
                problems.append(f"client-facing {e.get('event')} event without io={io!r}")
        relayed = [e for e in evs if e.get("event") == "relayed"]
        if len(relayed) != ech.forwarded:
            problems.append(f"{len(relayed)} relayed connections, expected {ech.forwarded}")
        for e in relayed:
            if e.get("reset") is not True and not (e.get("to_backend") and e.get("to_client")):
                problems.append(f"relayed {e.get('to_backend')!r} up, {e.get('to_client')!r} down")
    return problems


def run_ech_scenario(run: Run, sc: Scenario, role: str) -> tuple[list[str], dict[str, Container]]:
    """Runs ECH scenario `sc`; `role` is the browntls side facing the peer
    (against itself, browntls plays every part)."""
    ech = sc.ech
    assert ech is not None
    impl = run.suite.implementation
    problems: list[str] = []
    containers: dict[str, Container] = {}
    browntls_client = impl == "browntls" or role == "client"
    refused = 1 if ech.retry else 0

    if ech.topology == "split":
        backend = None
        if ech.forwarded:
            backend = run.start_server(
                run.image,
                ech_terminating_server_args(sc, ech.forwarded, backend=True),
                {},
                alias=BACKEND_ALIAS,
            )
        front = run.start_server(run.image, ech_client_facing_args(sc), {})
        servers = [("client-facing", front)] + ([("backend", backend)] if backend else [])
    elif browntls_client and impl == "go":
        servers = [("server", run.start_server(run.peer, ech_go_server_command(sc), {}))]
    else:
        args = ech_terminating_server_args(sc, ech.connections, backend=False)
        servers = [("server", run.start_server(run.image, args, {}))]
    for what, c in servers:
        if not run.wait_for_log(c, '"event":"listening"', CONNECT_WAIT):
            problems.append(f"{what} did not start listening")

    if browntls_client:
        client = run.run_client(run.image, ech_browntls_client_args(sc), {})
        problems += check_ech_client(sc, "browntls", client)
    else:
        client = run.run_client(run.peer, ech_go_client_command(sc), {})
        problems += check_ech_client(sc, impl, client)
    containers["client"] = client

    for what, c in servers:
        c = run.finish_server(c, wait=20)
        containers[what] = c
        if what == "client-facing":
            problems += check_client_facing(sc, c)
        elif what == "backend":
            problems += check_ech_server(sc, "browntls", "back-end server", c, ech.forwarded, 0, 0)
        else:
            server_impl = "go" if (browntls_client and impl == "go") else "browntls"
            grease = ech.client == "grease"
            problems += check_ech_server(
                sc,
                server_impl,
                f"{server_impl} server",
                c,
                0 if grease else 1,
                refused,
                1 if grease else 0,
            )
    return problems, containers


def summarize_ech(containers: dict[str, Container]) -> str:
    client = containers.get("client")
    if client is None:
        return "-"
    conns = [e for e in events(client.stdout) if e.get("event") == "connection"]
    if not conns:
        return "-"
    e = conns[-1]
    ech = e.get("ech", "Accepted" if e.get("ech_accepted") else "not accepted")
    return f"{e.get('version')} {e.get('handshake')} ECH {ech}"


# ---------------------------------------------------------------- QUIC-TLS

# What both QUIC-TLS peers send and expect (crates/browntls-e2e/src/
# quic_wire.rs, tests/e2e/peer/go/quic.go): the ALPN protocol, a protocol no
# server offers, and the fixed transport parameters of each side.
QUIC_ALPN = "e2e-quic"
QUIC_OTHER_ALPN = "e2e-other"
QUIC_CLIENT_PARAMS = b"browntls-e2e client transport parameters".hex()
QUIC_SERVER_PARAMS = b"browntls-e2e server transport parameters".hex()
# Test connection IDs followed by Version Information (RFC 9368 §3).
QUIC_V2_CLIENT_PARAMS = "0f0101" + "11086b3343cf6b3343cf"
QUIC_V2_SERVER_PARAMS = "000103" + "0f0102" + "11086b3343cf6b3343cf"
# CRYPTO_ERROR 0x0100 + alert (RFC 9001 §4.8).
QUIC_ECH_REQUIRED = "0x0179"
QUIC_NO_APPLICATION_PROTOCOL = "0x0178"
# The levels CRYPTO data reaches each side at: the server's tickets come at
# 1-RTT, nothing else does.
QUIC_LEVELS = {"client": "Initial,Handshake,OneRtt", "server": "Initial,Handshake"}
QUIC_EKU_GENERATIONS = 3


def quic_server_command(sc: Scenario, impl: str) -> list[str]:
    """The QUIC-TLS server of `sc`: browntls or the Go peer."""
    q = sc.quic
    assert q is not None
    certs = [("server.pem", "server.key")]
    if q.ech:
        certs.append(("public.pem", "public.key"))
    if impl == "browntls":
        cmd = ["quic-server", "--listen", f"0.0.0.0:{PORT}", "--accept", str(q.accept)]
        cmd += ["--cert", pki(sc.key, "server.pem"), "--key", pki(sc.key, "server.key")]
        cmd += ["--alpn", QUIC_ALPN, "--tls", "1.3", "--suite", sc.suite or QUIC_SUITE]
        if q.ech:
            public = f"{pki(sc.key, 'public.pem')},{pki(sc.key, 'public.key')}"
            cmd += ["--sni-cert", f"{ECH_PUBLIC_NAME},{public}"]
            cmd += ["--ech-config", ech_file("current", "ech-config")]
            cmd += ["--ech-key", ech_file("current", "ech-key")]
        if q.v2:
            cmd.append("--quic-v2")
        if q.multipath:
            cmd.append("--quic-multipath")
        if q.zero_rtt:
            cmd.append("--early-data")
        if q.refuse_zero_rtt:
            cmd.append("--refuse-early-data")
        if q.extended_key_update:
            cmd.append("--extended-key-update")
        if q.hrr:
            cmd += ["--group", "secp256r1"]
        return cmd
    cmd = ["go-peer", "quic-server", "-listen", f":{PORT}", "-accept", str(q.accept)]
    for cert, key in certs:
        cmd += ["-cert", pki(sc.key, cert), "-key", pki(sc.key, key)]
    cmd += ["-alpn", QUIC_ALPN]
    if q.ech:
        cmd += ["-ech-config", ech_file("current", "ech-config")]
        cmd += ["-ech-key", ech_file("current", "ech-key")]
    if q.v2:
        cmd.append("-quic-v2")
    if q.multipath:
        cmd.append("-quic-multipath")
    if q.zero_rtt:
        cmd.append("-early-data")
    if q.refuse_zero_rtt:
        cmd.append("-refuse-early-data")
    if q.hrr:
        cmd.append("-p256-only")
    return cmd


def quic_split_commands(sc: Scenario) -> tuple[list[str], list[str]]:
    """The browntls back-end and client-facing servers of a split-mode
    QUIC-TLS scenario."""
    q = sc.quic
    assert q is not None
    common = ["--alpn", QUIC_ALPN, "--tls", "1.3", "--suite", sc.suite or QUIC_SUITE]
    backend = ["quic-server", "--listen", f"0.0.0.0:{PORT}", "--accept", str(q.connections)]
    backend += ["--cert", pki(sc.key, "server.pem"), "--key", pki(sc.key, "server.key")]
    backend += [*common, "--ech-backend"]
    if q.zero_rtt:
        backend.append("--early-data")
    if q.hrr:
        backend += ["--group", "secp256r1"]
    front = ["quic-client-facing", "--listen", f"0.0.0.0:{PORT}", "--accept", str(q.accept)]
    front += ["--cert", pki(sc.key, "public.pem"), "--key", pki(sc.key, "public.key")]
    front += [*common, "--ech-config", ech_file("current", "ech-config")]
    front += ["--ech-key", ech_file("current", "ech-key")]
    front += ["--backend", f"{SERVER_ALIAS}={BACKEND_ALIAS}:{PORT}", "--wait", str(CONNECT_WAIT)]
    return backend, front


def check_quic_front(sc: Scenario, front: Container) -> list[str]:
    """The decisions of a split-mode client-facing server: a stale offer
    completed locally (and refused by the client), every other connection
    forwarded for the inner name and relayed both ways."""
    q = sc.quic
    assert q is not None
    evs = events(front.stdout)
    problems = [f"client-facing error: {e.get('message')}" for e in evs if e.get("event") == "error"]
    if front.exit_code != 0:
        problems.append(f"client-facing exit status {front.exit_code}")
    expected = [("Local", "Rejected")] if q.ech == "stale" else []
    expected += [("Forward", "Accepted")] * q.connections
    decisions = [
        (e.get("index"), e.get("decision"), e.get("ech"))
        for e in evs if e.get("event") == "client-facing"
    ]
    expected_decisions = [(i, *decision) for i, decision in enumerate(expected)]
    if (any(not isinstance(index, int) for index, _, _ in decisions)
            or sorted(decisions) != expected_decisions):
        problems.append(f"client-facing decisions {decisions}, expected {expected_decisions}")
    for e in evs:
        forwarded = e.get("event") == "client-facing" and e.get("decision") == "Forward"
        if forwarded and e.get("server_name") != SERVER_ALIAS:
            problems.append(f"client-facing forwarded {e.get('server_name')!r}")
    relayed = [e for e in evs if e.get("event") == "relayed"]
    if len(relayed) != q.connections:
        problems.append(f"{len(relayed)} relayed connections, expected {q.connections}")
    expected_relay_indexes = list(range(q.accept - q.connections, q.accept))
    relay_indexes = [e.get("index") for e in relayed]
    if all(isinstance(index, int) for index in relay_indexes):
        relay_indexes.sort()
    if relay_indexes != expected_relay_indexes:
        problems.append(f"relayed indexes {relay_indexes}, expected {expected_relay_indexes}")
    for e in relayed:
        if not (e.get("to_backend") and e.get("to_client")):
            problems.append(f"relayed {e.get('to_backend')!r} up, {e.get('to_client')!r} down")
    # A rejection: the client-facing server's own connection, which the
    # client ends with ech_required; nothing else closes.
    closes = [(e.get("by"), e.get("code")) for e in evs if e.get("event") == "closed"]
    want = [("peer", QUIC_ECH_REQUIRED)] if q.ech == "stale" else []
    if closes != want:
        problems.append(f"client-facing closes {closes}, expected {want}")
    if any(e.get("event") == "connection" for e in evs):
        problems.append("client-facing completed a connection itself")
    return problems


def quic_client_command(sc: Scenario, impl: str) -> list[str]:
    """The QUIC-TLS client of `sc`: browntls or the Go peer."""
    q = sc.quic
    assert q is not None
    alpn = QUIC_OTHER_ALPN if q.alpn_mismatch else QUIC_ALPN
    ech_list = ech_file("stale" if q.ech == "stale" else "current", "ech-config-list")
    if impl == "browntls":
        cmd = ["quic-client", "--connect", f"{SERVER_ALIAS}:{PORT}"]
        cmd += ["--server-name", SERVER_ALIAS, "--ca", pki(sc.key, "ca.pem")]
        cmd += ["--alpn", alpn, "--tls", "1.3", "--suite", sc.suite or QUIC_SUITE]
        cmd += ["--connections", str(q.connections), "--wait", str(CONNECT_WAIT)]
        if q.hrr:
            # A P-256 server answers the X25519MLKEM768 share with a retry.
            cmd += ["--group", "X25519MLKEM768", "--group", "secp256r1"]
        if q.ech == "grease":
            cmd.append("--ech-grease")
        elif q.ech:
            cmd += ["--ech-config-list", ech_list]
        if q.ech == "stale":
            cmd.append("--ech-retry")
        if q.v2:
            cmd.append("--quic-v2")
        if q.multipath:
            cmd.append("--quic-multipath")
        if q.zero_rtt:
            cmd.append("--early-data")
        if q.extended_key_update:
            cmd.append("--extended-key-update")
        return cmd
    if q.ech == "grease":
        raise ValueError(f"{impl} sends no ECH GREASE")
    cmd = ["go-peer", "quic-client", "-connect", f"{SERVER_ALIAS}:{PORT}"]
    cmd += ["-server-name", SERVER_ALIAS, "-ca", pki(sc.key, "ca.pem"), "-alpn", alpn]
    cmd += ["-connections", str(q.connections), "-wait", str(CONNECT_WAIT)]
    if q.ech:
        cmd += ["-ech-config-list", ech_list]
    if q.ech == "stale":
        cmd.append("-retry")
    if q.v2:
        cmd.append("-quic-v2")
    if q.multipath:
        cmd.append("-quic-multipath")
    if q.zero_rtt:
        cmd.append("-early-data")
    return cmd


def quic_ech_problems(q: Quic, impl: str, role: str, e: dict) -> list[str]:
    """The ECH outcome one side of a completed QUIC-TLS connection reports."""
    accepted = q.ech in ("enable", "stale")
    if impl != "browntls":
        if e.get("ech_accepted") is not accepted:
            return [f"{impl} {role}: ech_accepted={e.get('ech_accepted')!r}, expected {accepted!r}"]
        return []
    if accepted:
        want = "Accepted"
    elif q.ech == "grease":
        # A server holding ECH keys rejects a GREASE offer it cannot decrypt.
        want = "Grease" if role == "client" else "Rejected"
    else:
        want = "NotOffered"
    if e.get("ech") != want:
        return [f"browntls {role}: ech={e.get('ech')!r}, expected {want!r}"]
    return []


def check_quic(
    sc: Scenario,
    client_impl: str,
    client: Container,
    server_impl: str,
    server: Container,
    front: Container | None = None,
) -> list[str]:
    """Problems with a QUIC-TLS exchange, from both sides' events. In split
    mode `server` is the back-end server and `front` the client-facing
    server, which rejects a stale offer itself."""
    q = sc.quic
    assert q is not None
    evs = {"client": events(client.stdout), "server": events(server.stdout)}
    impls = {"client": client_impl, "server": server_impl}
    exits = {"client": client.exit_code, "server": server.exit_code}
    problems = []

    def closed(role: str) -> list[tuple[str, str]]:
        return [(e.get("by"), e.get("code")) for e in evs[role] if e.get("event") == "closed"]

    if q.alpn_mismatch:
        # The server refuses; both sides fail and agree on the code.
        for role, by in (("server", "local"), ("client", "peer")):
            if closed(role) != [(by, QUIC_NO_APPLICATION_PROTOCOL)]:
                problems.append(
                    f"{impls[role]} {role} closes {closed(role)}, "
                    f"expected [({by!r}, {QUIC_NO_APPLICATION_PROTOCOL!r})]"
                )
            if any(e.get("event") == "connection" for e in evs[role]):
                problems.append(f"{impls[role]} {role} completed a refused handshake")
            # A server killed on timeout has no exit status: it must fail
            # on its own.
            if exits[role] is None or exits[role] == 0:
                problems.append(f"{impls[role]} {role} exit status {exits[role]}, expected a failure")
        return problems

    for role in ("client", "server"):
        problems += [
            f"{impls[role]} {role} error: {e.get('message')}"
            for e in evs[role]
            if e.get("event") == "error"
        ]
        if exits[role] != 0:
            problems.append(f"{impls[role]} {role} exit status {exits[role]}")
    conns = {
        role: [e for e in evs[role] if e.get("event") == "connection" and e.get("role") == role]
        for role in ("client", "server")
    }
    for role, cs in conns.items():
        if len(cs) != q.connections:
            problems.append(
                f"{impls[role]} {role}: {len(cs)} connections, expected {q.connections}"
            )

    # A rejection: the client closes with ech_required and reports the
    # server's retry configurations, then its retry completes.
    rejected = [e for e in evs["client"] if e.get("event") == "ech-rejected"]
    rejecting = server if front is None else front
    if q.ech == "stale":
        listening = [e for e in events(rejecting.stdout) if e.get("event") == "listening"]
        retry = listening[0].get("ech_config_list") if listening else None
        if len(rejected) != 1:
            problems.append(f"{client_impl} client: {len(rejected)} ECH rejections, expected 1")
        for e in rejected:
            if e.get("code") != QUIC_ECH_REQUIRED:
                problems.append(f"{client_impl} client closed with {e.get('code')!r} after rejection")
            if not retry or e.get("retry_config_list") != retry:
                problems.append(f"{client_impl} client: retry configurations differ from the server's")
        for role, by in (("client", "local"), ("server", "peer")):
            if front is not None and role == "server":
                # The client-facing server's (check_quic_front).
                continue
            if closed(role) != [(by, QUIC_ECH_REQUIRED)]:
                problems.append(
                    f"{impls[role]} {role} closes {closed(role)}, "
                    f"expected [({by!r}, {QUIC_ECH_REQUIRED!r})]"
                )
    else:
        if rejected:
            problems.append(f"{client_impl} client: unexpected ECH rejection")
        for role in ("client", "server"):
            if closed(role):
                problems.append(f"{impls[role]} {role} closes {closed(role)}")

    if front is not None and q.ech == "stale" and closed("server"):
        problems.append(f"back-end server closes {closed('server')}")
    # The back-end server never sees the rejected first attempt.
    skipped = 1 if front is not None and q.ech == "stale" else 0
    if q.v2:
        peer_params = {"client": QUIC_V2_SERVER_PARAMS, "server": QUIC_V2_CLIENT_PARAMS}
    else:
        peer_params = {"client": QUIC_SERVER_PARAMS, "server": QUIC_CLIENT_PARAMS}
    if q.multipath:
        if not q.v2:
            peer_params = {"client": "0001030f0102", "server": "0f0101"}
        peer_params = {role: params + "3e0101" for role, params in peer_params.items()}
    eku = q.extended_key_update and client_impl == server_impl == "browntls"
    crypto_levels = QUIC_LEVELS.copy()
    if eku:
        crypto_levels["server"] = QUIC_LEVELS["client"]
    elif q.extended_key_update and server_impl == "browntls":
        # The opted-in server suppresses its tickets even on fallback.
        crypto_levels["client"] = QUIC_LEVELS["server"]
    for i, (c, s) in enumerate(zip(conns["client"], conns["server"])):
        resumed = i > 0
        handshake = "Resumed" if resumed else sc.expect_handshake
        early = q.zero_rtt and resumed
        if early:
            zero_rtt = "rejected" if q.refuse_zero_rtt else "accepted"
        else:
            zero_rtt = "none"
        for role, e in (("client", c), ("server", s)):
            who = f"{impls[role]} {role} #{i}"
            want = {
                "transport": "quic-tls",
                "quic_version": "v2" if q.v2 else "v1",
                "version": sc.expect_version,
                "suite": sc.expect_suite,
                "handshake": handshake,
                "alpn": QUIC_ALPN,
                "peer_transport_parameters": peer_params[role],
                "crypto_levels": crypto_levels[role],
                "packet_opened": True,
                "handshake_packet_opened": True,
                "zero_rtt": zero_rtt,
            }
            if q.multipath:
                want["multipath_paths"] = 2
                want["multipath_updates"] = QUIC_EKU_GENERATIONS if eku else 1
            if q.extended_key_update and impls[role] == "browntls":
                want["extended_key_update"] = eku
                want["extended_key_update_generations"] = QUIC_EKU_GENERATIONS if eku else 0
                if eku:
                    want["extended_key_update_exporter_agreement"] = True
            if not resumed:
                want["group"] = sc.expect_group
            if role == "server":
                want["server_name"] = SERVER_ALIAS
                want["zero_rtt_opened"] = early and not q.refuse_zero_rtt
                # The check runs (and passes) also when it then refuses.
                want["zero_rtt_check"] = "passed" if early else "not-run"
            for k, v in want.items():
                if v is not None and e.get(k) != v:
                    problems.append(f"{who}: {k}={e.get(k)!r}, expected {v!r}")
            problems += quic_ech_problems(q, impls[role], role, e)
        if c.get("group") != s.get("group"):
            problems.append(f"#{i}: group {c.get('group')!r} on the client, {s.get('group')!r} on the server")
        index = s.get("index")
        if not isinstance(index, int) or c.get("index") != index + skipped:
            problems.append(f"#{i}: index {c.get('index')!r} on the client, {index!r} on the server")
        if eku:
            if "exporter" in c or "exporter" in s:
                problems.append(f"#{i}: Extended Key Update peers reported an exporter value")
        else:
            exporter = c.get("exporter")
            if not exporter or len(exporter) != 64 or exporter != s.get("exporter"):
                problems.append(f"#{i}: exporters differ: {exporter!r}, {s.get('exporter')!r}")
    return problems


def run_quic_scenario(run: Run, sc: Scenario, role: str) -> tuple[list[str], dict[str, Container]]:
    """Runs QUIC-TLS scenario `sc` with browntls as `role` (against itself,
    as both)."""
    impl = run.suite.implementation
    client_impl = "browntls" if impl == "browntls" or role == "client" else impl
    server_impl = "browntls" if impl == "browntls" or role == "server" else impl
    # Against itself both sides are the browntls image.
    image = {impl: run.peer, "browntls": run.image}
    problems: list[str] = []
    if sc.quic is not None and sc.quic.split:
        backend_cmd, front_cmd = quic_split_commands(sc)
        server = run.start_server(run.image, backend_cmd, {}, alias=BACKEND_ALIAS)
        front = run.start_server(run.image, front_cmd, {})
        for what, c in (("back-end server", server), ("client-facing server", front)):
            if not run.wait_for_log(c, '"event":"listening"', CONNECT_WAIT):
                problems.append(f"{what} did not start listening")
        client = run.run_client(image[client_impl], quic_client_command(sc, client_impl), {})
        front = run.finish_server(front, wait=20)
        server = run.finish_server(server, wait=20)
        problems += check_quic(sc, client_impl, client, "browntls", server, front)
        problems += check_quic_front(sc, front)
        return problems, {"client": client, "server": server, "client-facing": front}
    server = run.start_server(image[server_impl], quic_server_command(sc, server_impl), {})
    if not run.wait_for_log(server, '"event":"listening"', CONNECT_WAIT):
        problems.append(f"{server_impl} server did not start listening")
    client = run.run_client(image[client_impl], quic_client_command(sc, client_impl), {})
    server = run.finish_server(server, wait=20)
    problems += check_quic(sc, client_impl, client, server_impl, server)
    return problems, {"client": client, "server": server}


def summarize_quic(containers: dict[str, Container], role: str) -> str:
    """The last connection the browntls side (`role`) reports."""
    evs = events(containers[role].stdout)
    conns = [e for e in evs if e.get("event") == "connection" and e.get("role") == role]
    if not conns:
        return "-"
    e = conns[-1]
    ech = e.get("ech", "Accepted" if e.get("ech_accepted") else "not accepted")
    return (
        f"QUIC-TLS {e.get('quic_version')} {e.get('suite')} {e.get('handshake')}"
        f" 0-RTT {e.get('zero_rtt')} ECH {ech}"
    )


# ----------------------------------------------------------------- commands


def matrix(kind: str) -> dict:
    if kind == "images":
        include = [
            {
                "arch": a.name,
                "label": a.label,
                "platform": a.platform,
                "rust_target": a.rust_target,
                "emulated": a.qemu_cpu is not None,
            }
            for a in ARCHES.values()
        ]
    else:
        include = [
            {
                "arch": a.name,
                "label": a.label,
                "platform": a.platform,
                "runner": a.runner,
                "suite": s.name,
                "description": s.description,
                "peer_image": s.peer_image,
                "emulated": a.qemu_cpu is not None,
            }
            for a in ARCHES.values()
            for s in SUITES.values()
            if s.runs_on(a)
        ]
    return {"include": include}


def cmd_matrix(args: argparse.Namespace) -> int:
    print(json.dumps(matrix(args.kind), separators=(",", ":")))
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    suites = [SUITES[args.suite]] if args.suite else list(SUITES.values())
    for suite in suites:
        print(f"{suite.name}: {suite.description}")
        for sc in scenarios_for(suite):
            print(f"  {sc.name} (browntls as {', '.join(sc.roles_for(suite))})")
    return 0


def e2e_source_digest():
    """Bind an image to its Rust source, including uncommitted probe files."""
    files = [REPO_ROOT / "Cargo.toml", REPO_ROOT / "Cargo.lock",
             E2E_DIR / "e2e.py", E2E_DIR / "Dockerfile"]
    files.extend((REPO_ROOT / "crates").rglob("*.rs"))
    files.extend((REPO_ROOT / "crates").rglob("Cargo.toml"))
    digest = hashlib.sha256()
    for path in sorted(files):
        digest.update(path.relative_to(REPO_ROOT).as_posix().encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def cmd_build(args: argparse.Namespace) -> int:
    arch = ARCHES[args.arch]
    target = arch.rust_target
    env = dict(os.environ)
    triple = target.upper().replace("-", "_")
    # Static musl binaries linked by rust-lld: no C cross toolchain needed.
    env[f"CARGO_TARGET_{triple}_LINKER"] = "rust-lld"
    flags = ["-C", "target-feature=+crt-static", *arch.rustflags]
    if args.relay_starvation_probe:
        flags.extend(("--cfg", "browntls_relay_starvation_probe"))
    if args.route_probe:
        flags.extend(("--cfg", "browntls_route_probe"))
    env[f"CARGO_TARGET_{triple}_RUSTFLAGS"] = " ".join(flags)
    # Targets that share a triple differ in RUSTFLAGS: separate directories
    # keep them from rebuilding each other.
    profile = f"{arch.name}-route-probe" if args.route_probe else arch.name
    if args.relay_starvation_probe:
        profile += "-relay-starvation-probe"
    target_dir = Path(env.get("CARGO_TARGET_DIR", REPO_ROOT / "target")) / "e2e" / profile
    env["CARGO_TARGET_DIR"] = str(target_dir)
    binary = target_dir / target / "release" / "browntls-e2e"
    cargo = ["cargo", "build", "--release", "--locked", "-p", "browntls-e2e", "--target", target]
    features = []
    if args.zstd:
        features.append("browntls-e2e/zstd")
    if args.key_log:
        features.append("browntls-e2e/key-log")
    if features:
        cargo += ["--features", ",".join(features)]
    print("+", shlex.join(cargo), flush=True)
    subprocess.run(cargo, cwd=REPO_ROOT, env=env, check=True)
    tag = args.tag or image_tag(arch.name)
    revision = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, capture_output=True, text=True, check=False
    ).stdout.strip()
    source_digest = e2e_source_digest()
    with tempfile.TemporaryDirectory(prefix="browntls-e2e-image-") as ctx:
        shutil.copy2(binary, Path(ctx) / "browntls-e2e")
        shutil.copy2(E2E_DIR / "Dockerfile", Path(ctx) / "Dockerfile")
        build = ["build", "--platform", arch.platform, "-t", tag]
        build += ["--label", f"org.opencontainers.image.revision={revision or 'unknown'}"]
        build += ["--label", f"org.oxibelt.browntls-e2e.source-sha256={source_digest}"]
        build += ["--label", f"org.oxibelt.browntls-e2e.target-cpu={arch.label}"]
        print("+ docker", shlex.join(build + [ctx]), flush=True)
        docker(*build, ctx, timeout=600)
    print(f"built {tag} ({arch.platform}, {arch.label})")
    if args.save:
        Path(args.save).parent.mkdir(parents=True, exist_ok=True)
        docker("save", "-o", args.save, tag, timeout=600)
        print(f"saved {tag} to {args.save}")
    return 0


def cmd_build_peer(args: argparse.Namespace) -> int:
    tag = peer_image_tag(SUITES[args.suite].peer_image)
    build_peer_image(SUITES[args.suite].peer_image)
    if args.save:
        Path(args.save).parent.mkdir(parents=True, exist_ok=True)
        docker("save", "-o", args.save, tag, timeout=600)
        print(f"saved {tag} to {args.save}")
    return 0


def select(suite: Suite, names: Iterable[str]) -> list[Scenario]:
    names = list(names)
    available = scenarios_for(suite)
    if not names:
        return available
    by_name = {s.name: s for s in available}
    unknown = [n for n in names if n not in by_name]
    if unknown:
        raise SystemExit(f"scenarios not in suite {suite.name}: {', '.join(unknown)}")
    return [by_name[n] for n in names]


def write_summary(arch: Arch, suite: Suite, info: list[dict], peer_versions: str,
                  results: list[Result]) -> str:
    passed = sum(r.passed for r in results)
    lines = [
        f"### browntls E2E: {arch.name} ({arch.label}) vs {suite.description}",
        "",
        f"{passed}/{len(results)} passed.",
        "",
    ]
    if peer_versions:
        lines += [f"Peer: `{peer_versions}`", ""]
    accelerated = [f"{e['algorithm']}: {e['backend']}" for e in info if e.get("event") == "accel"]
    if accelerated:
        lines += ["<details><summary>browntls backends</summary>", ""]
        lines += [f"- {a}" for a in accelerated]
        lines += ["", "</details>", ""]
    lines += ["| Scenario | browntls role | Result | Negotiated (browntls side) | Time |"]
    lines += ["| --- | --- | --- | --- | --- |"]
    for r in results:
        verdict = "pass" if r.passed else "**FAIL**: " + "; ".join(r.problems).replace("|", "\\|")
        lines.append(
            f"| {r.scenario} | {r.role} | {verdict} | {r.negotiated} | {r.seconds:.1f}s |"
        )
    return "\n".join(lines) + "\n"


def cmd_run(args: argparse.Namespace) -> int:
    arch = ARCHES[args.arch]
    suite = SUITES[args.suite]
    if not suite.runs_on(arch):
        raise SystemExit(f"suite {suite.name} does not run on {arch.name}")
    image = args.image or image_tag(arch.name)
    chosen = select(suite, args.scenario)
    if not image_exists(image):
        raise SystemExit(f"image {image} not found; run `build --arch {arch.name}` or load it first")
    image_arch = docker("image", "inspect", "-f", "{{.Architecture}}", image).stdout.strip()
    if image_arch != arch.platform.split("/")[1]:
        raise SystemExit(f"{image} is built for {image_arch}, not {arch.platform}")
    if not args.skip_peer_build:
        build_peer_image(suite.peer_image)
    elif not image_exists(peer_image_tag(suite.peer_image)):
        raise SystemExit(f"--skip-peer-build given but {peer_image_tag(suite.peer_image)} is missing")

    artifacts = Path(args.artifact_dir) if args.artifact_dir else None
    results: list[Result] = []
    info_proc = docker(
        "run", "--rm", "--platform", arch.platform, *qemu_env(arch), image, "info", check=False
    )
    info = events(info_proc.stdout)
    backends = {e["algorithm"]: e for e in info if e.get("event") == "accel"}
    missing = [a for a in arch.accelerated if not backends.get(a, {}).get("accelerated")]
    if info_proc.returncode != 0 or missing:
        print(info_proc.stdout + info_proc.stderr, file=sys.stderr)
        raise SystemExit(
            f"{image} on {arch.label}: no accelerated backend for {', '.join(missing) or '?'}"
        )
    peer_versions = ""
    if suite.implementation != "browntls":
        probe = {
            "openssl": "openssl version",
            "gnutls": "gnutls-cli --version | head -n 1",
            "go": f"cat {SHARE}/go-version",
        }[suite.implementation]
        peer_versions = docker(
            "run", "--rm", "--entrypoint", "sh", peer_image_tag(suite.peer_image), "-c", probe,
            check=False,
        ).stdout.strip()
    print(f"browntls image {image} ({arch.platform}); peer: {peer_versions or suite.description}")
    for e in info:
        if e.get("event") == "accel":
            print(f"  {e['algorithm']}: {e['backend']}")

    with Run(arch, suite, image) as run:
        print(f"run {run.id}: generating certificates")
        run.generate_pki()
        if any(sc.half_rtt_refresh is not None for sc in chosen):
            print(f"run {run.id}: generating half-RTT refresh external PSK")
            run.generate_half_rtt_refresh_psk()
        if any(sc.ech is not None or (sc.quic and sc.quic.ech) for sc in chosen):
            print(f"run {run.id}: generating ECH keys")
            run.generate_ech_keys()
        for sc in chosen:
            for role in sc.roles_for(suite):
                result = run_scenario(run, sc, role, artifacts)
                status = "ok  " if result.passed else "FAIL"
                print(f"{status} {sc.name} (browntls {role}) {result.seconds:.1f}s {result.negotiated}",
                      flush=True)
                for p in result.problems:
                    print(f"     {p}", flush=True)
                results.append(result)

    summary = write_summary(arch, suite, info, peer_versions, results)
    if artifacts is not None:
        artifacts.mkdir(parents=True, exist_ok=True)
        (artifacts / "summary.md").write_text(summary)
        (artifacts / "results.json").write_text(
            json.dumps([dataclasses.asdict(r) for r in results], indent=2) + "\n"
        )
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(summary)
    failed = [r for r in results if not r.passed]
    print(f"{len(results) - len(failed)}/{len(results)} passed")
    return 1 if failed else 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    m = sub.add_parser("matrix", help="print a GitHub Actions matrix as JSON")
    m.add_argument("kind", choices=("images", "e2e"))
    m.set_defaults(func=cmd_matrix)

    ls = sub.add_parser("list", help="list scenarios")
    ls.add_argument("--suite", choices=sorted(SUITES))
    ls.set_defaults(func=cmd_list)

    b = sub.add_parser("build", help="build the browntls-e2e image for an architecture")
    b.add_argument("--arch", required=True, choices=sorted(ARCHES))
    b.add_argument("--tag", help=f"image tag (default {image_tag('<arch>')})")
    b.add_argument("--save", metavar="TAR", help="also write the image to TAR")
    b.add_argument("--zstd", action="store_true", help="enable Zstandard certificate compression")
    b.add_argument("--key-log", action="store_true", help="enable diagnostic key logging in the peer")
    b.add_argument("--route-probe", action="store_true",
                   help="build the test-only DTLS CID route probe binary")
    b.add_argument("--relay-starvation-probe", action="store_true",
                   help="build the test-only authenticated DTLS relay starvation probe")
    b.set_defaults(func=cmd_build)

    bp = sub.add_parser("build-peer", help="build a suite's peer image")
    bp.add_argument("--suite", required=True, choices=sorted(SUITES))
    bp.add_argument("--save", metavar="TAR", help="also write the image to TAR")
    bp.set_defaults(func=cmd_build_peer)

    r = sub.add_parser("run", help="run a suite's scenarios")
    r.add_argument("--arch", required=True, choices=sorted(ARCHES))
    r.add_argument("--suite", required=True, choices=sorted(SUITES))
    r.add_argument("--image", help=f"browntls image (default {image_tag('<arch>')})")
    r.add_argument("--scenario", action="append", default=[], help="run only this scenario")
    r.add_argument("--artifact-dir", help="write logs, results.json and summary.md here")
    r.add_argument(
        "--skip-peer-build",
        action="store_true",
        help="use an already present peer image instead of building it",
    )
    r.set_defaults(func=cmd_run)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return args.func(args)
    except DockerError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
