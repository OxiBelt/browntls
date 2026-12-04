#!/usr/bin/env python3
"""Qualify SRP (RFC 5054) against OpenSSL (libssl) and GnuTLS peers.

browntls runs as client and server against `openssl-srp`, a small libssl
program (peer/openssl-srp.c), and as server against `gnutls-cli`. Every
exchange is TLS 1.2 with an SRP suite, checks the negotiated suite, the
authenticated user name and the data both ways; the refusals check that a
browntls client refuses the 1024-bit group and that a wrong password fails.
"""

from __future__ import annotations

import argparse
import json
import secrets
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import e2e

ROOT = e2e.REPO_ROOT
PEER_DOCKERFILE = e2e.E2E_DIR / "peer" / "openssl-srp.Dockerfile"
PEER_CONTEXT = PEER_DOCKERFILE.parent
PORT = 4433
SERVER_NAME = "tls-server"
USER = "alice"
# A per-run test credential, not a secret: it protects nothing outside the
# run's isolated network.
PASSWORD = "browntls-e2e-srp"
REQUEST = "hello from browntls over SRP"
REPLY = REQUEST[::-1]
PKI = "/pki/rsa-2048"

# browntls suite name -> (OpenSSL name, GnuTLS key exchange, GnuTLS cipher).
SUITES = {
    "TLS_SRP_SHA_WITH_AES_128_CBC_SHA": ("SRP-AES-128-CBC-SHA", "+SRP", "+AES-128-CBC"),
    "TLS_SRP_SHA_WITH_AES_256_CBC_SHA": ("SRP-AES-256-CBC-SHA", "+SRP", "+AES-256-CBC"),
    "TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA": (
        "SRP-RSA-AES-128-CBC-SHA", "+SRP-RSA", "+AES-128-CBC"),
    "TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA": (
        "SRP-RSA-AES-256-CBC-SHA", "+SRP-RSA", "+AES-256-CBC"),
}


@dataclass(frozen=True)
class Scenario:
    """One exchange: the peer, browntls's role, the suite and the group."""

    name: str
    peer: str  # "openssl" or "gnutls"
    role: str  # browntls's role
    suite: str
    group: int = 2048
    # "ok", "group-refused" (browntls client) or "wrong-password"
    expect: str = "ok"

    @property
    def rsa(self) -> bool:
        return "_RSA_" in self.suite


SCENARIOS: tuple[Scenario, ...] = (
    *(
        Scenario(f"openssl-{role}-{label}", "openssl", role, suite, group)
        for role in ("client", "server")
        for label, suite, group in (
            ("aes128-2048", "TLS_SRP_SHA_WITH_AES_128_CBC_SHA", 2048),
            ("aes256-3072", "TLS_SRP_SHA_WITH_AES_256_CBC_SHA", 3072),
            ("rsa-aes128-4096", "TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA", 4096),
            ("rsa-aes256-8192", "TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA", 8192),
        )
    ),
    Scenario("openssl-client-group-1024", "openssl", "client",
             "TLS_SRP_SHA_WITH_AES_128_CBC_SHA", 1024, "group-refused"),
    Scenario("openssl-server-wrong-password", "openssl", "server",
             "TLS_SRP_SHA_WITH_AES_128_CBC_SHA", 2048, "wrong-password"),
    Scenario("gnutls-server-aes128-2048", "gnutls", "server",
             "TLS_SRP_SHA_WITH_AES_128_CBC_SHA", 2048),
    Scenario("gnutls-server-rsa-aes256-3072", "gnutls", "server",
             "TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA", 3072),
)


def browntls_command(sc: Scenario) -> list[str]:
    """The browntls side of `sc`."""
    password = "not-the-password" if sc.expect == "wrong-password" else PASSWORD
    common = ["--tls", "1.2", "--suite", sc.suite, "--srp-user", USER]
    if sc.role == "server":
        cmd = ["server", "--listen", f"0.0.0.0:{PORT}", *common,
               "--srp-password", PASSWORD, "--srp-group", str(sc.group)]
        if sc.rsa:
            cmd += ["--cert", f"{PKI}/server.pem", "--key", f"{PKI}/server.key"]
        return cmd
    cmd = ["client", "--connect", f"{SERVER_NAME}:{PORT}", "--server-name", SERVER_NAME,
           *common, "--srp-password", password, "--message", REQUEST,
           "--expect-reply", REPLY]
    if sc.rsa:
        cmd += ["--ca", f"{PKI}/ca.pem"]
    return cmd


def peer_command(sc: Scenario) -> list[str]:
    """The peer side of `sc` (always the other role)."""
    openssl_name, kx, cipher = SUITES[sc.suite]
    password = "not-the-password" if sc.expect == "wrong-password" else PASSWORD
    if sc.peer == "openssl":
        if sc.role == "client":
            cmd = ["openssl-srp", "server", str(PORT), openssl_name, str(sc.group), USER,
                   PASSWORD]
            if sc.rsa:
                cmd += [f"{PKI}/server.pem", f"{PKI}/server.key"]
            return cmd
        cmd = ["openssl-srp", "client", SERVER_NAME, str(PORT), openssl_name, USER, password]
        if sc.rsa:
            cmd += [f"{PKI}/ca.pem", SERVER_NAME]
        return cmd
    if sc.peer == "gnutls" and sc.role == "server":
        priority = (f"NORMAL:-VERS-ALL:+VERS-TLS1.2:-KX-ALL:{kx}:-CIPHER-ALL:{cipher}"
                    ":-MAC-ALL:+SHA1")
        cli = ["gnutls-cli", "--port", str(PORT), "--srpusername", USER,
               "--srppasswd", password, "--priority", priority]
        if sc.rsa:
            cli += ["--x509cafile", f"{PKI}/ca.pem"]
        cli.append(SERVER_NAME)
        # gnutls-cli ends the session at end of input: keep it open until
        # the browntls server has replied.
        script = f"{{ printf '%s\\n' {shlex.quote(REQUEST)}; sleep 4; }} | {shlex.join(cli)}"
        return ["sh", "-c", script]
    raise ValueError(f"no {sc.peer} peer for a browntls {sc.role}")


def records(output: str) -> list[dict]:
    return [json.loads(line) for line in output.splitlines() if line.startswith("{")]


def check_browntls(sc: Scenario, output: str) -> None:
    """The browntls side completed `sc` with SRP and the data exchange."""
    matches = [r for r in records(output) if r.get("event") == "connection"]
    if len(matches) != 1:
        raise RuntimeError(f"{sc.name}: browntls did not report one completed handshake")
    r = matches[0]
    problems = []
    if r.get("role") != sc.role:
        problems.append("role")
    if r.get("version") != "TLSv1_2" or r.get("suite") != sc.suite:
        problems.append("version or suite")
    if sc.role == "server" and r.get("srp_username") != USER:
        problems.append("authenticated user name")
    if sc.role == "client" and r.get("peer_certificates") != (1 if sc.rsa else 0):
        problems.append("peer certificates")
    expected = (REQUEST, REPLY) if sc.role == "client" else (REPLY, REQUEST)
    if (r.get("sent"), r.get("received")) != expected:
        problems.append("data")
    if problems:
        raise RuntimeError(f"{sc.name}: browntls {', '.join(problems)} wrong: {r}")


def check_browntls_refusal(sc: Scenario, output: str) -> None:
    """The browntls side failed `sc` for the expected reason."""
    errors = [r.get("message", "") for r in records(output) if r.get("event") == "error"]
    reason = {
        "group-refused": "SrpGroupNotAccepted",
        "wrong-password": "decrypt",
    }[sc.expect]
    if not any(reason in message for message in errors):
        raise RuntimeError(f"{sc.name}: browntls did not fail with {reason}: {errors}")
    if any(r.get("event") == "connection" for r in records(output)):
        raise RuntimeError(f"{sc.name}: browntls completed a handshake it must refuse")


def check_peer(sc: Scenario, output: str) -> None:
    """The peer completed `sc` with the expected suite and data."""
    openssl_name = SUITES[sc.suite][0]
    if sc.peer == "openssl":
        marker = f"verified SRP TLSv1.2 {openssl_name}"
        if sc.role == "client":
            marker += f" user={USER}"
        if marker not in output:
            raise RuntimeError(f"{sc.name}: openssl-srp did not report {marker!r}")
    elif REPLY not in output:
        raise RuntimeError(f"{sc.name}: gnutls-cli did not receive the reply")


def docker(*args: str, timeout: int = 120, check: bool = True,
           input_data: bytes | None = None) -> subprocess.CompletedProcess:
    result = subprocess.run(["docker", *args], cwd=ROOT, capture_output=True,
                            input=input_data, timeout=timeout, check=False)
    if check and result.returncode:
        raise RuntimeError(f"docker {args[0]} exited {result.returncode}: "
                           f"{result.stderr.decode('utf-8', 'replace')[-2000:]}")
    return result


def wait_listening(container: str, timeout: float = 20) -> None:
    """Waits for the server to report that it listens (gnutls-cli does not
    retry connecting)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        logs = docker("logs", container, check=False)
        if b"listening" in logs.stdout:
            return
        time.sleep(0.2)
    raise RuntimeError(f"{container} did not report listening within {timeout} seconds")


def run_scenario(sc: Scenario, image: str, peer_image: str, network: str, volume: str,
                 run_id: str) -> None:
    server_name = f"browntls-srp-{run_id}-server"
    client_name = f"browntls-srp-{run_id}-client"
    brown, peer = browntls_command(sc), peer_command(sc)
    server_image, server_cmd = (image, brown) if sc.role == "server" else (peer_image, peer)
    client_image, client_cmd = (image, brown) if sc.role == "client" else (peer_image, peer)
    mount = ["-v", f"{volume}:/pki:ro"]
    try:
        docker("run", "-d", "--name", server_name, "--network", network,
               "--network-alias", SERVER_NAME, *mount, server_image, *server_cmd)
        wait_listening(server_name)
        client = docker("run", "--name", client_name, "--network", network, *mount,
                        client_image, *client_cmd, timeout=90, check=False)
        docker("wait", server_name, timeout=60, check=False)
        server = docker("logs", server_name, check=False)
        outputs = {
            "client": client.stdout.decode("utf-8", "replace"),
            "server": server.stdout.decode("utf-8", "replace"),
        }
        brown_out = outputs[sc.role]
        peer_out = outputs["server" if sc.role == "client" else "client"]
        if sc.expect == "ok":
            check_browntls(sc, brown_out)
            check_peer(sc, peer_out)
        else:
            check_browntls_refusal(sc, brown_out)
        print(f"{sc.name}: ok", flush=True)
    finally:
        docker("rm", "-f", server_name, client_name, check=False)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="local browntls-e2e image")
    parser.add_argument("--build-peer", action="store_true", help="build the SRP peer image")
    parser.add_argument("--peer-image", default="browntls-e2e:openssl-srp")
    parser.add_argument("--only", action="append", default=[], help="scenario name")
    args = parser.parse_args(argv)
    selected = [s for s in SCENARIOS if not args.only or s.name in args.only]
    run_id = secrets.token_hex(5)
    network = volume = f"browntls-srp-{run_id}"
    try:
        if args.build_peer:
            docker("build", "-f", str(PEER_DOCKERFILE), "-t", args.peer_image,
                   str(PEER_CONTEXT), timeout=1800)
        for tag, what in ((args.image, "browntls"), (args.peer_image, "SRP peer")):
            if not e2e.image_exists(tag):
                raise RuntimeError(f"{what} image {tag} is missing")
        docker("network", "create", "--label", f"{e2e.LABEL}={run_id}", network)
        docker("volume", "create", "--label", f"{e2e.LABEL}={run_id}", volume)
        docker("run", "--rm", "-v", f"{volume}:/pki", "--entrypoint", "sh", args.peer_image,
               f"{e2e.SHARE}/gen-pki.sh", "/pki", SERVER_NAME, timeout=600)
        for sc in selected:
            run_scenario(sc, args.image, args.peer_image, network, volume, run_id)
        return 0
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"SRP e2e failed: {error}", file=sys.stderr)
        return 1
    finally:
        docker("volume", "rm", "-f", volume, check=False)
        docker("network", "rm", network, check=False)


if __name__ == "__main__":
    sys.exit(main())
