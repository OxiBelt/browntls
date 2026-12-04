#!/usr/bin/env python3
"""Qualify SRP (RFC 5054) against OpenSSL (libssl) and GnuTLS peers.

browntls runs as client and server against `openssl-srp`, a small libssl
program (peer/openssl-srp.c), and against GnuTLS 3.7 (`gnutls-cli` and
`gnutls-serv`, peer/gnutls-srp.Dockerfile). Every exchange is TLS 1.2 with
an SRP suite, checks the negotiated suite, the authenticated user name and
the data both ways; the refusals check that a browntls client refuses the
1024-bit group and that a wrong password fails.

`gnutls-serv` reads its users from a tpasswd file, which `srptool` only
writes after reading the password from a terminal. The runner therefore
takes the groups from `srptool --create-conf` and computes the verifier
itself (RFC 5054 §2.4), in the base64 variant of the Stanford SRP files.
"""

from __future__ import annotations

import argparse
import hashlib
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
GNUTLS_DOCKERFILE = e2e.E2E_DIR / "peer" / "gnutls-srp.Dockerfile"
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

    @property
    def reply(self) -> str:
        """The answer to REQUEST: `gnutls-serv --echo` echoes it, the
        other servers reverse it."""
        return REQUEST if (self.peer, self.role) == ("gnutls", "client") else REPLY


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
    Scenario("gnutls-client-aes128-2048", "gnutls", "client",
             "TLS_SRP_SHA_WITH_AES_128_CBC_SHA", 2048),
    Scenario("gnutls-client-rsa-aes128-3072", "gnutls", "client",
             "TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA", 3072),
    Scenario("gnutls-client-aes256-8192", "gnutls", "client",
             "TLS_SRP_SHA_WITH_AES_256_CBC_SHA", 8192),
)

# The base64 alphabet of the Stanford SRP tpasswd files (libsrp `t_tob64`),
# which GnuTLS reads: a big-endian number in base 64, no padding.
SRP_B64 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz./"


def srp_b64(value: int) -> str:
    digits = ""
    while value:
        digits = SRP_B64[value & 63] + digits
        value >>= 6
    return digits or SRP_B64[0]


def srp_unb64(text: str) -> int:
    value = 0
    for char in text:
        value = value * 64 + SRP_B64.index(char)
    return value


def tpasswd_group(conf: str, bits: int) -> tuple[str, int, int]:
    """The index, `N` and `g` of the `bits`-bit group of a tpasswd.conf."""
    for line in conf.splitlines():
        if line.count(":") != 2:
            continue
        index, n, g = line.split(":")
        if srp_unb64(n).bit_length() == bits:
            return index, srp_unb64(n), srp_unb64(g)
    raise RuntimeError(f"tpasswd.conf has no {bits}-bit group")


def tpasswd_entry(conf: str, bits: int, user: str, password: str, salt: bytes) -> str:
    """A tpasswd line for `user`: `v = g^x % N` with
    `x = SHA1(s | SHA1(I ":" P))` (RFC 5054 §2.4). The salt must encode to
    whole base64 groups without a leading zero digit, so that GnuTLS reads
    back exactly these bytes."""
    if len(salt) % 3 or salt[0] < 4:
        raise ValueError("the salt must have a multiple of 3 bytes, the first one at least 4")
    index, n, g = tpasswd_group(conf, bits)
    inner = hashlib.sha1(f"{user}:{password}".encode()).digest()
    x = int.from_bytes(hashlib.sha1(salt + inner).digest(), "big")
    verifier = pow(g, x, n)
    return f"{user}:{srp_b64(verifier)}:{srp_b64(int.from_bytes(salt, 'big'))}:{index}\n"


def gnutls_priority(sc: Scenario) -> str:
    _, kx, cipher = SUITES[sc.suite]
    return (f"NORMAL:-VERS-ALL:+VERS-TLS1.2:-KX-ALL:{kx}:-CIPHER-ALL:{cipher}"
            ":-MAC-ALL:+SHA1")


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
           "--expect-reply", sc.reply]
    if sc.rsa:
        cmd += ["--ca", f"{PKI}/ca.pem"]
    return cmd


def peer_command(sc: Scenario) -> list[str]:
    """The peer side of `sc` (always the other role)."""
    openssl_name = SUITES[sc.suite][0]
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
    if sc.peer == "gnutls" and sc.role == "client":
        # The users of `tpasswd-BITS` and the groups of `tpasswd.conf` are
        # written into /pki by `main`.
        cmd = ["gnutls-serv", "--echo", "--port", str(PORT),
               "--srppasswd", f"/pki/tpasswd-{sc.group}", "--srppasswdconf", "/pki/tpasswd.conf",
               "--priority", gnutls_priority(sc)]
        if sc.rsa:
            cmd += ["--x509certfile", f"{PKI}/server.pem", "--x509keyfile", f"{PKI}/server.key"]
        return cmd
    if sc.peer == "gnutls" and sc.role == "server":
        cli = ["gnutls-cli", "--port", str(PORT), "--srpusername", USER,
               "--srppasswd", password, "--priority", gnutls_priority(sc)]
        if sc.rsa:
            cli += ["--x509cafile", f"{PKI}/ca.pem"]
        cli.append(SERVER_NAME)
        # gnutls-cli ends the session at end of input: keep it open until
        # the browntls server has replied.
        script = f"{{ printf '%s\\n' {shlex.quote(REQUEST)}; sleep 4; }} | {shlex.join(cli)}"
        return ["sh", "-c", script]
    raise ValueError(f"no {sc.peer} peer for a browntls {sc.role}")


def peer_image(sc: Scenario, openssl_image: str, gnutls_image: str) -> str:
    return gnutls_image if sc.peer == "gnutls" else openssl_image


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
    expected = (REQUEST, sc.reply) if sc.role == "client" else (REPLY, REQUEST)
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
    elif sc.role == "client":
        _, kx, cipher = SUITES[sc.suite]
        # The echoed data is checked at the browntls client: gnutls-serv's
        # own report of it may still be buffered when it is stopped.
        for marker in (f"SRP authentication. Connected as '{USER}'", "Version: TLS1.2",
                       f"Key Exchange: {kx[1:]}\n", f"Cipher: {cipher[1:]}"):
            if marker not in output:
                raise RuntimeError(f"{sc.name}: gnutls-serv did not report {marker!r}")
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
    # gnutls-serv serves until stopped and prints nothing before its first
    # connection is done; the browntls client retries connecting.
    gnutls_server = sc.peer == "gnutls" and sc.role == "client"
    try:
        docker("run", "-d", "--name", server_name, "--network", network,
               "--network-alias", SERVER_NAME, *mount, server_image, *server_cmd)
        if not gnutls_server:
            wait_listening(server_name)
        client = docker("run", "--name", client_name, "--network", network, *mount,
                        client_image, *client_cmd, timeout=90, check=False)
        if gnutls_server:
            docker("stop", "-t", "1", server_name, timeout=60, check=False)
        else:
            docker("wait", server_name, timeout=60, check=False)
        server = docker("logs", server_name, check=False)
        outputs = {
            "client": client.stdout.decode("utf-8", "replace"),
            "server": server.stdout.decode("utf-8", "replace"),
        }
        brown_out = outputs[sc.role]
        peer_out = outputs["server" if sc.role == "client" else "client"]
        try:
            if sc.expect == "ok":
                check_browntls(sc, brown_out)
                check_peer(sc, peer_out)
            else:
                check_browntls_refusal(sc, brown_out)
        except RuntimeError:
            # Both sides' output, error streams included, for the CI log.
            for side, run in (("client", client), ("server", server)):
                for stream in (run.stdout, run.stderr):
                    text = (stream or b"").decode("utf-8", "replace").strip()
                    if text:
                        print(f"{sc.name} {side}: {text}", file=sys.stderr, flush=True)
            raise
        print(f"{sc.name}: ok", flush=True)
    finally:
        docker("rm", "-f", server_name, client_name, check=False)


def write_tpasswd(gnutls_image: str, volume: str, selected: list[Scenario]) -> None:
    """Writes /pki/tpasswd.conf (srptool's groups) and a /pki/tpasswd-BITS
    with USER for each group a gnutls-serv scenario uses."""
    conf = docker("run", "--rm", "-v", f"{volume}:/pki", gnutls_image, "sh", "-c",
                  "srptool --create-conf /pki/tpasswd.conf >/dev/null && cat /pki/tpasswd.conf"
                  ).stdout.decode()
    groups = {sc.group for sc in selected if (sc.peer, sc.role) == ("gnutls", "client")}
    for bits in sorted(groups):
        salt = bytes([4 + secrets.randbelow(252)]) + secrets.token_bytes(14)
        entry = tpasswd_entry(conf, bits, USER, PASSWORD, salt)
        docker("run", "--rm", "-i", "-v", f"{volume}:/pki", gnutls_image, "sh", "-c",
               f"cat > /pki/tpasswd-{bits}", input_data=entry.encode())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="local browntls-e2e image")
    parser.add_argument("--build-peer", action="store_true", help="build the SRP peer images")
    parser.add_argument("--peer-image", default="browntls-e2e:openssl-srp",
                        help="OpenSSL peer image (also generates the PKI)")
    parser.add_argument("--gnutls-image", default="browntls-e2e:gnutls-srp",
                        help="GnuTLS peer image")
    parser.add_argument("--only", action="append", default=[], help="scenario name")
    args = parser.parse_args(argv)
    selected = [s for s in SCENARIOS if not args.only or s.name in args.only]
    run_id = secrets.token_hex(5)
    network = volume = f"browntls-srp-{run_id}"
    try:
        gnutls = any(sc.peer == "gnutls" for sc in selected)
        if args.build_peer:
            docker("build", "-f", str(PEER_DOCKERFILE), "-t", args.peer_image,
                   str(PEER_CONTEXT), timeout=1800)
            if gnutls:
                docker("build", "-f", str(GNUTLS_DOCKERFILE), "-t", args.gnutls_image,
                       str(PEER_CONTEXT), timeout=1800)
        images = [(args.image, "browntls"), (args.peer_image, "OpenSSL peer")]
        if gnutls:
            images.append((args.gnutls_image, "GnuTLS peer"))
        for tag, what in images:
            if not e2e.image_exists(tag):
                raise RuntimeError(f"{what} image {tag} is missing")
        docker("network", "create", "--label", f"{e2e.LABEL}={run_id}", network)
        docker("volume", "create", "--label", f"{e2e.LABEL}={run_id}", volume)
        docker("run", "--rm", "-v", f"{volume}:/pki", "--entrypoint", "sh", args.peer_image,
               f"{e2e.SHARE}/gen-pki.sh", "/pki", SERVER_NAME, timeout=600)
        if gnutls:
            write_tpasswd(args.gnutls_image, volume, selected)
        for sc in selected:
            run_scenario(sc, args.image, peer_image(sc, args.peer_image, args.gnutls_image),
                         network, volume, run_id)
        return 0
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"SRP e2e failed: {error}", file=sys.stderr)
        return 1
    finally:
        docker("volume", "rm", "-f", volume, check=False)
        docker("network", "rm", network, check=False)


if __name__ == "__main__":
    sys.exit(main())
