#!/usr/bin/env python3
"""Qualify RFC 6961 (status_request_v2, ocsp_multi) against the pinned wolfSSL.

TLS 1.2 only, as the extension. browntls staples a response for each
certificate of a three-level chain to a wolfSSL client that verifies them
all (a revoked intermediate must make it refuse), and verifies, under a
revocation policy covering the whole chain, what a wolfSSL server staples
(without status_request_v2 the intermediate has no evidence and the
handshake must fail).
"""

import argparse
import secrets
import subprocess
import sys

import e2e
from extern_psk import records, run, start_server, wait_server

PEER_DOCKERFILE = e2e.E2E_DIR / "peer" / "wolfssl.Dockerfile"
PEER_CONTEXT = PEER_DOCKERFILE.parent
PORT = "4433"
SERVER_NAME = "tls-server.test"
REQUEST = "RFC 6961 ocsp_multi interoperability"
REPLY = REQUEST[::-1]
PKI = "/pki"

# (name, browntls role, intermediate response, browntls client sends
# status_request_v2, expected outcome)
CASES = (
    ("staple", "server", "inter", True, "ok"),
    ("staple-revoked", "server", "inter-revoked", True, "revoked"),
    ("verify", "client", "inter", True, "ok"),
    ("verify-without-v2", "client", "inter", False, "unknown"),
)


def browntls_command(role, intermediate, status_request_v2):
    """The browntls-e2e command line of one case."""
    common = ["--tls", "1.2"]
    if role == "server":
        return ["server", "--listen", f"0.0.0.0:{PORT}", "--cert", f"{PKI}/chain.pem",
                "--key", f"{PKI}/server.key", *common, "--status-request-v2",
                "--ocsp-staple", f"{PKI}/leaf.ocsp",
                "--ocsp-staple", f"{PKI}/{intermediate}.ocsp"]
    command = ["client", "--connect", f"{SERVER_NAME}:{PORT}", "--server-name", SERVER_NAME,
               "--ca", f"{PKI}/root.pem", *common, "--revocation-full-chain",
               "--message", REQUEST, "--expect-reply", REPLY]
    if status_request_v2:
        command.append("--status-request-v2")
    return command


def wolfssl_command(role, intermediate):
    """The wolfssl-ocsp-multi command line of one case."""
    if role == "server":
        return ["wolfssl-ocsp-multi", "server", "0.0.0.0", PORT, f"{PKI}/chain.pem",
                f"{PKI}/server.key", f"{PKI}/root.pem", f"{PKI}/leaf.ocsp",
                f"{PKI}/{intermediate}.ocsp"]
    return ["wolfssl-ocsp-multi", "client", SERVER_NAME, PORT, f"{PKI}/root.pem"]


def check(brown_role, outcome, brown_output, wolf_output):
    """Raises unless both peers report what the case expects."""
    connections = [r for r in records(brown_output) if r.get("event") == "connection"]
    errors = " ".join(r.get("message", "") for r in records(brown_output)
                      if r.get("event") == "error")
    if outcome == "ok":
        if len(connections) != 1:
            raise RuntimeError(f"browntls {brown_role} did not complete one handshake")
        record = connections[0]
        if (record.get("role") != brown_role or record.get("version") != "TLSv1_2" or
                record.get("sent") != (REQUEST if brown_role == "client" else REPLY) or
                record.get("received") != (REPLY if brown_role == "client" else REQUEST)):
            raise RuntimeError(f"browntls {brown_role} did not exchange data over TLS 1.2")
        if brown_role == "client" and (record.get("revocation") != "Good" or
                                       record.get("peer_certificates") != 2):
            raise RuntimeError("browntls client did not establish the chain's revocation status")
        if "with status_request_v2 ocsp_multi" not in wolf_output:
            raise RuntimeError("wolfSSL did not verify the exchange")
    elif outcome == "revoked":
        if connections or "BadCertificateStatusResponse" not in errors:
            raise RuntimeError("browntls server did not see the revoked intermediate refused")
        if "handshake failed" not in wolf_output:
            raise RuntimeError("wolfSSL accepted a revoked intermediate")
    elif outcome == "unknown":
        if connections or "UnknownRevocationStatus" not in errors:
            raise RuntimeError("browntls client accepted an intermediate without evidence")
    else:
        raise ValueError(outcome)


def scenario(image, wolf_image, network, volume, case, suffix):
    name, brown_role, intermediate, status_request_v2, outcome = case
    brown = browntls_command(brown_role, intermediate, status_request_v2)
    wolf = wolfssl_command("client" if brown_role == "server" else "server", intermediate)
    server_image, server_command = (image, brown) if brown_role == "server" else (wolf_image, wolf)
    client_image, client_command = (wolf_image, wolf) if brown_role == "server" else (image, brown)
    container = f"browntls-ocsp-multi-{suffix}"
    server = start_server(server_image, network, volume, server_command, container)
    try:
        wait_server(server)
        result = run("docker", "run", "--rm", "--name", f"{container}-client", "--network",
                     network, "-v", f"{volume}:/pki:ro", client_image, *client_command,
                     timeout=45, check=False)
        server_out, _ = server.communicate(timeout=45)
        client_out = result.stdout.decode("utf-8", "replace")
        server_out = server_out.decode("utf-8", "replace")
        brown_output, wolf_output = ((server_out, client_out) if brown_role == "server"
                                     else (client_out, server_out))
        check(brown_role, outcome, brown_output, wolf_output)
        print(f"{name}: browntls-as-{brown_role} {outcome}", flush=True)
    finally:
        if server.poll() is None:
            server.kill()
            server.communicate()
        run("docker", "rm", "-f", container, check=False)
        run("docker", "rm", "-f", f"{container}-client", check=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="local browntls-e2e image")
    parser.add_argument("--build-peer", action="store_true", help="build pinned wolfSSL peer")
    parser.add_argument("--peer-image", default="browntls-e2e:wolfssl-ocsp-multi")
    args = parser.parse_args()
    run_id = secrets.token_hex(5)
    network, volume = f"browntls-ocsp-{run_id}", f"browntls-ocsp-{run_id}"
    try:
        if args.build_peer:
            run("docker", "build", "-f", str(PEER_DOCKERFILE), "-t", args.peer_image,
                str(PEER_CONTEXT), timeout=1800)
        if not e2e.image_exists(args.image):
            raise RuntimeError(f"browntls image {args.image} is missing")
        if not e2e.image_exists(args.peer_image):
            raise RuntimeError(f"wolfSSL image {args.peer_image} is missing; pass --build-peer")
        run("docker", "network", "create", "--label", f"{e2e.LABEL}={run_id}", network)
        run("docker", "volume", "create", "--label", f"{e2e.LABEL}={run_id}", volume)
        run("docker", "run", "--rm", "-v", f"{volume}:/pki", "--entrypoint", "sh",
            args.peer_image, "/usr/local/share/browntls-e2e/gen-ocsp-pki.sh", "/pki",
            SERVER_NAME, timeout=600)
        for case in CASES:
            scenario(args.image, args.peer_image, network, volume, case,
                     f"{case[0]}-{run_id}")
        return 0
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"RFC 6961 e2e failed: {error}", file=sys.stderr)
        return 1
    finally:
        run("docker", "volume", "rm", "-f", volume, check=False)
        run("docker", "network", "rm", network, check=False)


if __name__ == "__main__":
    sys.exit(main())
