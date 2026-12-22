#!/usr/bin/env python3
"""Reject revoked chains when the E2E client also requires CT evidence."""

import argparse
import json
import sys
from dataclasses import dataclass

import e2e

NAME = "tls-server.test"
MESSAGE = "ct revocation probe"
REPLY = MESSAGE[::-1]
SHARE = e2e.SHARE


@dataclass(frozen=True)
class Case:
    name: str
    tls: str
    intermediate: str | None
    revocation: bool
    ct: bool
    outcome: str
    mode: str = ""
    status_v2: bool = False
    tampered_ct: bool = False


CASES = (
    Case("revocation-control", "1.3", "inter-revoked", True, False, "Revoked"),
    Case("ct-control", "1.3", "inter-revoked", False, True, "none"),
    Case("combined-revoked", "1.3", "inter-revoked", True, True, "Revoked"),
    Case("combined-missing", "1.3", None, True, True, "UnknownRevocationStatus"),
    Case("combined-good", "1.3", "inter", True, True, "Good"),
    Case("combined-bad-ct", "1.3", "inter", True, True,
         "InsufficientTransparency", tampered_ct=True),
    Case("tls12-revoked", "1.2", "inter-revoked", True, True, "Revoked",
         status_v2=True),
    Case("tls12-good", "1.2", "inter", True, True, "Good", status_v2=True),
    Case("tls12-missing", "1.2", "inter", True, True, "UnknownRevocationStatus"),
    *(Case(f"{mode}-{status}", "1.3", "inter" if status == "good"
           else "inter-revoked", True, True, "Good" if status == "good"
           else "Revoked", mode=f"--{mode}")
      for mode in ("async", "unbuffered") for status in ("good", "revoked")),
    *(Case(f"{mode}-bad-ct", "1.3", "inter", True, True,
           "InsufficientTransparency", mode=f"--{mode}", tampered_ct=True)
      for mode in ("async", "unbuffered")),
)


def command(case: Case, role: str) -> list[str]:
    if role == "server":
        cmd = ["server", "--listen", "0.0.0.0:4433", "--cert", "/pki/ocsp/chain.pem",
               "--key", "/pki/ocsp/server.key", "--tls", case.tls,
               "--ocsp-staple", "/pki/ocsp/leaf.ocsp", "--transparency-info",
               "/pki/ct/tampered-list.bin" if case.tampered_ct else
               "/pki/ct/scts-list.bin"]
        if case.intermediate is not None:
            cmd += ["--ocsp-staple", f"/pki/ocsp/{case.intermediate}.ocsp"]
        if case.status_v2:
            cmd.append("--status-request-v2")
        return cmd
    cmd = ["client", "--connect", f"{NAME}:4433", "--server-name", NAME,
           "--ca", "/pki/ocsp/root.pem", "--tls", case.tls,
           "--message", MESSAGE, "--expect-reply", REPLY]
    if case.revocation:
        cmd.append("--revocation-full-chain")
    if case.ct:
        for log in ("p256", "ed25519"):
            cmd += ["--ct-log", f"/pki/ct/{log}-id.bin,/pki/ct/{log}-spki.der"]
        cmd += ["--ct-min-scts", "2"]
    if case.status_v2:
        cmd.append("--status-request-v2")
    if case.mode:
        cmd.append(case.mode)
    return cmd


def check(case: Case, client: e2e.Container) -> None:
    rows = [json.loads(line) for line in client.stdout.splitlines()
            if line.startswith("{")]
    connections = [row for row in rows if row.get("event") == "connection"]
    version = "TLSv1_2" if case.tls == "1.2" else "TLSv1_3"
    io = {"--async": "async", "--unbuffered": "tokio-unbuffered"}.get(case.mode)
    if case.outcome in ("Good", "none"):
        if client.exit_code != 0 or len(connections) != 1:
            raise RuntimeError(f"{case.name}: expected one successful exchange: {client.stdout}")
        row = connections[0]
        if (row.get("version") != version or row.get("io") != io or
                row.get("sent") != MESSAGE or row.get("received") != REPLY or
                row.get("revocation") != case.outcome or
                row.get("peer_certificates") != 2 or
                (case.ct and not case.mode and
                 row.get("transparency") != "scts=2,logs=2,inclusion=0")):
            raise RuntimeError(f"{case.name}: missing application or policy proof: {row}")
    elif (client.exit_code is None or client.exit_code == 0 or connections or
          not any(row.get("event") == "error" and
                  case.outcome in row.get("message", "") for row in rows)):
        raise RuntimeError(f"{case.name}: expected {case.outcome} refusal: {client.stdout}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="browntls-e2e:amd64")
    parser.add_argument("--build-peer", action="store_true")
    args = parser.parse_args()
    if args.build_peer:
        e2e.build_peer_image("go-ext")
    suite = e2e.Suite("ct-revocation", "CT and OCSP fixtures", "browntls",
                      "go-ext", frozenset())
    with e2e.Run(e2e.ARCHES["amd64"], suite, args.image) as run:
        e2e.docker("run", "--rm", *run.label(), "-v", f"{run.volume}:/pki",
                   "--entrypoint", "sh", run.peer, f"{SHARE}/gen-ocsp-pki.sh",
                   "/pki/ocsp", NAME)
        e2e.docker("run", "--rm", *run.label(), "-v", f"{run.volume}:/pki",
                   "--entrypoint", "python3", run.peer, "-I", f"{SHARE}/ct-logs.py",
                   "/pki/ocsp/server.pem", "/pki/ocsp/inter.pem", "/pki/ct")
        status = e2e.docker("run", "--rm", *run.label(), "-v", f"{run.volume}:/pki:ro",
                            "--entrypoint", "openssl", run.peer, "ocsp", "-respin",
                            "/pki/ocsp/inter-revoked.ocsp", "-text", "-noverify")
        if "Cert Status: revoked" not in status.stdout:
            raise RuntimeError("the intermediate OCSP control is not revoked")
        for case in CASES:
            server = run.start_server(args.image, command(case, "server"), {}, NAME)
            try:
                if not run.wait_for_log(server, "listening", 20):
                    raise RuntimeError(f"{case.name}: server did not start")
                client = run.run_client(args.image, command(case, "client"), {})
                check(case, client)
                print(f"{case.name}: {case.outcome}", flush=True)
            finally:
                run.finish_server(server, 5)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, e2e.DockerError) as error:
        print(f"CT and revocation Docker E2E failed: {error}", file=sys.stderr)
        sys.exit(1)
