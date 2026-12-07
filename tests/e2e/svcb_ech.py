#!/usr/bin/env python3
"""Use BIND HTTPS RDATA to connect to the independent Go ECH server."""

import argparse
import base64
import json
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import e2e
from svcb_dns import BIND_IMAGE, ZONE, collect, run

HERE = Path(__file__).resolve().parent
ORIGIN = "origin.example.test"
PUBLIC = "outer.example.test"
TARGET = "localhost"


def exercise(client, go_image, bind_image):
    label = f"{e2e.LABEL}={secrets.token_hex(8)}"
    server = None
    try:
        with tempfile.TemporaryDirectory(prefix="browntls-svcb-ech-") as temporary:
            local = Path(temporary)
            peer = local / "peer"
            peer.mkdir(mode=0o755)
            run("sh", str(HERE / "peer" / "gen-ech-pki.sh"), str(peer), ORIGIN, PUBLIC)
            run(client, "ech-keygen", "--out", str(peer), "--public-name", PUBLIC)
            for path in peer.iterdir():
                # The directory's parent is private on the host.
                path.chmod(0o644)
            server = run(
                "docker", "create", "--label", label, "--publish", "127.0.0.1::4433",
                go_image, "go-peer", "server", "-listen", ":4433", "-accept", "2",
                "-cert", "/fixtures/inner.pem", "-key", "/fixtures/inner.key",
                "-cert", "/fixtures/public.pem", "-key", "/fixtures/public.key",
                "-ech-config", "/fixtures/ech-config", "-ech-key", "/fixtures/ech-key",
            ).stdout.strip()
            run("docker", "cp", str(peer), f"{server}:/fixtures")
            run("docker", "start", server)
            for _ in range(50):
                logs = run("docker", "logs", server).stdout
                if '"event":"listening"' in logs:
                    break
                time.sleep(0.2)
            else:
                raise RuntimeError(f"Go ECH server did not listen: {logs[-2000:]}")
            port = int(run("docker", "port", server, "4433/tcp").stdout.strip().rsplit(":", 1)[1])
            ech = base64.b64encode((peer / "ech-config-list").read_bytes()).decode("ascii")
            zone = ZONE + f'origin IN HTTPS 1 {TARGET}. alpn=h2 port={port} ech="{ech}"\n'
            # The origin is served on its authority port by the caller's DNS
            # fixture. The alternative port is the published container port.
            query = ((f"{ORIGIN}.", "HTTPS"),)
            rows = collect(bind_image, zone, query)
            (row,) = rows
            rdata = local / "record"
            rdata.write_bytes(bytes.fromhex(row["hex_rdata"]))
            args = [TARGET, str(port), str(peer / "ca.pem"), str(rdata), "ech"]
            valid = run(client, "svcb-client", "tls", ORIGIN, *args)
            if "phase8 reply" not in valid.stdout:
                raise RuntimeError(f"missing successful ECH exchange: {valid.stdout}")
            invalid = run(client, "svcb-client", "tls", "wrong.example.test", *args, check=False)
            if not invalid.returncode or "NotValidForName" not in invalid.stdout + invalid.stderr:
                raise RuntimeError(f"wrong origin did not fail certificate validation: {invalid.stdout}")
            output = run("docker", "logs", server).stdout
            records = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
            if not any(row.get("event") == "connection" and row.get("ech_accepted")
                       and row.get("server_name") == ORIGIN for row in records):
                raise RuntimeError(f"Go did not report ECH acceptance for the origin: {records}")
            print("BIND HTTPS → Go ECH: accepted origin and rejected trusted wrong-origin certificate")
    finally:
        if server:
            run("docker", "rm", "-f", server)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", required=True, type=Path)
    parser.add_argument("--go-image", default=e2e.peer_image_tag("go"))
    parser.add_argument("--bind-image", default=BIND_IMAGE)
    args = parser.parse_args()
    try:
        exercise(str(args.client.resolve()), args.go_image, args.bind_image)
        return 0
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"SVCB ECH integration failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
