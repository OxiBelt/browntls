#!/usr/bin/env python3
"""Qualify authenticated DTLS relay retirement latency in isolated Docker."""

import argparse
import json
import subprocess
import sys

import dtls_cid_route_probe
import e2e


def check_events(output, mode):
    records = e2e.events(output)
    controls = [row for row in records if row.get("event") == "wrong_psk_rejected"]
    metrics = [row for row in records if row.get("event") == "probe_complete"]
    if len(controls) != 1 or controls[0].get("mode") != mode or len(metrics) != 1:
        raise RuntimeError("missing authentication control or probe metrics")
    if controls[0].get("outcome") not in ("tls_rejection", "handshake_timeout"):
        raise RuntimeError("wrong-PSK control has no authentication failure outcome")
    row = metrics[0]
    if (row.get("mode") != mode or row.get("attackers") != 64
            or row.get("authenticated_sessions") != 65
            or row.get("malformed_records_sent") != 64 or row.get("relay_live") is not True):
        raise RuntimeError("probe session, burst, or liveness contract failed")
    for field, limit in (("baseline_us", 100_000), ("burst_us", 500_000),
                         ("recovery_us", 100_000)):
        value = row.get(field)
        if type(value) is not int or not 0 < value <= limit:
            raise RuntimeError(f"{mode} {field} exceeds contract: {value}")
    return row


def run_case(image, arch, mode):
    suite = e2e.Suite("dtls-relay-starvation", "DTLS relay retirement latency",
                      "browntls", "alpine", frozenset())
    with e2e.Run(arch, suite, image) as run:
        result = e2e.docker(
            "run", "--rm", "--name", run.next_name(mode), *run.label(),
            "--network", run.network, "--platform", arch.platform,
            *e2e.qemu_env(arch), image, "dtls-relay-starvation-probe", mode,
            timeout=180, check=False,
        )
        # Only this schema contains public diagnostics. Preserve it even on
        # threshold failure; credentials and wire data never enter output.
        for row in e2e.events(result.stdout):
            if row.get("event") in ("wrong_psk_rejected", "probe_complete", "error"):
                print(json.dumps(row, sort_keys=True), flush=True)
        if result.returncode:
            raise RuntimeError(f"{mode} probe exited {result.returncode}")
        return check_events(result.stdout, mode)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="browntls-e2e:dtls-relay-starvation-probe")
    parser.add_argument("--arch", choices=e2e.ARCHES, default="amd64")
    args = parser.parse_args()
    dtls_cid_route_probe.image_revision(args.image)
    for mode in ("blocking", "tokio"):
        run_case(args.image, e2e.ARCHES[args.arch], mode)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (e2e.DockerError, RuntimeError, OSError, ValueError,
            subprocess.CalledProcessError) as error:
        print(f"DTLS relay starvation probe failed: {error}", file=sys.stderr)
        sys.exit(1)
