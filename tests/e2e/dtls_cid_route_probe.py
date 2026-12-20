#!/usr/bin/env python3
"""Run the opt-in DTLS ECH split CID route ownership probe in Docker."""

import argparse
import re
import subprocess
import sys

import dtls_split
import e2e


def image_revision(image):
    """Require the image's source revision to match this checkout."""
    revision = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=e2e.REPO_ROOT,
        text=True, capture_output=True, check=True,
    ).stdout.strip()
    built = e2e.docker(
        "image", "inspect", "-f",
        '{{ index .Config.Labels "org.opencontainers.image.revision" }}', image,
    ).stdout.strip()
    if built != revision:
        raise RuntimeError(f"{image} revision label differs from checkout HEAD")
    built_source = e2e.docker(
        "image", "inspect", "-f",
        '{{ index .Config.Labels "org.oxibelt.browntls-e2e.source-sha256" }}', image,
    ).stdout.strip()
    if built_source != e2e.e2e_source_digest():
        raise RuntimeError(f"{image} source digest differs from the current Rust source")


def server_command():
    return ["dtls-route-probe", "server", "--listen", f"127.0.0.1:{dtls_split.PORT}",
            "--cert", "/pki/ecdsa-p256/server.pem",
            "--key", "/pki/ecdsa-p256/server.key", "--ech-backend",
            "--dtls-cid-routing-key", dtls_split.CID_KEY, "--tls", "1.3"]


def client_command(forged_cid, expected):
    return ["dtls-route-probe", "client", "--connect", f"front:{dtls_split.PORT}",
            "--server-name", dtls_split.INNER, "--ca", "/pki/ecdsa-p256/ca.pem",
            "--ech-config-list", "/pki/ech-inner/ech-config-list", "--tls", "1.3",
            "--control", "front:4448", "--forged-cid", forged_cid,
            "--expect-final", expected]


def check_events(output, forged_cid, expected):
    """Require each causal stage once; avoid printing CID values on failure."""
    events = e2e.events(output)
    names = [row.get("event") for row in events]
    required = ["sessions_ready", "b_paused_at_a_port", "forged_sent",
                "a_canceled", "first_path_opened", "probe_complete"]
    if forged_cid == "old-a" and expected == "blocked":
        required.append("forged_path_opened")
    if any(names.count(name) != 1 for name in required):
        raise RuntimeError(f"probe event sequence incomplete: {names}")
    if expected == "success" and "forged_path_opened" in names:
        raise RuntimeError("forged CID unexpectedly opened a forwarded path")
    order = [names.index(name) for name in required if name != "forged_path_opened"]
    if order != sorted(order):
        raise RuntimeError(f"probe event order is inconsistent: {names}")
    if "forged_path_opened" in required and not (
        names.index("first_path_opened") < names.index("forged_path_opened")
        < names.index("probe_complete")
    ):
        raise RuntimeError("forged path opened outside the migration sequence")
    rows = {row["event"]: row for row in events if row.get("event") in required}
    ready = rows["sessions_ready"]
    if not ready.get("a_addr") or ready.get("a_cid_len") != 16 or ready.get("ech") != "Accepted":
        raise RuntimeError("probe did not establish A with ECH and a routed CID")
    if rows["b_paused_at_a_port"].get("addr") != ready["a_addr"]:
        raise RuntimeError("B was not paused at A's former address")
    if (rows["forged_sent"].get("cid_mode") != forged_cid
            or rows["forged_sent"].get("cid_matches_old") != (forged_cid == "old-a")):
        raise RuntimeError("probe sent the wrong CID mode")
    sent = rows["forged_sent"]
    if not sent.get("c_addr") or sent["c_addr"] == ready["a_addr"]:
        raise RuntimeError("C did not use an independent UDP address")
    final = rows["probe_complete"]
    if final.get("expected") != expected or final.get("final_reachable") != (expected == "success"):
        raise RuntimeError("final migration result differs from requested outcome")
    if (final.get("b_rebound_addr") != ready["a_addr"]
            or not final.get("b_final_addr")
            or final["b_final_addr"] in (ready["a_addr"], sent["c_addr"])):
        raise RuntimeError("probe did not establish B's distinct migration addresses")
    if forged_cid == "old-a" and expected == "blocked" and rows["forged_path_opened"].get("opened") != 2:
        raise RuntimeError("old A CID did not consume a forwarded path slot")
    if rows["first_path_opened"].get("opened") != 1:
        raise RuntimeError("B's first migration path did not open")
    if final.get("opened") != 2 or (expected == "blocked" and final.get("rejected", 0) <= 0):
        raise RuntimeError("front path counters do not establish the expected outcome")
    return final


def failure_summary(output):
    """Keep outcomes and errors while excluding recorded connection IDs."""
    records = e2e.events(output)
    final = next((row for row in records if row.get("event") == "probe_complete"), {})
    outcome = {key: final.get(key) for key in
               ("final_reachable", "expected", "opened", "rejected")}
    errors = [row.get("message", "") for row in records if row.get("event") == "error"]
    errors = [re.sub(r"\b[0-9a-fA-F]{16,}\b", "[CID]", message) for message in errors]
    return outcome, errors


def run_case(image, arch, forged_cid, expected):
    suite = e2e.Suite("dtls-cid-route-probe", "DTLS ECH split CID route probe",
                      "browntls", "alpine", frozenset())
    with e2e.Run(arch, suite, image) as run:
        dtls_split.provision(run, "psk")
        names = {role: run.next_name(f"{forged_cid}-{role}")
                 for role in ("backend", "relay", "front", "client")}
        common = [*run.label(), "--network", run.network]
        platform = ["--platform", run.arch.platform, *e2e.qemu_env(run.arch)]
        volume = ["-v", f"{run.volume}:/pki:ro"]
        e2e.docker("run", "-d", "--name", names["backend"], *common,
                   "--network-alias", e2e.SERVER_ALIAS, *volume, *platform,
                   image, *server_command(), timeout=45)
        dtls_split.wait_log(names["backend"], '"event":"listening"')
        dtls_split._run_container(
            run, names["relay"], dtls_split.relay_command("psk", True),
            network=f"container:{names['backend']}",
        )
        dtls_split.wait_log(names["relay"], '"event":"listening"')
        front = dtls_split.front_command("psk", True, cid=True)
        front[front.index("--backend") + 1] = (
            f"{dtls_split.INNER}={e2e.SERVER_ALIAS}:{dtls_split.RELAY_PORT}"
        )
        e2e.docker("run", "-d", "--name", names["front"], *common,
                   "--network-alias", "front", *volume, *platform,
                   image, *front, timeout=45)
        dtls_split.wait_log(names["front"], '"event":"listening"')
        client = e2e.docker(
            "run", "--rm", "--name", names["client"], *common,
            *volume, *platform, image, *client_command(forged_cid, expected),
            timeout=150, check=False,
        )
        if client.returncode:
            events = [row.get("event") for row in e2e.events(client.stdout)]
            outcome, errors = failure_summary(client.stdout)
            raise RuntimeError(
                f"{forged_cid}: client exited {client.returncode}; "
                f"events={events}; outcome={outcome}; errors={errors}"
            )
        final = check_events(client.stdout, forged_cid, expected)
        for role in ("backend", "relay", "front"):
            running = e2e.docker("inspect", "-f", "{{.State.Running}}",
                                 names[role], check=False).stdout.strip()
            logs = e2e.docker("logs", names[role], check=False)
            if running != "true" or "panicked at" in logs.stdout + logs.stderr:
                raise RuntimeError(f"{role} exited or panicked during the probe")
        return final


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="browntls-e2e:dtls-route-probe")
    parser.add_argument("--arch", choices=e2e.ARCHES, default="amd64")
    parser.add_argument("--expect-old", choices=("blocked", "success"), default="blocked")
    args = parser.parse_args()
    if not e2e.image_exists(args.image):
        raise RuntimeError(f"missing probe image {args.image}; build with e2e.py build --route-probe")
    image_revision(args.image)
    if not e2e.image_exists(dtls_split.PEER_IMAGE):
        e2e.build_peer_image("alpine")
    arch = e2e.ARCHES[args.arch]
    control = run_case(args.image, arch, "mutated", "success")
    print(f"unknown-CID control: B migrated; paths opened={control['opened']}, "
          f"refused={control['rejected']}", flush=True)
    observed = run_case(args.image, arch, "old-a", args.expect_old)
    print(f"old-A CID: B migration {args.expect_old}; paths opened={observed['opened']}, "
          f"refused={observed['rejected']}", flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (e2e.DockerError, RuntimeError, OSError, ValueError,
            subprocess.CalledProcessError) as error:
        print(f"DTLS CID route probe failed: {error}", file=sys.stderr)
        sys.exit(1)
