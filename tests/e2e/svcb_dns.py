#!/usr/bin/env python3
"""Query deterministic HTTPS and SVCB records from an isolated BIND 9 fixture.

The JSON output is a DNS wire-format oracle for the separate Rust integration
tests; no application code or resolver behavior is exercised here.
"""

import argparse
import json
import re
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import e2e

BIND_IMAGE = (
    "internetsystemsconsortium/bind9@"
    "sha256:978201d91548ec63c3b1c1befd5e6a3c9fa127f79f9058fd82d8e3493fe90ce1"
)

ZONE = """$ORIGIN example.test.
$TTL 60
@ IN SOA ns.example.test. hostmaster.example.test. ( 1 60 60 60 60 )
  IN NS ns.example.test.
ns IN A 192.0.2.53
alias IN HTTPS 0 service.example.test.
service IN HTTPS 1 . alpn="h2,h3" port=8443 ipv4hint=192.0.2.10
service IN HTTPS 2 . alpn="h3" port=9443
_dtls._udp IN SVCB 1 dtls.example.test. alpn="dtls" port=5684
dtls IN A 192.0.2.20
"""

NAMED_CONF = """options {
  directory "/tmp";
  listen-on { 127.0.0.1; };
  listen-on-v6 { none; };
  recursion no;
  dnssec-validation no;
  allow-query { any; };
  pid-file "/tmp/named.pid";
};
zone "example.test" { type master; file "/tmp/example.test.zone"; };
"""

QUERIES = (
    ("alias.example.test.", "HTTPS"),
    ("service.example.test.", "HTTPS"),
    ("_dtls._udp.example.test.", "SVCB"),
)
ANSWER = re.compile(
    r"^(\S+)\s+\d+\s+\S+\s+(HTTPS|SVCB|TYPE64|TYPE65)\s+\\#\s+(\d+)\s+([0-9A-Fa-f ]+)$"
)


def run(*args, input_data=None, timeout=30, check=True):
    result = subprocess.run(args, input=input_data, capture_output=True, text=True,
                            timeout=timeout, check=False)
    if check and result.returncode:
        raise RuntimeError(f"{args[:2]} exited {result.returncode}: "
                           f"{(result.stderr + result.stdout)[-2000:]}")
    return result


def parse_answers(output, queried_name, queried_type):
    answers = []
    for line in output.splitlines():
        match = ANSWER.match(line.strip())
        if not match:
            continue
        owner, rr_type, length, rdata = match.groups()
        rr_type = {"TYPE64": "SVCB", "TYPE65": "HTTPS"}.get(rr_type, rr_type)
        rdata = "".join(rdata.split())
        if rr_type != queried_type:
            continue
        if len(rdata) % 2 or len(rdata) != int(length) * 2:
            raise RuntimeError(f"invalid generic RDATA length from dig: {line}")
        answers.append({"queried_name": queried_name, "owner": owner,
                        "type": rr_type, "hex_rdata": rdata.lower()})
    if not answers:
        raise RuntimeError(f"no generic {queried_type} answers returned for {queried_name}: {output[-1000:]}")
    return answers


def query_container(container, name, rr_type):
    output = run("docker", "exec", container, "dig", "@127.0.0.1", "+time=2", "+tries=1",
                 "+noall", "+answer", "+unknownformat", name, rr_type).stdout
    return parse_answers(output, name, rr_type)


def collect(bind_image, zone_text=ZONE, queries=QUERIES):
    run_id = secrets.token_hex(6)
    name = f"browntls-svcb-{run_id}"
    label = f"{e2e.LABEL}={run_id}"
    container = None
    try:
        with tempfile.TemporaryDirectory(prefix="browntls-svcb-") as temp:
            directory = Path(temp)
            config = directory / "named.conf"
            zone = directory / "example.test.zone"
            config.write_text(NAMED_CONF)
            zone.write_text(zone_text)
            container = run("docker", "create", "--name", name, "--label", label,
                            "--network", "none", "--entrypoint", "named",
                            bind_image, "-g", "-n", "1", "-c", "/tmp/named.conf").stdout.strip()
            run("docker", "cp", str(config), f"{container}:/tmp/named.conf")
            run("docker", "cp", str(zone), f"{container}:/tmp/example.test.zone")
            run("docker", "start", container)
            run("docker", "exec", container, "named-checkconf", "/tmp/named.conf")
            run("docker", "exec", container, "named-checkzone", "example.test",
                "/tmp/example.test.zone")
            # named is the container's main process; wait for its DNS socket.
            for attempt in range(30):
                ready = run("docker", "exec", container, "dig", "@127.0.0.1",
                            "+time=1", "+tries=1", "+short", "example.test", "SOA",
                            check=False)
                if ready.returncode == 0:
                    break
                time.sleep(0.2)
            else:
                logs = run("docker", "logs", container, check=False)
                detail = (logs.stdout + logs.stderr)[-1500:]
                raise RuntimeError(f"BIND fixture did not become ready: {detail}")
            records = []
            for queried_name, rr_type in queries:
                records.extend(query_container(container, queried_name, rr_type))
            return records
    except RuntimeError as error:
        if container:
            logs = run("docker", "logs", container, check=False)
            raise RuntimeError(f"{error}\n{(logs.stdout + logs.stderr)[-2500:]}") from error
        raise
    finally:
        if container:
            run("docker", "rm", "-f", container, check=False)


def tsv(records):
    """The lines BROWNTLS_SVCB_DNS_TSV names: query, owner, type, RDATA."""
    return "".join(
        "\t".join((r["queried_name"], r["owner"], r["type"], r["hex_rdata"])) + "\n"
        for r in records)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind-image", default=BIND_IMAGE,
                        help="local BIND 9 image (default: %(default)s)")
    parser.add_argument("--tsv", action="store_true",
                        help="print the tab-separated lines the Rust test reads, not JSON")
    args = parser.parse_args()
    try:
        records = collect(args.bind_image)
        if args.tsv:
            sys.stdout.write(tsv(records))
        else:
            print(json.dumps(records, sort_keys=True))
        return 0
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"SVCB DNS oracle failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
