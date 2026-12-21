#!/usr/bin/env python3
"""Exercise the OCSP CLI cache across two Docker filesystem identities."""

import argparse
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

import e2e


def run(*args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run(
        ["docker", *args], capture_output=True, timeout=90, check=False,
    )
    if check and result.returncode:
        raise RuntimeError(
            f"docker {args[0]} failed ({result.returncode}): "
            f"{result.stderr[-500:].decode(errors='replace')}"
        )
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True, help="built musl browntls CLI")
    parser.add_argument("--build-peer", action="store_true")
    args = parser.parse_args()
    cli = args.cli.resolve()
    if not cli.is_file():
        parser.error(f"{cli} is not a CLI binary")

    image = e2e.peer_image_tag("alpine")
    container = f"browntls-ocsp-cache-{secrets.token_hex(6)}"

    def shell(uid: int, command: str, *, check: bool = True) -> subprocess.CompletedProcess[bytes]:
        return run(
            "exec", f"--user={uid}:{uid}", "--workdir=/case/victim" if uid == 1002
            else "--workdir=/case", container, "/bin/sh", "-ec", command,
            check=check,
        )

    try:
        if args.build_peer:
            e2e.build_peer_image("alpine")
        if not e2e.image_exists(image):
            raise RuntimeError("pinned Alpine peer image is missing; pass --build-peer")
        run(
            "run", "--rm", "-d", "--name", container, "--network=none",
            "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--pids-limit=64", "--user=65532:65532",
            "--tmpfs=/case:rw,noexec,nosuid,nodev,mode=1777,size=32m",
            "--tmpfs=/probe:rw,exec,nosuid,nodev,mode=1777,size=1m",
            f"--mount=type=bind,source={cli},target=/usr/local/bin/browntls,readonly",
            "--entrypoint=/bin/sh", image, "-c", "sleep 600",
        )
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"OCSP cache Docker E2E failed: {error}", file=sys.stderr)
        run("rm", "-f", container, check=False)
        return 1

    try:
        run("exec", "--user=1002:1002", container, "mkdir", "/case/victim")
        shell(1002, "chmod 700 .; browntls key generate -a ed25519 -o root.key; "
              "browntls key generate -o server.key; "
              "browntls cert self-signed -k root.key -s CN=Root --ca > root.pem; "
              "browntls csr create -k server.key -s CN=localhost "
              "--san localhost,127.0.0.1 -o server.csr; "
              "browntls cert issue --csr server.csr --ca-cert root.pem "
              "--ca-key root.key > server.pem; "
              "browntls ocsp respond --cert server.pem --ca-cert root.pem "
              "--ca-key root.key --status good -o good.der; "
              "printf 'DO NOT OVERWRITE\\n' > important.txt")
        responder = r'''#!/bin/sh
IFS= read -r request || exit 1
printf '%s\n' "$request" >> requests.log
while IFS= read -r line; do
    test "$line" = "$(printf '\r')" && break
done
if test -e pause-next; then
    : > request-waiting
    while test -e pause-next; do sleep 0.1; done
    rm request-waiting
fi
n=$(wc -c < good.der)
printf 'HTTP/1.0 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: %s\r\n\r\n' "$n"
cat good.der
'''
        shell(1002, "cat > /probe/serve <<'SH'\n" + responder + "SH\nchmod 700 /probe/serve")
        run("exec", "-d", "--user=1002:1002", "--workdir=/case/victim",
            container, "nc", "-lk", "-p", "18080", "-e", "/probe/serve")
        time.sleep(0.2)
        fetch = (
            "browntls ocsp fetch --cert server.pem --issuer root.pem "
            "--url http://127.0.0.1:18080/ocsp --cache cache"
        )
        shell(1002, fetch)
        entry = shell(1002, "ls cache/*.ocsp").stdout.decode().strip()
        if not re.fullmatch(r"cache/[0-9a-f]{64}\.ocsp", entry):
            raise RuntimeError("cache filename is not a single digest entry")
        before = shell(1002, "wc -c < requests.log").stdout
        shell(1001, "mkdir shared; chmod 777 shared; "
              f"ln -s /case/victim/important.txt shared/{Path(entry).name}")
        denied = shell(1002, fetch.replace("--cache cache", "--cache /case/shared"), check=False)
        if denied.returncode != 2 or b"shared" not in denied.stderr:
            raise RuntimeError("attacker-writable cache was not rejected")
        if shell(1002, "wc -c < requests.log").stdout != before:
            raise RuntimeError("unsafe cache triggered an HTTP request")
        shell(1002, f"rm {entry}; ln -s /case/victim/important.txt {entry}; "
              f"test \"$(readlink {entry})\" = /case/victim/important.txt; {fetch}; "
              f"test ! -L {entry}; cmp -s {entry} good.der; "
              "test \"$(cat important.txt)\" = 'DO NOT OVERWRITE'")
        shell(1002, f"printf garbage > {entry}; : > pause-next")
        race = subprocess.Popen(
            ["docker", "exec", "--user=1002:1002", "--workdir=/case/victim",
             container, "/bin/sh", "-ec", fetch],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + 10
        while shell(1002, "test -e request-waiting", check=False).returncode != 0:
            if race.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("responder did not pause after the cache lookup")
            time.sleep(0.05)
        shell(1002, f"rm {entry}; ln -s /case/victim/important.txt {entry}; "
              f"test \"$(readlink {entry})\" = /case/victim/important.txt; rm pause-next")
        _, race_error = race.communicate(timeout=30)
        if race.returncode:
            raise RuntimeError(f"racing fetch failed: {race_error[-400:]!r}")
        shell(1002, f"test ! -L {entry}; cmp -s {entry} good.der; "
              "test \"$(cat important.txt)\" = 'DO NOT OVERWRITE'")
        response_len = shell(1002, "wc -c < good.der").stdout.decode().strip()
        print(f"Docker OCSP cache E2E: separate UIDs, unsafe directory rejected "
              f"before HTTP, planted and racing links replaced safely ({response_len} bytes)")
        return 0
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as error:
        print(f"OCSP cache Docker E2E failed: {error}", file=sys.stderr)
        return 1
    finally:
        run("rm", "-f", container, check=False)


if __name__ == "__main__":
    sys.exit(main())
