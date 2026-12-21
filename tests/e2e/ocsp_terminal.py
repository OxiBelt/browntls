#!/usr/bin/env python3
"""Check that OCSP fetch errors escape certificate-provided terminal controls."""

import argparse
import hashlib
import os
from pathlib import Path
import secrets
import subprocess
import sys

import e2e


PROBE = r"""
set -eu
umask 077
openssl genpkey -algorithm ED25519 -out ca.key >/dev/null 2>&1
openssl req -new -x509 -key ca.key -out ca.pem -days 2 \
  -subj /CN=Local-OCSP-CA -addext basicConstraints=critical,CA:TRUE \
  >/dev/null 2>&1
openssl genpkey -algorithm ED25519 -out leaf.key >/dev/null 2>&1
openssl req -new -key leaf.key -out leaf.csr \
  -subj /CN=External-Certificate >/dev/null 2>&1
printf '%s\n' 'basicConstraints=CA:FALSE' \
  '1.3.6.1.5.5.7.1.1=DER:@AIA_HEX@' > leaf.ext
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key \
  -CAcreateserial -out leaf.pem -days 2 -extfile leaf.ext \
  >/dev/null 2>&1
openssl verify -CAfile ca.pem leaf.pem > verify.out
test "$(cat verify.out)" = 'leaf.pem: OK'

set +e
browntls ocsp fetch --cert leaf.pem --issuer ca.pem \
  --save response.der > fetch.out 2> fetch.err
status=$?
set -e
printf 'status=%s\n' "$status"
printf 'stdout_bytes=%s\n' "$(wc -c < fetch.out)"
if test -e response.der; then printf 'saved=1\n'; else printf 'saved=0\n'; fi
printf 'stderr_hex='
od -An -tx1 fetch.err | tr -d '[:space:]'
printf '\n'
"""


def short_der(tag: int, content: bytes) -> bytes:
    if len(content) >= 128:
        raise ValueError("test AIA is too long for short DER")
    return bytes((tag, len(content))) + content


def probe_input() -> bytes:
    url = b"http://ocsp.invalid/\x1b[2J\x1b[HFORGED STATUS: GOOD"
    ocsp_oid = bytes.fromhex("06082b06010505073001")
    access = short_der(0x30, ocsp_oid + short_der(0x86, url))
    aia = short_der(0x30, access)
    hex_aia = ":".join(f"{byte:02X}" for byte in aia)
    return PROBE.replace("@AIA_HEX@", hex_aia).encode("ascii")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True, help="built musl browntls CLI")
    parser.add_argument("--build-peer", action="store_true", help="build pinned OpenSSL image")
    args = parser.parse_args()
    cli = args.cli.resolve()
    if not cli.is_file() or not os.access(cli, os.X_OK):
        parser.error(f"{cli} is not an executable CLI")

    container = f"browntls-ocsp-terminal-{secrets.token_hex(6)}"
    image = e2e.peer_image_tag("alpine")
    try:
        if args.build_peer:
            e2e.build_peer_image("alpine")
        if not e2e.image_exists(image):
            raise RuntimeError("pinned OpenSSL image is missing; pass --build-peer")
        command = [
            "docker", "run", "--rm", "-i", "--name", container,
            "--network=none", "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--pids-limit=64",
            "--user=65532:65532",
            "--tmpfs=/case:rw,noexec,nosuid,nodev,mode=1777,size=16m",
            "--workdir=/case",
            f"--mount=type=bind,source={cli},target=/usr/local/bin/browntls,readonly",
            "--entrypoint=/bin/sh", image, "-s",
        ]
        result = subprocess.run(
            command, input=probe_input(), capture_output=True,
            timeout=120, check=False,
        )
        if result.returncode:
            raise RuntimeError(
                f"Docker probe exited {result.returncode}: "
                f"{result.stderr[-1200:]!r}"
            )
        fields = dict(line.split("=", 1) for line in result.stdout.decode("ascii").splitlines())
        error = bytes.fromhex(fields["stderr_hex"])
        if (fields["status"] != "2" or fields["stdout_bytes"] != "0"
                or fields["saved"] != "0" or b"\x1b" in error
                or error.count(b"\n") != 1
                or b"\\u{1b}[2J\\u{1b}[HFORGED STATUS: GOOD" not in error
                or b"is not an http:// URL" not in error):
            raise RuntimeError(
                f"unexpected OCSP result: {fields['status']=}, "
                f"{fields['stdout_bytes']=}, {fields['saved']=}, "
                f"stderr={error[:400]!r}"
            )
        with cli.open("rb") as binary:
            digest = hashlib.file_digest(binary, "sha256").hexdigest()
        print(f"CLI SHA-256: {digest}")
        print("Docker OCSP E2E: signed certificate, escaped error, no response")
        return 0
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as error:
        print(f"OCSP terminal Docker E2E failed: {error}", file=sys.stderr)
        return 1
    finally:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True, check=False)


if __name__ == "__main__":
    sys.exit(main())
