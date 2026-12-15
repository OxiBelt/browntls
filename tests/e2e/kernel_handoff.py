#!/usr/bin/env python3
"""Run the unbuffered kernel-handoff TCP boundary test in local Docker."""

import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import sys


REPO_ROOT = Path(__file__).resolve().parents[2]
IMAGE = (
    "alpine:3.24@sha256:"
    "f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
)
TEST = "a_trailing_nonrequesting_key_update_hands_off_over_tcp"


def test_binary() -> Path:
    build = subprocess.run(
        [
            "cargo", "test", "--locked", "-p", "browntls-tokio", "--test",
            "kernel_handoff_unbuffered", "--target", "x86_64-unknown-linux-musl",
            "--no-run", "--message-format=json",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=1200,
        check=False,
    )
    if build.returncode:
        raise RuntimeError(f"Cargo test build failed:\n{build.stderr[-3000:]}")
    executables = [
        item["executable"]
        for line in build.stdout.splitlines()
        if (item := json.loads(line)).get("reason") == "compiler-artifact"
        and item["target"]["name"] == "kernel_handoff_unbuffered"
        and item.get("executable")
    ]
    if len(executables) != 1:
        raise RuntimeError(f"expected one handoff test executable, got {len(executables)}")
    binary = Path(executables[0]).resolve(strict=True)
    if not binary.is_file():
        raise RuntimeError(f"handoff test binary is missing: {binary}")
    return binary


def main() -> int:
    container = f"browntls-kernel-handoff-{secrets.token_hex(6)}"
    try:
        binary = test_binary()
        command = [
            "docker", "run", "--rm", "--name", container,
            "--network=none", "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--pids-limit=64",
            "--user=65532:65532",
            f"--mount=type=bind,source={binary},target=/handoff-test,readonly",
            "--entrypoint=/handoff-test", IMAGE, TEST, "--exact", "--nocapture",
        ]
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=180, check=False
        )
        if result.returncode:
            raise RuntimeError(
                f"Docker handoff test exited {result.returncode}:\n"
                f"{result.stdout[-1200:]}\n{result.stderr[-1800:]}"
            )
        with binary.open("rb") as test_file:
            checksum = hashlib.file_digest(test_file, "sha256").hexdigest()
        print(f"Handoff test binary SHA-256: {checksum}")
        print(f"Docker image: {IMAGE}")
        print(result.stdout, end="")
        return 0
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as error:
        print(f"Kernel handoff Docker E2E failed: {error}", file=sys.stderr)
        return 1
    finally:
        try:
            subprocess.run(
                ["docker", "rm", "-f", container], capture_output=True,
                timeout=15, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            print(f"Kernel handoff Docker cleanup failed: {error}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
