#!/usr/bin/env python3
"""Check digest manifest filename boundaries against GNU sha256sum in Docker."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys


REPO_ROOT = Path(__file__).resolve().parents[2]
UBUNTU_DOCKERFILE = REPO_ROOT / "tests/e2e/peer/ubuntu.Dockerfile"
PROBE = r"""
umask 077
printf source-content > a
printf target-content > b
target_sum=$(sha256sum b)
target_sum=${target_sum%% *}
injected=$(printf 'a\n%s  b' "$target_sum")
mixed=$(printf 'mix\nreturn\rslash\\')
raw=$(printf 'raw-\377')
printf source-content > "$injected"
printf source-content > "$mixed"
printf source-content > "$raw"

browntls digest "$injected" > single.manifest
sha256sum -- "$injected" > single.expected
cmp single.manifest single.expected
test "$(wc -l < single.manifest)" -eq 1
sha256sum --check --strict single.manifest > single.checked
test "$(wc -l < single.checked)" -eq 1

browntls digest "$injected" "$mixed" "$raw" > batch.manifest
sha256sum -- "$injected" "$mixed" "$raw" > batch.expected
cmp batch.manifest batch.expected
test "$(wc -l < batch.manifest)" -eq 3
sha256sum --check --strict batch.manifest > batch.checked
test "$(wc -l < batch.checked)" -eq 3
printf 'digest manifest Docker E2E: one escaped record per input; GNU strict check passed\n'
"""


def pinned_ubuntu_image() -> str:
    dockerfile = UBUNTU_DOCKERFILE.read_text(encoding="utf-8")
    bases = [line.split()[1] for line in dockerfile.splitlines()
             if line.startswith("FROM ")]
    if len(bases) != 1 or not re.fullmatch(
        r"ubuntu:\d{2}\.\d{2}@sha256:[0-9a-f]{64}", bases[0]
    ):
        raise ValueError("Ubuntu peer Dockerfile must have one digest-pinned base")
    return bases[0]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True, help="built browntls CLI")
    args = parser.parse_args()
    cli = args.cli.resolve()
    if not cli.is_file() or not os.access(cli, os.X_OK):
        parser.error(f"{cli} is not an executable CLI")

    container = f"browntls-digest-manifest-{secrets.token_hex(6)}"
    try:
        image = pinned_ubuntu_image()
        docker = [
            "docker", "run", "--rm", "-i", "--name", container,
            "--network=none", "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--pids-limit=64",
            "--user=65532:65532",
            "--tmpfs=/case:rw,noexec,nosuid,nodev,mode=1777,size=16m",
            "--workdir=/case",
            f"--mount=type=bind,source={cli},target=/usr/local/bin/browntls,readonly",
            "--entrypoint=/bin/sh", image, "-eu", "-s",
        ]
        result = subprocess.run(
            docker, input=PROBE.encode("ascii"), capture_output=True,
            timeout=180, check=False,
        )
        if result.returncode:
            raise RuntimeError(
                f"Docker probe exited {result.returncode}: "
                f"{result.stdout[-1200:].decode('utf-8', 'backslashreplace')} "
                f"{result.stderr[-1800:].decode('utf-8', 'backslashreplace')}"
            )
        with cli.open("rb") as binary:
            cli_sha256 = hashlib.file_digest(binary, "sha256").hexdigest()
        print(f"CLI SHA-256: {cli_sha256}")
        print(f"Docker image: {image}")
        print(result.stdout.decode("utf-8", "backslashreplace"), end="")
        return 0
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as error:
        print(f"Digest manifest Docker E2E failed: {error}", file=sys.stderr)
        return 1
    finally:
        try:
            subprocess.run(
                ["docker", "rm", "-f", container], capture_output=True,
                timeout=15, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            print(f"Digest manifest Docker cleanup failed: {error}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
