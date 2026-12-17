"""Pack cross-compiled test executables, and run them on the target machine.

The riscv64 workspace tests are built on an x86-64 runner
(`cargo test --no-run --message-format=json`) and run on the RISE riscv64
runner, where building them would take hours:

* riscv64gc-unknown-linux-gnu: on both runners' hosts, whose checkouts are
  at the same path (`CROSS_TESTS_WORK=$GITHUB_WORKSPACE`);
* riscv64gc-unknown-linux-musl: inside the Alpine container of
  scripts/ci/musl-container.sh, whose checkout is at /work in both.

The paths that the build bakes into the executables
(`env!("CARGO_MANIFEST_DIR")`, `CARGO_BIN_EXE_*`) are thus the same where
the tests run.

    cross-tests.py pack <cargo JSON messages> <archive>
    cross-tests.py run <archive>

`pack` stores every executable that the build produced (test harnesses and
the binaries the tests start) with a manifest naming, for each test
harness, the package directory that `cargo test` would run it in. `run`
unpacks them in place and runs each harness in turn, as `cargo test` does,
and fails if any harness fails. Doctests are not cross-compiled; the native
x86-64 and aarch64 jobs run them.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

# The checkout: /work in the musl container, else CROSS_TESTS_WORK.
WORK = Path(os.environ.get("CROSS_TESTS_WORK", "/work"))
MANIFEST = "cross-tests.json"


def pack(messages: Path, archive: Path) -> None:
    harnesses = []
    executables = set()
    for line in messages.read_text().splitlines():
        message = json.loads(line)
        if message.get("reason") != "compiler-artifact" or not message.get("executable"):
            continue
        executable = Path(message["executable"])
        executables.add(executable)
        if message["profile"]["test"]:
            harnesses.append({
                "name": f'{message["target"]["name"]} ({message["target"]["kind"][0]})',
                "executable": str(executable.relative_to(WORK)),
                "cwd": str(Path(message["manifest_path"]).parent.relative_to(WORK)),
            })
    if not harnesses:
        raise ValueError("the build produced no test executables")
    harnesses.sort(key=lambda harness: harness["executable"])
    manifest = (json.dumps(harnesses, indent=1) + "\n").encode()
    with tarfile.open(archive, "w") as tar:
        info = tarfile.TarInfo(f"target/{MANIFEST}")
        info.size = len(manifest)
        info.mode = 0o644
        tar.addfile(info, io.BytesIO(manifest))
        for executable in sorted(executables):
            tar.add(executable, arcname=str(executable.relative_to(WORK)))
    print(f"packed {len(harnesses)} test executables, {len(executables)} executables in all")


def run(archive: Path) -> int:
    with tarfile.open(archive) as tar:
        tar.extractall(WORK, filter="tar")
    archive.unlink()
    harnesses = json.loads((WORK / "target" / MANIFEST).read_text())
    failed = []
    for harness in harnesses:
        print(f"::group::{harness['name']}: {harness['executable']}", flush=True)
        status = subprocess.run([WORK / harness["executable"]], cwd=WORK / harness["cwd"]).returncode
        print("::endgroup::", flush=True)
        if status != 0:
            print(f"::error::{harness['name']} failed with status {status}", flush=True)
            failed.append(harness["name"])
    print(f"{len(harnesses) - len(failed)} of {len(harnesses)} test executables passed")
    for name in failed:
        print(f"failed: {name}")
    return 1 if failed else 0


def main() -> int:
    if len(sys.argv) == 4 and sys.argv[1] == "pack":
        pack(Path(sys.argv[2]), Path(sys.argv[3]))
        return 0
    if len(sys.argv) == 3 and sys.argv[1] == "run":
        return run(Path(sys.argv[2]))
    usage = next(part for part in __doc__.split("\n\n") if "cross-tests.py pack" in part)
    print(usage, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
