#!/usr/bin/env python3
"""Check failed CLI file operations without rendering untrusted diagnostics."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

from digest_manifest import pinned_ubuntu_image


FORBIDDEN = frozenset([
    *range(0x20), *range(0x7F, 0xA0), 0x061C, 0x200E, 0x200F,
    *range(0x2028, 0x202F), *range(0x2066, 0x206A),
])
# NUL cannot occur in a filename. Keep the final character printable because
# shell command substitution removes trailing newlines.
CONTROL_NAME = "controls-" + "".join(chr(c) for c in sorted(FORBIDDEN - {0})) + "-end"
UNICODE_NAME = "readable-café-한글-雪"
LITERAL_NAME = r"literal-\u{1b}-\n-backslash"
CASE_NAMES = {
    "argv-controls": CONTROL_NAME,
    "glob-controls": CONTROL_NAME,
    "directory-controls": CONTROL_NAME,
    "output-exists": CONTROL_NAME,
    "unicode-name": UNICODE_NAME,
    "literal-name": LITERAL_NAME,
}
LABEL = "org.oxibelt.browntls-cli-diagnostics.run"


def escaped_name(name: str) -> str:
    return "".join(f"\\u{{{ord(c):x}}}" if ord(c) in FORBIDDEN else c for c in name)


def shell_probe() -> bytes:
    def assignment(variable: str, name: str) -> str:
        octal = "".join(f"\\0{byte:03o}" for byte in name.encode("utf-8"))
        return f"{variable}=$(printf '%b' '{octal}')\n"

    script = """umask 077
ulimit -f 32
record() {
    id=$1
    shift
    status=0
    timeout 10 "$@" > "/case/$id.stdout" 2> "/case/$id.stderr" || status=$?
    test "$(wc -c < "/case/$id.stdout")" -le 16384
    test "$(wc -c < "/case/$id.stderr")" -le 16384
    printf '%s\\t%s\\t' "$id" "$status"
    od -An -v -tx1 "/case/$id.stdout" | tr -d ' \\n'
    printf '\\t'
    od -An -v -tx1 "/case/$id.stderr" | tr -d ' \\n'
    printf '\\n'
}
"""
    script += assignment("controls", CONTROL_NAME)
    script += assignment("readable", UNICODE_NAME)
    script += assignment("literal", LITERAL_NAME)
    script += """mkdir argv glob directory output unicode literal
cd /case/argv
ln -s missing-input "$controls"
record argv-controls browntls digest -- "./$controls"
cd /case/glob
ln -s missing-input "$controls"
record glob-controls browntls digest -- ./*
cd /case/directory
mkdir "$controls"
record directory-controls browntls digest -- "./$controls"
cd /case/output
printf original-content > "$controls"
record output-exists browntls rand 0 --output "./$controls"
test "$(cat "$controls")" = original-content
cd /case/unicode
ln -s missing-input "$readable"
record unicode-name browntls digest -- "./$readable"
cd /case/literal
ln -s missing-input "$literal"
record literal-name browntls digest -- "./$literal"
"""
    return script.encode("ascii")


def validate_records(output: bytes) -> tuple[list[dict], list[str]]:
    """Reject missing/malformed cases as well as unsafe command output."""
    records = {}
    for line in output.splitlines():
        fields = line.split(b"\t")
        if len(fields) != 4:
            raise ValueError("probe record must contain four tab-separated fields")
        name = fields[0].decode("ascii")
        if name not in CASE_NAMES or name in records:
            raise ValueError("probe emitted an unknown or duplicate case")
        if not re.fullmatch(rb"[0-9]{1,3}", fields[1]) or any(
            not re.fullmatch(rb"(?:[0-9a-f]{2})*", value) for value in fields[2:]
        ):
            raise ValueError("probe status or hexadecimal output is malformed")
        records[name] = {
            "case": name, "status": int(fields[1]),
            "stdout_hex": fields[2].decode("ascii"),
            "stderr_hex": fields[3].decode("ascii"),
        }
    if set(records) != set(CASE_NAMES):
        raise ValueError("probe did not emit the complete case inventory")

    problems = []
    for name, filename in CASE_NAMES.items():
        record = records[name]
        stderr = bytes.fromhex(record["stderr_hex"])
        if record["status"] != 2:
            problems.append(f"{name}: expected processing exit status 2")
        if record["stdout_hex"]:
            problems.append(f"{name}: processing failure wrote stdout")
        if not stderr.endswith(b"\n") or stderr.count(b"\n") != 1:
            problems.append(f"{name}: expected exactly one trailing LF")
        try:
            text = stderr.decode("utf-8")
        except UnicodeDecodeError:
            problems.append(f"{name}: diagnostic is not UTF-8")
            continue
        if any(ord(c) in FORBIDDEN for c in text.removesuffix("\n")):
            problems.append(f"{name}: diagnostic contains an unescaped control")
        if "./" + escaped_name(filename) not in text:
            problems.append(f"{name}: escaped or readable filename was not preserved")
    return list(records.values()), problems


def docker(args: list[str], *, data: bytes | None = None, timeout: int = 180):
    result = subprocess.run(
        ["docker", *args], input=data, capture_output=True,
        timeout=timeout, check=False,
    )
    if result.returncode:
        raise RuntimeError(
            f"docker {args[0]} exited {result.returncode}; "
            f"stdout_tail_hex={result.stdout[-1200:].hex()}; "
            f"stderr_tail_hex={result.stderr[-1800:].hex()}"
        )
    return result


def cleanup(container: str, image: str, *, run_attempted: bool,
            build_attempted: bool) -> list[str]:
    problems = []
    removals = [(["rm", "-f", container], run_attempted),
                (["image", "rm", image], build_attempted)]
    for args, required in removals:
        try:
            result = subprocess.run(
                ["docker", *args], capture_output=True, timeout=15, check=False,
            )
            if required and result.returncode:
                problems.append(f"docker {args[0]} cleanup exited {result.returncode}")
        except (OSError, subprocess.TimeoutExpired) as error:
            problems.append(f"cleanup failed: {ascii(str(error))}")
    return problems


def probe(cli: Path) -> dict:
    run_id = secrets.token_hex(6)
    image = f"browntls-cli-diagnostics:{run_id}"
    container = f"browntls-cli-diagnostics-{run_id}"
    base = pinned_ubuntu_image()
    build_attempted = run_attempted = False
    try:
        with tempfile.TemporaryDirectory(prefix="browntls-cli-diagnostics-") as directory:
            context = Path(directory)
            shutil.copyfile(cli, context / "browntls")
            with (context / "browntls").open("rb") as binary:
                checksum = hashlib.file_digest(binary, "sha256").hexdigest()
            (context / "Dockerfile").write_text(
                f"FROM {base}\nCOPY --chmod=0555 browntls /usr/local/bin/browntls\n",
                encoding="ascii",
            )
            build_attempted = True
            docker(["build", "--network=none", "--label", f"{LABEL}={run_id}",
                    "--tag", image, str(context)])
        # A timed-out Docker client can leave its container running.
        run_attempted = True
        result = docker([
            "run", "-i", "--name", container, "--label", f"{LABEL}={run_id}",
            "--network=none", "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--pids-limit=32",
            "--memory=64m", "--cpus=1", "--user=65532:65532",
            "--tmpfs=/case:rw,noexec,nosuid,nodev,mode=1777,size=16m",
            "--workdir=/case", "--entrypoint=/bin/sh", image, "-eu", "-s",
        ], data=shell_probe(), timeout=90)
        if result.stderr:
            raise RuntimeError(f"probe emitted unexpected stderr_hex={result.stderr[-1800:].hex()}")
        records, problems = validate_records(result.stdout)
        return {"cli_sha256": checksum, "base_image": base,
                "passed": not problems, "problems": problems, "cases": records}
    finally:
        problems = cleanup(container, image, run_attempted=run_attempted,
                           build_attempted=build_attempted)
        if problems:
            message = "; ".join(problems)
            if sys.exc_info()[0] is None:
                raise RuntimeError(message)
            print(f"CLI diagnostics Docker cleanup failed: {message}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True, help="built browntls CLI")
    args = parser.parse_args(argv)
    try:
        cli = args.cli.resolve(strict=True)
        if not cli.is_file() or not os.access(cli, os.X_OK):
            raise ValueError("--cli must name an executable regular file")
        report = probe(cli)
        print(json.dumps(report, indent=2, ensure_ascii=True))
        return 0 if report["passed"] else 1
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as error:
        print(f"CLI diagnostics Docker E2E failed: {ascii(str(error))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
