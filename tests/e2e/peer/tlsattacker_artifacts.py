"""Fetch and verify the locked Java inputs for the TLS-PWD Docker peer."""

import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


CENTRAL = "https://repo.maven.apache.org/maven2"
MIRROR = "https://maven-central.storage-download.googleapis.com/maven2"
MANIFEST = Path(__file__).with_name("tlsattacker-pwd.artifacts")
DIRECTORIES = ("lib", "sources")
TRANSIENT_CURL_ERRORS = {5, 6, 7, 18, 28, 52, 55, 56}


def read_manifest(path):
    artifacts = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) != 3:
            raise ValueError(f"{path.name}:{number}: expected digest, bundle path and Maven path")
        digest, destination, remote = fields
        parts = remote.split("/")
        if (not re.fullmatch(r"[a-f0-9]{64}", digest)
                or not re.fullmatch(r"(lib|sources)/[A-Za-z0-9_.+-]+\.jar", destination)
                or any(part in {".", ".."} or not re.fullmatch(r"[A-Za-z0-9_.+-]+", part)
                       for part in parts)
                or parts[-1] != Path(destination).name
                or destination in artifacts):
            raise ValueError(f"{path.name}:{number}: invalid or duplicate artifact")
        artifacts[destination] = digest, remote
    if {Path(name).parent.name for name in artifacts} != set(DIRECTORIES):
        raise ValueError(f"{path.name}: expected runtime and source artifacts")
    return artifacts


def verify_file(path, expected):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{path.name}: expected a regular file")
    with path.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != expected:
            raise ValueError(f"{path.name}: SHA-256 mismatch")


def verify(bundle, artifacts):
    if bundle.is_symlink() or {path.name for path in bundle.iterdir()} != set(DIRECTORIES):
        raise ValueError("expected exactly lib and sources in the artifact bundle")
    for directory in DIRECTORIES:
        path = bundle / directory
        if path.is_symlink() or not path.is_dir():
            raise ValueError(f"{directory}: expected a directory")
        expected = {name for name in artifacts if name.startswith(f"{directory}/")}
        actual = {f"{directory}/{entry.name}" for entry in path.iterdir()}
        if actual != expected:
            raise ValueError(f"{directory}: missing {sorted(expected - actual)}, "
                             f"unexpected {sorted(actual - expected)}")
        for name in sorted(expected):
            verify_file(bundle / name, artifacts[name][0])


def download(url, path, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ValueError("TLS-PWD artifact fetch deadline expired")
    result = subprocess.run(
        ["curl", "--disable", "--proto", "=https", "--fail", "--silent", "--show-error",
         "--connect-timeout", "5", "--max-time", f"{max(0.001, min(20, remaining)):.3f}",
         "--output", str(path), "--write-out", "%{http_code}", url],
        stdout=subprocess.PIPE, text=True, check=False,
    )
    status = int(result.stdout) if result.stdout.isdecimal() else 0
    if result.returncode == 0 and status == 200:
        return
    diagnostic = f"{url}: HTTP {status or 'unavailable'}, curl exit {result.returncode}"
    if (status == 429 or 500 <= status <= 599
            or (status in {0, 200} and result.returncode in TRANSIENT_CURL_ERRORS)):
        raise ConnectionError(diagnostic)
    raise ValueError(diagnostic)


def fetch(bundle, artifacts):
    if bundle.exists() or bundle.is_symlink():
        raise ValueError(f"{bundle}: fetch destination already exists")
    deadline = time.monotonic() + 300
    base = CENTRAL
    with tempfile.TemporaryDirectory(dir=bundle.parent) as temporary:
        staging = Path(temporary) / "bundle"
        staging.mkdir()
        for directory in DIRECTORIES:
            (staging / directory).mkdir()
        for name, (digest, remote) in artifacts.items():
            path = staging / name
            try:
                download(f"{base}/{remote}", path, deadline)
            except ConnectionError as error:
                if base == MIRROR:
                    raise
                print(f"{error}. Switching TLS-PWD artifacts to the Maven Central mirror.",
                      file=sys.stderr, flush=True)
                base = MIRROR
                download(f"{base}/{remote}", path, deadline)
            verify_file(path, digest)
        staging.rename(bundle)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("fetch", "verify"))
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    try:
        artifacts = read_manifest(MANIFEST)
        if args.command == "fetch":
            fetch(args.bundle, artifacts)
        else:
            verify(args.bundle, artifacts)
    except (OSError, ValueError) as error:
        parser.exit(1, f"TLS-PWD artifacts: {error}\n")


if __name__ == "__main__":
    main()
