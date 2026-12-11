"""Compare staged crate archives with crates.io's official sparse index.

`check DIGESTS` prints `publish=<crates>`: the crates of the `sha256sum`
listing that `release_contract.py stage` wrote which are not on crates.io
yet, in listing order. It fails when a version is already there with another
checksum or yanked, so a release can be re-run after a partial upload but
never overwrites or works around a different archive. `verify DIGESTS` waits
until every crate of the listing is in the index with its checksum.
"""

from __future__ import annotations

import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

INDEX = "https://index.crates.io"
MAX_INDEX_BYTES = 4 * 1024 * 1024
LINE = re.compile(r"([0-9a-f]{64})  ((browntls(?:-[a-z]+)?)-([0-9A-Za-z.+-]+)\.crate)\n")


def index_url(crate: str) -> str:
    """The sparse index path of a crate name of four or more characters."""
    if len(crate) < 4 or crate != crate.lower():
        raise ValueError(f"unexpected crate name: {crate}")
    return f"{INDEX}/{crate[:2]}/{crate[2:4]}/{crate}"


def parse_digests(text: str) -> list[tuple[str, str, str]]:
    """Return (crate, version, sha256) for each line of a stage listing."""
    entries = []
    for line in text.splitlines(keepends=True):
        match = LINE.fullmatch(line)
        if match is None:
            raise ValueError(f"malformed digest line: {line!r}")
        digest, _, crate, version = match.groups()
        entries.append((crate, version, digest))
    if not entries or len({crate for crate, _, _ in entries}) != len(entries):
        raise ValueError("the digest listing is empty or names a crate twice")
    if len({version for _, version, _ in entries}) != 1:
        raise ValueError("the digest listing mixes versions")
    return entries


def parse_index(crate: str, data: bytes) -> list[dict[str, object]]:
    items = [json.loads(line) for line in data.decode("utf-8").splitlines() if line]
    if any(not isinstance(item, dict) or item.get("name") != crate
           or not isinstance(item.get("vers"), str) or type(item.get("yanked")) is not bool
           or not isinstance(item.get("cksum"), str)
           or not re.fullmatch(r"[0-9a-f]{64}", item["cksum"])
           for item in items):
        raise RuntimeError(f"crates.io index returned invalid entries for {crate}")
    return items


def fetch(crate: str) -> list[dict[str, object]]:
    url = index_url(crate)
    request = urllib.request.Request(url, headers={"User-Agent": "browntls-release"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            if response.status != 200 or response.geturl() != url:
                raise RuntimeError(f"unexpected response from the crates.io index for {crate}")
            data = response.read(MAX_INDEX_BYTES + 1)
    except urllib.error.HTTPError as error:
        if error.code == 404 and error.geturl() == url:
            return []
        raise
    if not data or len(data) > MAX_INDEX_BYTES:
        raise RuntimeError(f"crates.io index for {crate} is empty or too large")
    return parse_index(crate, data)


def find(items: list[dict[str, object]], version: str) -> dict[str, object] | None:
    matches = [item for item in items if item["vers"] == version]
    if len(matches) > 1:
        raise RuntimeError("crates.io index returned one version twice")
    return matches[0] if matches else None


def state(items: list[dict[str, object]], version: str, digest: str) -> str:
    """`missing`, `published` (same archive) or raise for a conflict."""
    item = find(items, version)
    if item is None:
        return "missing"
    if item["yanked"] is True or item["cksum"] != digest:
        raise RuntimeError("crates.io already has this version yanked or with another checksum")
    return "published"


def main(argv: list[str], fetch=fetch, sleep=time.sleep) -> int:
    if len(argv) != 2 or argv[0] not in {"check", "verify"}:
        print("usage: release_registry.py check|verify DIGESTS", file=sys.stderr)
        return 2
    action, path = argv
    try:
        entries = parse_digests(Path(path).read_text())
        if action == "check":
            missing = [crate for crate, version, digest in entries
                       if state(fetch(crate), version, digest) == "missing"]
            print(f"publish={' '.join(missing)}")
            return 0
        pending = list(entries)
        for attempt in range(10):
            pending = [entry for entry in pending if state(fetch(entry[0]), *entry[1:]) == "missing"]
            if not pending:
                return 0
            sleep(min(2**attempt, 30))
        names = ", ".join(crate for crate, _, _ in pending)
        raise RuntimeError(f"not in the crates.io index after publishing: {names}")
    except (OSError, UnicodeError, ValueError, json.JSONDecodeError, RuntimeError) as error:
        print(error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
