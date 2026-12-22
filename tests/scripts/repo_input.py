"""Bound reads of contributor-controlled repository check inputs."""

from __future__ import annotations

import os
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


MAX_FILE_BYTES = 1 << 20
MAX_TOTAL_BYTES = 64 << 20
MAX_INDEX_BYTES = 4 << 20
MAX_TRACKED_FILES = 10_000
MAX_DIAGNOSTICS = 1_000


class InputError(ValueError):
    """A repository input cannot be inspected safely or exceeds a budget."""


@dataclass(frozen=True)
class TrackedFile:
    path: PurePosixPath
    mode: str

    @property
    def is_symlink(self) -> bool:
        return self.mode == "120000"


@dataclass
class ReadBudget:
    used: int = 0

    def charge(self, size: int) -> None:
        if self.used + size > MAX_TOTAL_BYTES:
            self.used = MAX_TOTAL_BYTES
            raise InputError(f"total input exceeds {MAX_TOTAL_BYTES} bytes")
        self.used += size


def tracked_files(repo_root: Path) -> list[TrackedFile]:
    """Read a capped Git index inventory, including modes and staged additions."""
    process = subprocess.Popen(
        ["git", "-C", str(repo_root), "ls-files", "--stage", "-z", "--"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    assert process.stdout is not None
    try:
        with process.stdout:
            output = process.stdout.read(MAX_INDEX_BYTES + 1)
        if len(output) > MAX_INDEX_BYTES:
            raise InputError(f"tracked-file inventory exceeds {MAX_INDEX_BYTES} bytes")
        if process.wait() != 0:
            raise InputError("cannot inventory tracked files")
    except BaseException:
        if process.poll() is None:
            process.kill()
        process.wait()
        raise
    entries: list[TrackedFile] = []
    for item in output.split(b"\0"):
        if not item:
            continue
        metadata, separator, name = item.partition(b"\t")
        parts = metadata.split()
        if not separator or len(parts) != 3 or parts[2] != b"0":
            raise InputError("tracked-file inventory has an unresolved entry")
        path = PurePosixPath(name.decode("utf-8", "surrogateescape"))
        entries.append(TrackedFile(path, parts[0].decode("ascii")))
        if len(entries) > MAX_TRACKED_FILES:
            raise InputError(f"tracked-file inventory exceeds {MAX_TRACKED_FILES} files")
    return sorted(entries, key=lambda entry: entry.path)


def read_regular(repo_root: Path, name: PurePosixPath | Path, budget: ReadBudget) -> bytes:
    """Read a contained regular working-tree file without an unbounded read.

    A static checkout is the trust boundary. POSIX no-follow and nonblocking
    flags also close common final-component replacement and FIFO races.
    """
    relative = Path(name)
    if relative.is_absolute() or ".." in relative.parts:
        raise InputError("input path escapes the repository")
    root = repo_root.resolve()
    path = root / relative
    remaining = MAX_TOTAL_BYTES - budget.used
    if remaining <= 0:
        raise InputError(f"total input exceeds {MAX_TOTAL_BYTES} bytes")
    try:
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            raise InputError("input is a symbolic link")
        if not stat.S_ISREG(mode):
            raise InputError("input is not a regular file")
        path.resolve(strict=True).relative_to(root)
        size = path.stat().st_size
        if size > MAX_FILE_BYTES:
            raise InputError(f"input exceeds {MAX_FILE_BYTES} bytes")
        if size > remaining:
            budget.charge(size)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        flags |= getattr(os, "O_BINARY", 0)
        descriptor = os.open(path, flags)
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise InputError("input is not a regular file")
            with os.fdopen(descriptor, "rb", closefd=False) as handle:
                data = handle.read(min(MAX_FILE_BYTES, remaining) + 1)
        finally:
            os.close(descriptor)
    except (OSError, RuntimeError) as error:
        raise InputError(f"cannot read regular input: {error}") from error
    if len(data) > MAX_FILE_BYTES:
        raise InputError(f"input exceeds {MAX_FILE_BYTES} bytes")
    budget.charge(len(data))
    return data
