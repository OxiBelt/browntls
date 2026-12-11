#!/usr/bin/env python3
"""Keep third-party code changed for the end-to-end peers under a notice.

The Docker end-to-end tests patch some independent TLS implementations
(tests/e2e/README.md). Every patch, and any other modified upstream source,
lives in a directory of its own under `PATCHED`, one per upstream project,
which must also hold:

- the upstream licence text, as `LICENSE` or `COPYING` (optionally with a
  suffix, such as `COPYING.LGPL`); and
- `NOTICE.md`, with the list items `- Upstream:`, `- Version:`,
  `- Licence:` and `- Copyright:` naming where the code comes from, which
  release or revision it is, its licence and its copyright holders.

A Git-tracked `.patch` or `.diff` file anywhere else is refused, so a patch
cannot be added without its notice. Those directories are outside every
crate, so no published package carries them.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


PATCHED = PurePosixPath("tests/e2e/peer/patched")
PATCH_SUFFIXES = (".patch", ".diff")
LICENCE_FILE = re.compile(r"^(?:LICENSE|COPYING)(?:[.-][A-Za-z0-9.-]+)?$")
NOTICE = "NOTICE.md"
# Each field is a list item of NOTICE.md; "License" is accepted as well.
FIELDS = ("Upstream", "Version", "Licence", "Copyright")


@dataclass(frozen=True, order=True)
class Diagnostic:
    path: str
    line: int
    message: str

    def render(self) -> str:
        return f"{self.path}:{self.line}: {self.message}"


def _tracked_files(repo_root: Path) -> list[PurePosixPath]:
    result = subprocess.run(
        ["git", "-C", str(repo_root), "ls-files", "-z"],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return sorted(
        PurePosixPath(value.decode("utf-8", "surrogateescape"))
        for value in result.stdout.split(b"\0")
        if value
    )


def _field_pattern(field: str) -> re.Pattern[str]:
    name = "Licen[cs]e" if field == "Licence" else field
    return re.compile(rf"^[ ]{{0,3}}[-*+][ ]+{name}:[ ]*\S")


def missing_fields(notice: str) -> list[str]:
    """The fields of `FIELDS` that `notice` has no list item for."""
    lines = notice.splitlines()
    return [
        field for field in FIELDS
        if not any(_field_pattern(field).match(line) for line in lines)
    ]


def check(repo_root: Path, files: list[PurePosixPath]) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    directories: dict[PurePosixPath, set[str]] = {}
    for name in files:
        inside = PATCHED in name.parents
        if inside:
            relative = name.relative_to(PATCHED)
            if len(relative.parts) < 2:
                diagnostics.append(Diagnostic(
                    str(name), 1,
                    f"put third-party code in a directory per upstream project under {PATCHED}/",
                ))
                continue
            directory = PATCHED / relative.parts[0]
            if len(relative.parts) == 2:
                directories.setdefault(directory, set()).add(relative.parts[1])
            else:
                directories.setdefault(directory, set())
        elif name.suffix in PATCH_SUFFIXES:
            diagnostics.append(Diagnostic(
                str(name), 1,
                f"patches belong in {PATCHED}/<project>/ beside the upstream licence "
                f"and {NOTICE}",
            ))
    for directory, names in sorted(directories.items()):
        if not any(LICENCE_FILE.match(n) for n in names):
            diagnostics.append(Diagnostic(
                str(directory), 1,
                "no upstream licence text (LICENSE or COPYING) in this directory",
            ))
        if NOTICE not in names:
            diagnostics.append(Diagnostic(
                str(directory), 1, f"no {NOTICE} naming upstream, version, licence and copyright",
            ))
            continue
        path = directory / NOTICE
        try:
            text = (repo_root / path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            diagnostics.append(Diagnostic(str(path), 1, f"cannot read: {error}"))
            continue
        for field in missing_fields(text):
            diagnostics.append(Diagnostic(
                str(path), 1, f"missing the list item '- {field}: ...'",
            ))
    return sorted(diagnostics)


def scan_repository(repo_root: Path) -> list[Diagnostic]:
    repo_root = repo_root.resolve()
    return check(repo_root, _tracked_files(repo_root))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(__doc__ or "").split("\n\n", maxsplit=1)[0]
    )
    parser.add_argument("--repo-root", type=Path, default=Path("."),
                        help="repository root (default: current directory)")
    args = parser.parse_args(argv)
    diagnostics = scan_repository(args.repo_root)
    for diagnostic in diagnostics:
        print(diagnostic.render(), file=sys.stderr)
    if diagnostics:
        print(f"{len(diagnostics)} problem(s) with third-party notices", file=sys.stderr)
        return 1
    print("third-party patch notices: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
