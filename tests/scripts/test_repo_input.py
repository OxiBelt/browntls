"""Regression tests for bounded repository check inputs."""

from pathlib import Path, PurePosixPath
import os
import subprocess
import tempfile
import unittest
from unittest import mock

from repo_input import (
    InputError, MAX_FILE_BYTES, MAX_TOTAL_BYTES, ReadBudget, read_regular,
    tracked_files,
)


class RepoInputTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def test_inventory_keeps_modes_and_staged_additions(self):
        regular = self.root / "notice.md"
        regular.write_text("hello")
        subprocess.run(["git", "-C", str(self.root), "add", "notice.md"], check=True)
        self.assertEqual(
            [(PurePosixPath("notice.md"), "100644")],
            [(entry.path, entry.mode) for entry in tracked_files(self.root)],
        )
        if hasattr(os, "symlink"):
            link = self.root / "link.md"
            try:
                link.symlink_to("notice.md")
            except (OSError, NotImplementedError):
                return
            subprocess.run(["git", "-C", str(self.root), "add", "link.md"], check=True)
            modes = {entry.path: entry.mode for entry in tracked_files(self.root)}
            self.assertEqual("120000", modes[PurePosixPath("link.md")])

    def test_file_and_total_limits(self):
        name = PurePosixPath("input.md")
        path = self.root / name
        path.write_bytes(b"x" * MAX_FILE_BYTES)
        budget = ReadBudget()
        self.assertEqual(MAX_FILE_BYTES, len(read_regular(self.root, name, budget)))
        self.assertEqual(MAX_FILE_BYTES, budget.used)
        path.write_bytes(b"x" * (MAX_FILE_BYTES + 1))
        with self.assertRaisesRegex(InputError, "input exceeds"):
            read_regular(self.root, name, budget)
        path.write_bytes(b"x")
        with self.assertRaisesRegex(InputError, "total input exceeds"):
            read_regular(self.root, name, ReadBudget(MAX_TOTAL_BYTES))
        nearly_full = ReadBudget(MAX_TOTAL_BYTES - 1)
        path.write_bytes(b"xy")
        with mock.patch("repo_input.os.open", side_effect=AssertionError("opened")):
            with self.assertRaisesRegex(InputError, "total input exceeds"):
                read_regular(self.root, name, nearly_full)
        self.assertEqual(MAX_TOTAL_BYTES, nearly_full.used)

    def test_symlink_and_nonregular_inputs_fail_without_reading(self):
        name = PurePosixPath("input.md")
        self.root.joinpath(name).mkdir()
        with self.assertRaisesRegex(InputError, "not a regular file"):
            read_regular(self.root, name, ReadBudget())
        self.root.joinpath(name).rmdir()
        try:
            self.root.joinpath(name).symlink_to("/dev/zero")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        with self.assertRaisesRegex(InputError, "symbolic link"):
            read_regular(self.root, name, ReadBudget())

    def test_repository_escape_fails(self):
        with self.assertRaisesRegex(InputError, "escapes"):
            read_regular(self.root, PurePosixPath("../outside"), ReadBudget())

    def test_symlinked_parent_escape_is_a_diagnostic(self):
        with tempfile.TemporaryDirectory() as outside:
            Path(outside, "input.md").write_text("x")
            try:
                (self.root / "alias").symlink_to(outside, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            with self.assertRaisesRegex(InputError, "cannot read regular input"):
                read_regular(self.root, PurePosixPath("alias/input.md"), ReadBudget())


if __name__ == "__main__":
    unittest.main()
