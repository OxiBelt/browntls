"""Regression coverage for the third-party patch notice check."""

import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location(
    "check_peer_notices", Path(__file__).with_name("check_peer_notices.py")
)
CHECKER = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = CHECKER
SPEC.loader.exec_module(CHECKER)

PATCHED = "tests/e2e/peer/patched"
NOTICE = """# Notice

- Upstream: Example TLS, <https://example.test/tls>
- Version: 1.2.3
- Licence: BSD-3-Clause
- Copyright: Copyright 2020 Example authors
"""


class PeerNoticeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def write(self, name, text="x\n", *, track=True):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        if track:
            subprocess.run(["git", "-C", str(self.root), "add", "--", name], check=True)
        return path

    def messages(self):
        return [item.render() for item in CHECKER.scan_repository(self.root)]

    def complete(self, project="example", licence="LICENSE"):
        self.write(f"{PATCHED}/{project}/fix.patch")
        self.write(f"{PATCHED}/{project}/{licence}")
        self.write(f"{PATCHED}/{project}/NOTICE.md", NOTICE)

    def test_complete_directory_passes(self):
        self.complete()
        self.complete("other", "COPYING")
        self.complete("third", "COPYING.LGPL")
        self.assertEqual(self.messages(), [])

    def test_license_spelling_is_accepted(self):
        self.complete()
        self.write(f"{PATCHED}/example/NOTICE.md", NOTICE.replace("Licence", "License"))
        self.assertEqual(self.messages(), [])

    def test_patch_outside_patched_directory_is_refused(self):
        self.write("tests/e2e/peer/fix.patch")
        self.write("crates/browntls-core/src/fix.diff")
        messages = self.messages()
        self.assertEqual(len(messages), 2)
        self.assertTrue(all("belong in tests/e2e/peer/patched/" in m for m in messages))

    def test_untracked_patch_is_ignored(self):
        self.write("tests/e2e/peer/fix.patch", track=False)
        self.assertEqual(self.messages(), [])

    def test_file_directly_under_patched_is_refused(self):
        self.write(f"{PATCHED}/fix.patch")
        self.assertIn("a directory per upstream project", self.messages()[0])

    def test_missing_licence_text(self):
        self.write(f"{PATCHED}/example/fix.patch")
        self.write(f"{PATCHED}/example/NOTICE.md", NOTICE)
        self.assertEqual(len(self.messages()), 1)
        self.assertIn("no upstream licence text", self.messages()[0])

    def test_licence_text_in_a_subdirectory_does_not_count(self):
        self.write(f"{PATCHED}/example/fix.patch")
        self.write(f"{PATCHED}/example/NOTICE.md", NOTICE)
        self.write(f"{PATCHED}/example/sub/LICENSE")
        self.assertIn("no upstream licence text", self.messages()[0])

    def test_missing_notice(self):
        self.write(f"{PATCHED}/example/fix.patch")
        self.write(f"{PATCHED}/example/LICENSE")
        self.assertIn("no NOTICE.md", self.messages()[0])

    def test_tracked_notice_symlink_is_rejected_before_reading(self):
        self.complete()
        name = f"{PATCHED}/example/NOTICE.md"
        (self.root / name).unlink()
        try:
            (self.root / name).symlink_to("/dev/zero")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        subprocess.run(["git", "-C", str(self.root), "add", "--", name], check=True)
        self.assertIn("symbolic link", self.messages()[0])

    def test_oversized_regular_notice_is_rejected(self):
        self.complete()
        self.write(f"{PATCHED}/example/NOTICE.md", "x" * (1_048_576 + 1))
        self.assertIn("input exceeds 1048576 bytes", self.messages()[0])

    def test_notice_fields_are_required(self):
        self.complete()
        self.write(f"{PATCHED}/example/NOTICE.md", NOTICE.replace("- Copyright:", "Copyright:")
                   .replace("- Version: 1.2.3", "- Version:"))
        messages = self.messages()
        self.assertEqual(len(messages), 2)
        self.assertIn("'- Copyright: ...'", messages[0])
        self.assertIn("'- Version: ...'", messages[1])

    def test_main_reports_problems(self):
        self.write("fix.patch")
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            status = CHECKER.main(["--repo-root", str(self.root)])
        self.assertEqual(status, 1)
        self.assertIn("1 problem(s)", stderr.getvalue())

    def test_main_passes_clean_repository(self):
        self.complete()
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            status = CHECKER.main(["--repo-root", str(self.root)])
        self.assertEqual(status, 0)
        self.assertIn("ok", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
