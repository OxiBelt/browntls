"""Fail-closed validation and resource cleanup for the CLI Docker harness."""

import contextlib
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import cli_diagnostics as harness


def records(*, changed=None, omitted=()):
    changed = changed or {}
    lines = []
    for name, filename in harness.CASE_NAMES.items():
        if name in omitted:
            continue
        status, stdout, stderr = changed.get(name, (
            2, b"", ("open ./" + harness.escaped_name(filename) + ": refused\n").encode(),
        ))
        lines.append(f"{name}\t{status}\t{stdout.hex()}\t{stderr.hex()}\n".encode())
    return b"".join(lines)


class ValidationTests(unittest.TestCase):
    def test_complete_safe_failure_records_pass(self):
        cases, problems = harness.validate_records(records())
        self.assertEqual(len(harness.CASE_NAMES), len(cases))
        self.assertEqual([], problems)

    def test_missing_duplicate_unknown_and_malformed_records_fail(self):
        first = records().splitlines(keepends=True)[0]
        for output in (
            b"", records(omitted=("glob-controls",)), records() + first,
            records() + b"unknown\t2\t\t00\n",
            records().replace(b"\t2\t", b"\tzero\t", 1),
            records().replace(b"\t2\t\t", b"\t2\t0\t", 1),
        ):
            with self.subTest(output=output[:30]):
                with self.assertRaises(ValueError):
                    harness.validate_records(output)

    def test_false_success_and_unsafe_or_changed_diagnostics_fail(self):
        name = "unicode-name"
        expected = ("open ./" + harness.UNICODE_NAME + ": refused\n").encode()
        cases = (
            (0, b"", expected),
            (2, b"unexpected output", expected),
            (2, b"", expected[:-1]),
            (2, b"", expected + b"\n"),
            (2, b"", expected.replace(b"open ", b"open \x1b[2J")),
            (2, b"", expected.replace(b"open ", "open \u202e".encode())),
            (2, b"", expected.replace(b"open ", "open \u2028".encode())),
            (2, b"", expected.replace(b"open ", b"open \xff")),
            (2, b"", b"open ./different-name: refused\n"),
        )
        for case in cases:
            with self.subTest(status=case[0], stderr_hex=case[2].hex()):
                _, problems = harness.validate_records(records(changed={name: case}))
                self.assertTrue(problems)

    def test_raw_control_name_and_double_escaped_literal_fail(self):
        for name, stderr in (
            ("argv-controls", ("open ./" + harness.CONTROL_NAME + ": refused\n").encode()),
            ("literal-name", ("open ./" + harness.LITERAL_NAME.replace("\\", "\\\\")
                              + ": refused\n").encode()),
        ):
            _, problems = harness.validate_records(records(changed={name: (2, b"", stderr)}))
            self.assertTrue(problems)


class CleanupTests(unittest.TestCase):
    def test_both_exact_resources_are_attempted_after_first_cleanup_timeout(self):
        complete = subprocess.CompletedProcess([], 0, b"", b"")
        with mock.patch.object(harness.subprocess, "run", side_effect=[
            subprocess.TimeoutExpired("docker rm", 15), complete,
        ]) as run:
            problems = harness.cleanup("own-container", "own-image", run_attempted=True,
                                       build_attempted=True)
        self.assertEqual(1, len(problems))
        self.assertEqual(
            [["docker", "rm", "-f", "own-container"],
             ["docker", "image", "rm", "own-image"]],
            [call.args[0] for call in run.call_args_list],
        )

    def test_failure_to_remove_known_resources_is_reported(self):
        with mock.patch.object(harness.subprocess, "run", return_value=
                               subprocess.CompletedProcess([], 1, b"", b"error")):
            self.assertEqual(2, len(harness.cleanup("c", "i", run_attempted=True,
                                                  build_attempted=True)))


class ProbeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.cli = Path(temporary.name) / "browntls"
        self.cli.write_bytes(b"fixture binary")
        self.cli.chmod(0o755)

    def test_build_run_and_record_failures_still_attempt_cleanup(self):
        complete = subprocess.CompletedProcess([], 0, records(), b"")
        for effects, expected_ran, expected_built in (
            ([RuntimeError("build failed")], False, True),
            ([complete, subprocess.TimeoutExpired("docker run", 90)], True, True),
            ([complete, subprocess.CompletedProcess([], 0, b"", b"")], True, True),
        ):
            with self.subTest(ran=expected_ran, built=expected_built):
                with mock.patch.object(harness, "docker", side_effect=effects), \
                        mock.patch.object(harness, "cleanup", return_value=[]) as cleanup:
                    with self.assertRaises((RuntimeError, subprocess.TimeoutExpired, ValueError)):
                        harness.probe(self.cli)
                self.assertEqual(1, cleanup.call_count)
                self.assertEqual({"run_attempted": expected_ran,
                                  "build_attempted": expected_built},
                                 cleanup.call_args.kwargs)

    def test_unexpected_probe_stderr_is_rejected(self):
        complete = subprocess.CompletedProcess([], 0, records(), b"unexpected warning")
        with mock.patch.object(harness, "docker", return_value=complete), \
                mock.patch.object(harness, "cleanup", return_value=[]):
            with self.assertRaisesRegex(RuntimeError, "unexpected stderr_hex"):
                harness.probe(self.cli)

    def test_cleanup_error_cannot_turn_into_success(self):
        complete = subprocess.CompletedProcess([], 0, records(), b"")
        with mock.patch.object(harness, "docker", return_value=complete), \
                mock.patch.object(harness, "cleanup", return_value=["cleanup refused"]):
            with self.assertRaisesRegex(RuntimeError, "cleanup refused"):
                harness.probe(self.cli)

    def test_primary_failure_is_retained_when_cleanup_also_fails(self):
        output = io.StringIO()
        with mock.patch.object(harness, "docker", side_effect=RuntimeError("build failed")), \
                mock.patch.object(harness, "cleanup", return_value=["cleanup refused"]), \
                contextlib.redirect_stderr(output):
            with self.assertRaisesRegex(RuntimeError, "build failed"):
                harness.probe(self.cli)
        self.assertIn("cleanup refused", output.getvalue())

    def test_main_returns_failure_without_rendering_docker_control_bytes(self):
        error = RuntimeError("unexpected \x1b[2J\nsecond line")
        output = io.StringIO()
        with mock.patch.object(harness, "probe", side_effect=error), \
                contextlib.redirect_stderr(output):
            self.assertEqual(1, harness.main(["--cli", str(self.cli)]))
        self.assertNotIn("\x1b", output.getvalue())
        self.assertEqual(1, output.getvalue().count("\n"))


if __name__ == "__main__":
    unittest.main()
