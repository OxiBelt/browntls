import hashlib
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from peer import tlsattacker_artifacts as artifacts


class TlsAttackerArtifactsTests(unittest.TestCase):
    def setUp(self):
        self.bundle = Path(self.enterContext(TemporaryDirectory())) / "bundle"
        self.contents = b"pinned test artifact"
        digest = hashlib.sha256(self.contents).hexdigest()
        self.entries = {
            "lib/test.jar": (digest, "org/test/test.jar"),
            "sources/test-sources.jar": (digest, "org/test/test-sources.jar"),
        }

    def download(self, argv, **kwargs):
        Path(argv[argv.index("--output") + 1]).write_bytes(self.contents)
        return subprocess.CompletedProcess(argv, 0, stdout="200")

    def test_rate_limit_switches_remaining_downloads_to_mirror(self):
        def transfer(argv, **kwargs):
            if argv[-1].startswith(artifacts.CENTRAL):
                return subprocess.CompletedProcess(argv, 22, stdout="429")
            return self.download(argv, **kwargs)

        with patch.object(subprocess, "run", side_effect=transfer) as run:
            artifacts.fetch(self.bundle, self.entries)
        urls = [call.args[0][-1] for call in run.call_args_list]
        self.assertEqual(urls, [
            f"{artifacts.CENTRAL}/org/test/test.jar",
            f"{artifacts.MIRROR}/org/test/test.jar",
            f"{artifacts.MIRROR}/org/test/test-sources.jar",
        ])
        artifacts.verify(self.bundle, self.entries)

    def test_both_sources_fail_without_publishing_a_bundle(self):
        with patch.object(subprocess, "run",
                          return_value=subprocess.CompletedProcess([], 22, stdout="503")):
            with self.assertRaises(ConnectionError):
                artifacts.fetch(self.bundle, self.entries)
        self.assertFalse(self.bundle.exists())
        self.assertEqual(list(self.bundle.parent.iterdir()), [])

    def test_hash_mismatch_fails_without_using_mirror(self):
        self.contents = b"wrong bytes"
        with patch.object(subprocess, "run", side_effect=self.download) as run:
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                artifacts.fetch(self.bundle, self.entries)
        run.assert_called_once()
        self.assertFalse(self.bundle.exists())

    def test_invalid_cached_entries_are_rejected(self):
        with patch.object(subprocess, "run", side_effect=self.download):
            artifacts.fetch(self.bundle, self.entries)
        artifacts.verify(self.bundle, self.entries)
        jar = self.bundle / "lib/test.jar"
        jar.unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            artifacts.verify(self.bundle, self.entries)
        jar.write_bytes(self.contents)
        extra = self.bundle / "lib/extra.jar"
        extra.write_bytes(self.contents)
        with self.assertRaisesRegex(ValueError, "unexpected .*extra.jar"):
            artifacts.verify(self.bundle, self.entries)
        extra.unlink()
        jar.write_bytes(b"wrong bytes")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            artifacts.verify(self.bundle, self.entries)
        jar.unlink()
        jar.symlink_to("../sources/test-sources.jar")
        with self.assertRaisesRegex(ValueError, "expected a regular file"):
            artifacts.verify(self.bundle, self.entries)

    def test_tracked_manifest_has_runtime_and_source_pins(self):
        entries = artifacts.read_manifest(artifacts.MANIFEST)
        self.assertTrue(any(name.startswith("lib/") for name in entries))
        self.assertEqual(sum(name.startswith("sources/") for name in entries), 1)
