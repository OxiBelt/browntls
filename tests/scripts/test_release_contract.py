"""Regression tests for the crates.io release scripts in scripts/release/."""

import importlib.util
import io
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts" / "release"


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


CONTRACT = load("release_contract")
REGISTRY = load("release_registry")


class TreeTests(unittest.TestCase):
    """The working tree's manifests, and a staged copy of them."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tree = Path(self.tmp.name)
        read = self.read_root
        for path in ("Cargo.toml", "Cargo.lock", *CONTRACT.members(
                CONTRACT.tomllib.loads(read("Cargo.toml")))):
            (self.tree / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, self.tree / path)
        self.dev = CONTRACT.dev_version(self.read)

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def read_root(path):
        return (ROOT / path).read_text()

    def read(self, path):
        return (self.tree / path).read_text()

    def edit(self, path, old, new):
        text = self.read(path)
        self.assertIn(old, text)
        (self.tree / path).write_text(text.replace(old, new, 1))

    def test_working_tree_is_a_development_tree(self):
        CONTRACT.check_metadata(self.read, self.dev, staged=False)
        self.assertEqual(self.dev, CONTRACT.DEV)

    def test_published_crates_are_workspace_members_in_dependency_order(self):
        order = list(CONTRACT.CRATES)
        for crate in CONTRACT.CRATES:
            manifest = CONTRACT.tomllib.loads(self.read(CONTRACT.manifest_path(crate)))
            for dep in CONTRACT.browntls_deps(manifest):
                self.assertLess(order.index(dep), order.index(crate), f"{crate} -> {dep}")

    def test_staging_rewrites_versions_and_publishes_only_the_listed_crates(self):
        CONTRACT.patch_metadata(self.tree, self.dev, "1.2.3-beta.1")
        CONTRACT.check_metadata(self.read, "1.2.3-beta.1", staged=True)
        with self.assertRaises(ValueError):
            CONTRACT.check_metadata(self.read, self.dev, staged=False)
        root = CONTRACT.tomllib.loads(self.read("Cargo.toml"))
        self.assertIs(root["workspace"]["package"]["publish"], False)
        for path in CONTRACT.members(root):
            manifest = CONTRACT.tomllib.loads(self.read(path))
            published = manifest["package"]["name"] in CONTRACT.CRATES
            self.assertEqual(manifest["package"]["publish"],
                             ["crates-io"] if published else {"workspace": True})

    def test_published_member_in_development_is_refused(self):
        self.edit("crates/browntls-pki/Cargo.toml", "publish.workspace = true",
                  'publish = ["crates-io"]')
        with self.assertRaisesRegex(ValueError, "publish"):
            CONTRACT.check_metadata(self.read, self.dev, staged=False)

    def test_workspace_publish_true_is_refused(self):
        self.edit("Cargo.toml", "publish = false", "publish = true")
        with self.assertRaisesRegex(ValueError, "publish = false"):
            CONTRACT.check_metadata(self.read, self.dev, staged=False)

    def test_loose_pin_is_refused(self):
        self.edit("Cargo.toml", f'version = "={self.dev}"', f'version = "{self.dev}"')
        with self.assertRaisesRegex(ValueError, "pinned"):
            CONTRACT.check_metadata(self.read, self.dev, staged=False)

    def test_lockfile_version_drift_is_refused(self):
        self.edit("Cargo.lock", f'name = "browntls-core"\nversion = "{self.dev}"',
                  'name = "browntls-core"\nversion = "9.9.9"')
        with self.assertRaisesRegex(ValueError, "Cargo.lock"):
            CONTRACT.check_metadata(self.read, self.dev, staged=False)

    def test_path_only_dependency_of_a_published_crate_is_refused(self):
        self.edit("crates/browntls/Cargo.toml", "browntls-core = { workspace = true }",
                  'browntls-core = { path = "../browntls-core" }')
        with self.assertRaisesRegex(ValueError, "workspace dependency"):
            CONTRACT.check_metadata(self.read, self.dev, staged=False)

    def test_non_dev_version_is_refused(self):
        for version in ("0.1.0", "0.1.0-dev"):
            self.edit("Cargo.toml", f'version = "{self.dev}"', f'version = "{version}"')
            with self.assertRaisesRegex(ValueError, "development version", msg=version):
                CONTRACT.dev_version(self.read)
            self.edit("Cargo.toml", f'version = "{version}"', f'version = "{self.dev}"')


class HistoryTests(unittest.TestCase):
    def test_commits_after_a_base_are_development_commits(self):
        try:
            head = CONTRACT.git("rev-parse", "HEAD")
            parent = CONTRACT.git("rev-parse", "HEAD~1")
        except CONTRACT.subprocess.CalledProcessError:
            self.skipTest("needs a checkout with the parent commit")
        try:
            CONTRACT.dev_version(lambda path: CONTRACT.git("show", f"{parent}:{path}"))
        except ValueError:
            self.skipTest("the parent commit predates the fixed development version")
        CONTRACT.check_dev(head, parent)
        # A base that is not an ancestor (a pull request behind its base)
        # is measured from the merge base.
        CONTRACT.check_dev(parent, head)
        with self.assertRaises(ValueError):
            CONTRACT.check_dev("HEAD", parent)


class VersionTests(unittest.TestCase):
    def test_release_versions_come_from_the_tag_alone(self):
        for version in ("0.1.0", "0.2.0", "1.0.0", "0.1.0-alpha.1", "0.1.0-beta.2",
                        "0.1.0-rc.10"):
            self.assertRegex(version, CONTRACT.RELEASE)
        for version in ("v0.1.0", "0.1.0-beta", "0.1.0-beta.0", "0.1.0-dev",
                        "0.0.0-dev", "01.0.0", "0.1.0+build"):
            self.assertIsNone(CONTRACT.RELEASE.fullmatch(version), msg=version)

    def test_release_notes_take_exactly_one_section(self):
        changelog = "# Changelog\n\n## 0.2.0\n\nLater.\n\n## 0.1.0\n\n- First.\n"
        self.assertEqual(CONTRACT.release_notes("0.1.0", changelog), "- First.\n")
        self.assertEqual(CONTRACT.release_notes("0.2.0", changelog), "Later.\n")
        with self.assertRaisesRegex(ValueError, "exactly one"):
            CONTRACT.release_notes("0.3.0", changelog)
        with self.assertRaisesRegex(ValueError, "exactly one"):
            CONTRACT.release_notes("0.1.0", changelog + "## 0.1.0\n\nAgain.\n")
        with self.assertRaisesRegex(ValueError, "empty"):
            CONTRACT.release_notes("0.1.0", "## 0.1.0\n\n## 0.0.9\n\nOld.\n")


DIGEST = "a" * 64
OTHER = "b" * 64


class RegistryTests(unittest.TestCase):
    def listing(self, *crates, version="0.1.0"):
        return "".join(f"{DIGEST}  {crate}-{version}.crate\n" for crate in crates)

    def test_index_paths(self):
        self.assertEqual(REGISTRY.index_url("browntls"), "https://index.crates.io/br/ow/browntls")
        self.assertEqual(REGISTRY.index_url("browntls-core"),
                         "https://index.crates.io/br/ow/browntls-core")

    def test_listing_parses_names_with_and_without_suffix(self):
        entries = REGISTRY.parse_digests(self.listing("browntls-crypto", "browntls"))
        self.assertEqual(entries, [("browntls-crypto", "0.1.0", DIGEST),
                                   ("browntls", "0.1.0", DIGEST)])
        for bad in ("", self.listing("browntls") * 2, f"{DIGEST} browntls-0.1.0.crate\n",
                    self.listing("browntls") + self.listing("browntls-pki", version="0.2.0")):
            with self.assertRaises(ValueError, msg=bad):
                REGISTRY.parse_digests(bad)

    def entry(self, version="0.1.0", cksum=DIGEST, yanked=False):
        return {"name": "browntls", "vers": version, "cksum": cksum, "yanked": yanked}

    def test_states(self):
        self.assertEqual(REGISTRY.state([], "0.1.0", DIGEST), "missing")
        self.assertEqual(REGISTRY.state([self.entry("0.0.9")], "0.1.0", DIGEST), "missing")
        self.assertEqual(REGISTRY.state([self.entry()], "0.1.0", DIGEST), "published")
        for conflict in (self.entry(cksum=OTHER), self.entry(yanked=True)):
            with self.assertRaises(RuntimeError):
                REGISTRY.state([conflict], "0.1.0", DIGEST)

    def test_invalid_index_entries_are_refused(self):
        with self.assertRaises(RuntimeError):
            REGISTRY.parse_index("browntls", b'{"name": "other", "vers": "0.1.0"}\n')

    def run_main(self, action, listing, index):
        with tempfile.NamedTemporaryFile("w", suffix=".sha256") as file:
            file.write(listing)
            file.flush()
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = REGISTRY.main([action, file.name], fetch=lambda crate: index.get(crate, []),
                                     sleep=lambda seconds: None)
        return code, out.getvalue()

    def test_check_lists_only_missing_crates_in_order(self):
        listing = self.listing("browntls-crypto", "browntls-pki", "browntls")
        index = {"browntls-crypto": [dict(self.entry(), name="browntls-crypto")]}
        self.assertEqual(self.run_main("check", listing, index),
                         (0, "publish=browntls-pki browntls\n"))

    def test_check_fails_on_a_different_archive(self):
        index = {"browntls": [self.entry(cksum=OTHER)]}
        self.assertEqual(self.run_main("check", self.listing("browntls"), index)[0], 1)

    def test_verify_needs_every_crate(self):
        listing = self.listing("browntls")
        self.assertEqual(self.run_main("verify", listing, {"browntls": [self.entry()]})[0], 0)
        self.assertEqual(self.run_main("verify", listing, {})[0], 1)


if __name__ == "__main__":
    unittest.main()
