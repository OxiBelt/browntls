"""Check the development version and stage the crates of a release tag.

Git holds the fixed development version `0.0.0-dev` and `publish = false` for
the whole workspace. A release changes neither in Git: `stage` checks out the
exact tag commit in a disposable detached worktree, replaces the development
version with the tag's version, allows `crates-io` for the published library
crates only, and packages them. `check-dev` keeps that contract in the
commits that reach `main`, and `package-check` runs the staging and packaging
without a tag, so that CI notices a crate that can no longer be packaged.
See the release process in CONTRIBUTING.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPOSITORY = "OxiBelt/browntls"
ORIGINS = {
    f"https://github.com/{REPOSITORY}.git",
    f"https://github.com/{REPOSITORY}",
    f"git@github.com:{REPOSITORY}.git",
}
# The published crates, in publication order: each one after the crates it
# depends on (docs/Maintenance.md, release prerequisites).
CRATES = (
    "browntls-crypto",
    "browntls-pki",
    "browntls-core",
    "browntls-tokio",
    "browntls-ktls",
    "browntls",
)
# The crates the others name by exact version in `[workspace.dependencies]`.
PINNED = CRATES[:-1]
REGISTRY = ["crates-io"]
MAX_ARCHIVE = 10 * 1024 * 1024  # crates.io's default upload limit
# The version in Git. It never changes: the release version comes from the
# tag alone.
DEV = "0.0.0-dev"
# The version `package-check` stages without a tag.
PACKAGE_CHECK = "0.0.0"
RELEASE = re.compile(
    r"((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))"
    r"(?:-(?:alpha|beta|rc)\.[1-9][0-9]*)?\Z"
)
SHA = re.compile(r"[0-9a-f]{40}\Z")


def git(*args: str, root: Path | None = None) -> str:
    return subprocess.check_output(["git", *args], cwd=root or ROOT, text=True).strip()


def manifest_path(crate: str) -> str:
    return f"crates/{crate}/Cargo.toml"


def members(root: dict) -> list[str]:
    paths = root["workspace"]["members"]
    if not all(isinstance(path, str) and path.startswith("crates/") for path in paths):
        raise ValueError("workspace members must be directories under crates/")
    missing = [crate for crate in CRATES if f"crates/{crate}" not in paths]
    if missing:
        raise ValueError(f"published crates missing from the workspace: {missing}")
    return [f"{path}/Cargo.toml" for path in paths]


def browntls_deps(manifest: dict) -> dict[str, object]:
    """Normal and build dependencies on workspace crates, by name."""
    tables = [manifest.get("dependencies", {}), manifest.get("build-dependencies", {})]
    for target in manifest.get("target", {}).values():
        tables += [target.get("dependencies", {}), target.get("build-dependencies", {})]
    return {name: spec for table in tables for name, spec in table.items()
            if name.startswith("browntls")}


def check_metadata(read, version: str, staged: bool) -> None:
    """Check the version and publish settings of one tree.

    `read` returns the text of a repository path. A development tree
    (`staged` false) has a `-dev` version and publishes nothing; a staged
    tree has the release version and publishes exactly `CRATES`.
    """
    root = tomllib.loads(read("Cargo.toml"))
    package = root["workspace"]["package"]
    if package.get("version") != version:
        raise ValueError(f"Cargo.toml: expected workspace version {version}")
    if package.get("publish") is not False:
        raise ValueError("Cargo.toml: the workspace must keep publish = false")
    pins = {name: spec for name, spec in root["workspace"]["dependencies"].items()
            if name.startswith("browntls")}
    if set(pins) != set(PINNED):
        raise ValueError(f"Cargo.toml: workspace dependencies must pin exactly {PINNED}")
    for name, spec in pins.items():
        if spec.get("version") != f"={version}" or spec.get("path") != f"crates/{name}":
            raise ValueError(f"Cargo.toml: {name} must be pinned to ={version}")
    local = set()
    for path in members(root):
        manifest = tomllib.loads(read(path))
        name = manifest["package"]["name"]
        local.add(name)
        if manifest["package"].get("version") != {"workspace": True}:
            raise ValueError(f"{path}: the version must be inherited from the workspace")
        publish = manifest["package"].get("publish")
        expected = REGISTRY if staged and name in CRATES else {"workspace": True}
        if publish != expected:
            raise ValueError(f"{path}: expected publish = {expected!r}")
        if name in CRATES:
            for dep, spec in browntls_deps(manifest).items():
                if not isinstance(spec, dict) or spec.get("workspace") is not True:
                    raise ValueError(f"{path}: {dep} must be a workspace dependency")
    if not set(CRATES) <= local:
        raise ValueError("a published crate's manifest has another package name")
    lock = tomllib.loads(read("Cargo.lock"))
    own = [item for item in lock.get("package", []) if "source" not in item]
    if {item["name"] for item in own} != local or len(own) != len(local):
        raise ValueError("Cargo.lock: local packages differ from the workspace members")
    for item in own:
        if item.get("version") != version:
            raise ValueError(f"Cargo.lock: expected {item['name']} {version}")


def dev_version(read) -> str:
    version = tomllib.loads(read("Cargo.toml"))["workspace"]["package"].get("version")
    if version != DEV:
        raise ValueError(f"Cargo.toml: {version!r} is not the development version {DEV}")
    return version


def check_dev(revision: str, base: str | None = None) -> None:
    if not SHA.fullmatch(revision) or (base is not None and not SHA.fullmatch(base)):
        raise ValueError("development check requires full commit SHAs")
    commits = [git("rev-parse", f"{revision}^{{commit}}")]
    if base is not None:
        # A pull request's base may have moved on since the branch forked
        # from it: check the commits after their merge base.
        fork = git("merge-base", base, revision)
        commits += [sha for sha in git("rev-list", f"{fork}..{revision}").splitlines()
                    if sha != commits[0]]
    for commit in commits:
        def read(path: str, commit: str = commit) -> str:
            return git("show", f"{commit}:{path}")
        try:
            check_metadata(read, dev_version(read), staged=False)
        except (ValueError, KeyError, TypeError, AttributeError,
                tomllib.TOMLDecodeError, subprocess.CalledProcessError) as error:
            raise ValueError(f"{commit}: {error}") from error


def release_notes(version: str, changelog: str) -> str:
    expected = f"## {version}"
    lines = changelog.replace("\r\n", "\n").splitlines()
    matches = [index for index, line in enumerate(lines) if line == expected]
    if len(matches) != 1:
        raise ValueError(f"CHANGELOG.md must contain exactly one {expected!r} heading")
    start = matches[0] + 1
    end = next((i for i in range(start, len(lines)) if lines[i].startswith("## ")),
               len(lines))
    body = "\n".join(lines[start:end]).strip("\n")
    if not body.strip():
        raise ValueError(f"changelog section {expected!r} is empty")
    if len(body.encode("utf-8")) >= 32 * 1024:
        raise ValueError("changelog section exceeds the 32 KiB release-notes limit")
    return body + "\n"


def validate(version: str, revision: str, *, local: bool = False) -> str:
    """Check the tag and its commit; return the release notes."""
    if not RELEASE.fullmatch(version):
        raise ValueError(f"unsupported release version: {version}")
    if not SHA.fullmatch(revision):
        raise ValueError("the release event must identify a full commit SHA")
    tag = f"refs/tags/{version}"
    if local:
        if git("remote", "get-url", "origin") not in ORIGINS:
            raise ValueError("local staging requires the canonical origin")
    elif (os.environ.get("GITHUB_REPOSITORY") != REPOSITORY
          or os.environ.get("GITHUB_REF") != tag):
        raise ValueError("the release must run in the canonical repository from the tag ref")
    if git("cat-file", "-t", tag) != "tag":
        raise ValueError(f"{version} must be an annotated tag")
    commit = git("rev-parse", f"{tag}^{{commit}}")
    if git("rev-parse", "HEAD") != commit or git("rev-parse", f"{revision}^{{commit}}") != commit:
        raise ValueError("tag commit, checkout and release event revision differ")
    subprocess.run(["git", "merge-base", "--is-ancestor", commit, "refs/remotes/origin/main"],
                   cwd=ROOT, check=True)
    check_dev(commit)
    return release_notes(version, git("show", f"{commit}:CHANGELOG.md"))


def replace_once(text: str, pattern: str, replacement: str, count: int, path: str) -> str:
    text, found = re.subn(pattern, replacement, text, flags=re.M)
    if found != count:
        raise ValueError(f"{path}: expected {count} match(es) of {pattern!r}, found {found}")
    return text


def patch_metadata(stage: Path, dev: str, version: str) -> None:
    old = re.escape(dev)
    root = stage / "Cargo.toml"
    text = replace_once(root.read_text(), rf'^version = "{old}"$', f'version = "{version}"',
                        1, "Cargo.toml")
    text = replace_once(text, rf'version = "={old}"', f'version = "={version}"',
                        len(PINNED), "Cargo.toml")
    root.write_text(text)
    for crate in CRATES:
        path = stage / manifest_path(crate)
        path.write_text(replace_once(path.read_text(), r"^publish\.workspace = true$",
                                     'publish = ["crates-io"]', 1, manifest_path(crate)))
    lock = stage / "Cargo.lock"
    sections = re.split(r"(?m)(?=^\[\[package\]\]$)", lock.read_text())
    for index, section in enumerate(sections):
        if section.startswith("[[package]]\n") and not re.search(r"(?m)^source = ", section):
            sections[index] = replace_once(section, rf'^version = "{old}"$',
                                           f'version = "{version}"', 1, "Cargo.lock")
    lock.write_text("".join(sections))
    check_metadata(lambda path: (stage / path).read_text(), version, staged=True)


def check_stage(stage: Path) -> None:
    expected = {"Cargo.toml", "Cargo.lock", *map(manifest_path, CRATES)}
    changed = set(git("diff", "--name-only", "--no-renames", "HEAD", "--",
                      root=stage).splitlines())
    if (changed != expected or git("diff", "--cached", "--name-only", root=stage)
            or git("ls-files", "--others", "--exclude-standard", root=stage)):
        raise ValueError("unexpected changes in the release worktree")


def verify_archive(archive: Path, stage: Path, crate: str, version: str) -> str:
    if archive.stat().st_size > MAX_ARCHIVE:
        raise ValueError(f"{archive.name} exceeds the crates.io size limit")
    with tarfile.open(archive, "r:gz") as package:
        prefix = f"{crate}-{version}/"
        if any(not member.name.startswith(prefix) or not (member.isfile() or member.isdir())
               for member in package.getmembers()):
            raise ValueError(f"{archive.name} has a member outside {prefix} or a link")

        def read(path: str) -> bytes:
            member = package.extractfile(prefix + path)
            if member is None:
                raise ValueError(f"{archive.name}: {path} is not a file")
            with member:
                return member.read()

        manifest = tomllib.loads(read("Cargo.toml").decode())
        if (manifest["package"].get("name") != crate
                or manifest["package"].get("version") != version):
            raise ValueError(f"{archive.name}: the manifest names another package")
        for dep, spec in browntls_deps(manifest).items():
            if not isinstance(spec, dict) or spec.get("version") != f"={version}":
                raise ValueError(f"{archive.name}: {dep} is not pinned to ={version}")
        vcs = json.loads(read(".cargo_vcs_info.json"))
        if (vcs.get("git") != {"sha1": git("rev-parse", "HEAD", root=stage), "dirty": True}
                or vcs.get("path_in_vcs") != f"crates/{crate}"):
            raise ValueError(f"{archive.name}: provenance does not name the staged commit")
        read("LICENSE")
        read("README.md")
    with archive.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stage_release(stage: Path, target: Path, dev: str, version: str, verify: bool,
                  build_target: str | None = None) -> str:
    """Stage, package and check the crates; return a `sha256sum` listing.

    `build_target`, a target triple, builds the archives for that target
    instead of the host; the archives themselves do not depend on it.
    """
    if (stage.exists() or stage.is_relative_to(ROOT)
            or target.is_relative_to(ROOT) or target.is_relative_to(stage)):
        raise ValueError("use a fresh stage and a target directory outside both checkouts")
    git("worktree", "add", "--detach", str(stage), "HEAD")
    patch_metadata(stage, dev, version)
    command = ["cargo", "package", "--locked", "--allow-dirty", "--registry", "crates-io",
               "--target-dir", str(target)]
    for crate in CRATES:
        command += ["--package", crate]
    if verify:
        command.append("--all-features")
        if build_target is not None:
            command += ["--target", build_target]
    else:
        command.append("--no-verify")
    subprocess.run(command, cwd=stage, check=True)
    check_stage(stage)
    lines = []
    for crate in CRATES:
        name = f"{crate}-{version}.crate"
        digest = verify_archive(target / "package" / name, stage, crate, version)
        lines.append(f"{digest}  {name}\n")
    return "".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    dev = commands.add_parser("check-dev", help="check the commits of a change")
    dev.add_argument("revision")
    dev.add_argument("--base", help="also check every commit after this one")
    for name in ("stage", "package-check"):
        sub = commands.add_parser(name)
        if name == "stage":
            sub.add_argument("version")
            sub.add_argument("revision")
            sub.add_argument("--notes-output", type=Path, required=True)
            sub.add_argument("--local", action="store_true",
                             help="check the canonical origin instead of the CI ref")
        sub.add_argument("--stage-dir", type=Path, required=True)
        sub.add_argument("--target-dir", type=Path, required=True)
        sub.add_argument("--digest-output", type=Path, required=True)
        sub.add_argument("--no-verify", action="store_true",
                         help="package without building each crate from its archive")
        if name == "package-check":
            sub.add_argument("--build-target", metavar="TRIPLE",
                             help="build the archives for this target instead of the host")
    args = parser.parse_args()
    try:
        if args.command == "check-dev":
            check_dev(args.revision, args.base)
            return 0
        dev_text = dev_version(lambda path: git("show", f"HEAD:{path}"))
        if args.command == "stage":
            notes = validate(args.version, args.revision, local=args.local)
            version = args.version
        else:
            check_dev(git("rev-parse", "HEAD"))
            notes, version = None, PACKAGE_CHECK
        digests = stage_release(args.stage_dir.resolve(), args.target_dir.resolve(),
                                dev_text, version, verify=not args.no_verify,
                                build_target=getattr(args, "build_target", None))
        args.digest_output.write_text(digests)
        if notes is not None:
            args.notes_output.write_text(notes)
        print(digests, end="")
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError,
            tomllib.TOMLDecodeError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
