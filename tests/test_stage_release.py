"""Offline tests for tools/stage_release.py."""

import contextlib
import hashlib
import io
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import warnings
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "stage_release.py"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import stage_release  # noqa: E402

GIT = "/usr/bin/git"

MANIFEST_KEYS = {
    "schema",
    "observed_at",
    "remote_main_sha",
    "reviewed_commit",
    "pr",
    "tree",
    "release_dir",
    "object_format",
    "file_count",
    "files",
}


def git(repo, *args, check=True, input_bytes=None):
    """Run git with a throwaway identity and no global/system configuration."""
    env = os.environ.copy()
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["LC_ALL"] = "C"
    command = [
        GIT,
        "-C",
        str(repo),
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "init.defaultBranch=main",
        "-c",
        "user.name=Stage Test",
        "-c",
        "user.email=stage@example.invalid",
        "-c",
        "commit.gpgsign=false",
        *args,
    ]
    return subprocess.run(
        command,
        capture_output=True,
        env=env,
        timeout=60,
        check=check,
        input=input_bytes,
    )


def sha256_bytes(payload):
    return hashlib.sha256(payload).hexdigest()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class StageReleaseTestCase(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.tmp = os.path.realpath(self._temporary.name)

    def tearDown(self):
        self._temporary.cleanup()

    # -- fixtures ---------------------------------------------------------

    def new_repo(self, name):
        path = os.path.join(self.tmp, name)
        os.makedirs(path, mode=0o700)
        git(path, "init", "-q")
        return path

    def write(self, repo, relative_path, data, mode=0o644):
        target = os.path.join(repo, *relative_path.split("/"))
        os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
        payload = data.encode("utf-8") if isinstance(data, str) else data
        with open(target, "wb") as handle:
            handle.write(payload)
        os.chmod(target, mode)
        return target

    def commit(self, repo, message):
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", message)
        return git(repo, "rev-parse", "HEAD").stdout.decode().strip()

    def standard_repo(self, name="repo"):
        repo = self.new_repo(name)
        self.write(repo, "a.txt", "alpha\n")
        self.write(repo, "dir/b.txt", "bravo\n")
        self.write(repo, "dir/sub/c.txt", "charlie\n")
        self.write(repo, "run.sh", "#!/bin/sh\necho hi\n", mode=0o755)
        return repo, self.commit(repo, "initial")

    def new_releases(self, name="releases"):
        path = os.path.join(self.tmp, name)
        os.makedirs(path, mode=0o700)
        os.chmod(path, 0o700)
        return path

    # -- helpers ----------------------------------------------------------

    def run_cli(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", ResourceWarning)
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = stage_release.main(list(argv))
        return code, stdout.getvalue(), stderr.getvalue()

    def stage_argv(self, repo, sha, releases, ref="HEAD", extra=None):
        argv = [
            "stage",
            "--repo",
            repo,
            "--commit",
            sha,
            "--releases-dir",
            releases,
            "--require-ref",
            ref,
        ]
        if extra:
            argv.extend(extra)
        return argv

    def stage(self, repo, sha, releases, ref="HEAD", extra=None):
        return self.run_cli(self.stage_argv(repo, sha, releases, ref, extra))

    def stage_ok(self, repo, sha, releases, extra=None):
        code, stdout, stderr = self.stage(repo, sha, releases, extra=extra)
        self.assertEqual(code, 0, stderr)
        return json.loads(stdout)

    def verify(self, release_dir):
        code, stdout, stderr = self.run_cli(["verify", "--release-dir", release_dir])
        return code, stdout, stderr, json.loads(stdout) if stdout.strip() else None

    def verify_subprocess(self, release_dir, timeout=20):
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, str(SCRIPT), "verify", "--release-dir", release_dir],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def rewrite_manifest(self, release_dir, mutate):
        manifest_path = os.path.join(release_dir, "RELEASE_MANIFEST.json")
        with open(manifest_path, encoding="utf-8") as handle:
            manifest = json.load(handle)
        mutate(manifest)
        payload = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        with open(manifest_path, "wb") as handle:
            handle.write(payload)

    def build_commit(self, repo, entries, message="synthetic"):
        """Commit an explicit tree built with plumbing (raw bytes paths allowed)."""
        tree = self._build_tree(repo, entries)
        commit = git(repo, "commit-tree", tree, "-m", message).stdout.decode().strip()
        git(repo, "update-ref", "refs/heads/main", commit)
        git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
        return commit

    def _build_tree(self, repo, entries):
        root = {}
        for mode, content, path in entries:
            payload = content.encode("utf-8") if isinstance(content, str) else content
            path_bytes = path.encode("utf-8") if isinstance(path, str) else path
            node = root
            parts = path_bytes.split(b"/")
            for part in parts[:-1]:
                node = node.setdefault(b"\x00dir\x00" + part, {})
            node[parts[-1]] = (
                mode.encode("ascii") if isinstance(mode, str) else mode,
                payload,
            )
        return self._emit_tree(repo, root)

    def _emit_tree(self, repo, node):
        lines = []
        for name, value in node.items():
            if name.startswith(b"\x00dir\x00"):
                object_id = self._emit_tree(repo, value)
                lines.append(b"040000 tree " + object_id + b"\t" + name[5:] + b"\n")
            else:
                mode, payload = value
                object_id = git(
                    repo, "hash-object", "-w", "--stdin", input_bytes=payload
                ).stdout.strip()
                lines.append(mode + b" blob " + object_id + b"\t" + name + b"\n")
        return git(repo, "mktree", input_bytes=b"".join(lines)).stdout.strip()

    def assert_no_staging(self, releases):
        leftovers = [name for name in os.listdir(releases) if name.startswith(".staging-")]
        self.assertEqual(leftovers, [])

    def assert_refused(self, argv, releases, needle):
        code, stdout, stderr = self.run_cli(argv)
        self.assertNotEqual(code, 0, stderr)
        self.assertEqual(stdout.strip(), "")
        lines = [line for line in stderr.strip().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1, stderr)
        self.assertIn(needle, stderr)
        self.assert_no_staging(releases)
        return stderr

    def snapshot(self, root):
        entries = []
        for dirpath, _dirnames, filenames in os.walk(root):
            relative_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
            info = os.stat(dirpath)
            entries.append(("dir", relative_dir, info.st_mode, info.st_mtime_ns))
            for name in filenames:
                full_path = os.path.join(dirpath, name)
                relative_path = os.path.join(relative_dir, name).replace(os.sep, "/")
                info = os.lstat(full_path)
                entries.append(
                    ("file", relative_path, info.st_mode, info.st_size, info.st_mtime_ns)
                )
        return sorted(entries)

    def read_blob(self, repo, commit, relative_path):
        return git(repo, "cat-file", "blob", f"{commit}:{relative_path}").stdout

    def start_stage_subprocess(self, repo, sha, releases, marker):
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["STAGE_RELEASE_TEST_PAUSE"] = marker
        return subprocess.Popen(
            [
                sys.executable,
                str(SCRIPT),
                "stage",
                "--repo",
                repo,
                "--commit",
                sha,
                "--releases-dir",
                releases,
                "--require-ref",
                "HEAD",
            ],
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def wait_for_staging(self, releases, required, timeout=20.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for name in os.listdir(releases):
                if not name.startswith(".staging-"):
                    continue
                staging = os.path.join(releases, name)
                if all(os.path.exists(os.path.join(staging, item)) for item in required):
                    return staging
            time.sleep(0.05)
        self.fail("staging directory with extracted files did not appear")

    # -- happy path -------------------------------------------------------

    def test_stage_happy_path_and_verify(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        result = self.stage_ok(
            repo, sha, releases, extra=["--pr", "7", "--reviewed-commit", sha]
        )

        release_dir = os.path.join(releases, sha)
        self.assertEqual(result["release_dir"], release_dir)
        self.assertEqual(result["commit"], sha)
        self.assertEqual(result["object_format"], "sha1")
        self.assertEqual(
            result["tree"],
            git(repo, "rev-parse", f"{sha}^{{tree}}").stdout.decode().strip(),
        )
        self.assertEqual(result["file_count"], 4)
        self.assertNotIn("archive_sha256", result)

        manifest_path = os.path.join(release_dir, "RELEASE_MANIFEST.json")
        self.assertEqual(result["manifest_sha256"], sha256_file(manifest_path))
        with open(manifest_path, "rb") as handle:
            manifest_bytes = handle.read()
        self.assertTrue(manifest_bytes.endswith(b"\n"))
        manifest = json.loads(manifest_bytes.decode("utf-8"))

        self.assertEqual(set(manifest), MANIFEST_KEYS)
        self.assertEqual(manifest["schema"], "release-manifest/2")
        self.assertTrue(manifest["observed_at"].endswith("Z"))
        self.assertEqual(manifest["remote_main_sha"], sha)
        self.assertEqual(manifest["reviewed_commit"], sha)
        self.assertEqual(manifest["pr"], 7)
        self.assertEqual(manifest["tree"], result["tree"])
        self.assertEqual(manifest["release_dir"], release_dir)
        self.assertEqual(manifest["object_format"], "sha1")
        self.assertEqual(manifest["file_count"], 4)
        self.assertEqual(
            sorted(manifest["files"]),
            ["a.txt", "dir/b.txt", "dir/sub/c.txt", "run.sh"],
        )
        for relative_path, entry in manifest["files"].items():
            on_disk = os.path.join(release_dir, *relative_path.split("/"))
            with open(on_disk, "rb") as handle:
                staged = handle.read()
            self.assertEqual(staged, self.read_blob(repo, sha, relative_path))
            self.assertEqual(entry["sha256"], sha256_bytes(staged))
            self.assertEqual(entry["bytes"], len(staged))

        self.assertEqual(stat.S_IMODE(os.stat(release_dir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(release_dir, "dir")).st_mode), 0o700)
        self.assertEqual(
            stat.S_IMODE(os.stat(os.path.join(release_dir, "dir", "sub")).st_mode), 0o700
        )
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(release_dir, "a.txt")).st_mode), 0o644)
        self.assertEqual(
            stat.S_IMODE(os.stat(os.path.join(release_dir, "run.sh")).st_mode), 0o755
        )
        self.assertEqual(stat.S_IMODE(os.stat(manifest_path).st_mode), 0o600)

        code, stdout, stderr, verification = self.verify(release_dir)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(
            verification,
            {
                "ok": True,
                "checked": 4,
                "mismatched": [],
                "missing": [],
                "extra": [],
                "ignored": ["RELEASE_MANIFEST.json"],
            },
        )

    def test_stage_is_deterministic_across_releases_dirs(self):
        repo, sha = self.standard_repo()
        first = self.stage_ok(repo, sha, self.new_releases("releases-1"))
        second = self.stage_ok(repo, sha, self.new_releases("releases-2"))
        self.assertEqual(first["tree"], second["tree"])
        self.assertEqual(first["object_format"], second["object_format"])
        self.assertEqual(first["file_count"], second["file_count"])

        with open(os.path.join(first["release_dir"], "RELEASE_MANIFEST.json")) as handle:
            first_manifest = json.load(handle)
        with open(os.path.join(second["release_dir"], "RELEASE_MANIFEST.json")) as handle:
            second_manifest = json.load(handle)
        self.assertEqual(first_manifest["files"], second_manifest["files"])
        for relative_path in first_manifest["files"]:
            self.assertEqual(
                sha256_file(os.path.join(first["release_dir"], relative_path)),
                sha256_file(os.path.join(second["release_dir"], relative_path)),
            )

    # -- Git environment protection --------------------------------------

    def test_hostile_filter_config_never_runs(self):
        repo = self.new_repo("filter-repo")
        self.write(repo, "app.py", "print('clean')\n")
        self.write(repo, ".gitattributes", "*.py filter=evil\n")
        sha = self.commit(repo, "filter attributes")
        marker = os.path.join(self.tmp, "filter-pwned")
        git(repo, "config", "filter.evil.smudge", f"sh -c 'echo PWNED > {marker}'")
        git(repo, "config", "filter.evil.process", f"sh -c 'echo PWNED > {marker}; cat'")

        result = self.stage_ok(repo, sha, self.new_releases())
        staged = os.path.join(result["release_dir"], "app.py")
        with open(staged, "rb") as handle:
            self.assertEqual(handle.read(), b"print('clean')\n")
        self.assertEqual(
            sha256_file(staged), sha256_bytes(self.read_blob(repo, sha, "app.py"))
        )
        self.assertFalse(os.path.exists(marker))

    def test_git_replace_does_not_change_staged_content(self):
        repo = self.new_repo("replace-repo")
        self.write(repo, "a.txt", "main\n")
        sha = self.commit(repo, "original")
        original = git(repo, "rev-parse", f"{sha}:a.txt").stdout.decode().strip()
        evil = git(
            repo, "hash-object", "-w", "--stdin", input_bytes=b"PWNED_VIA_REPLACE\n"
        ).stdout.decode().strip()
        git(repo, "replace", original, evil)

        result = self.stage_ok(repo, sha, self.new_releases())
        with open(os.path.join(result["release_dir"], "a.txt"), "rb") as handle:
            self.assertEqual(handle.read(), b"main\n")

    def test_inherited_git_dir_is_ignored(self):
        repo, sha = self.standard_repo("real-repo")
        other = self.new_repo("other-repo")
        self.write(other, "a.txt", "other\n")
        self.commit(other, "other")

        with mock.patch.dict(
            os.environ,
            {
                "GIT_DIR": os.path.join(other, ".git"),
                "GIT_WORK_TREE": other,
                "GIT_OBJECT_DIRECTORY": os.path.join(other, ".git", "objects"),
            },
        ):
            result = self.stage_ok(repo, sha, self.new_releases())
        with open(os.path.join(result["release_dir"], "a.txt"), "rb") as handle:
            self.assertEqual(handle.read(), b"alpha\n")

    def test_refuses_shallow_repository(self):
        source, sha = self.standard_repo("shallow-source")
        clone = os.path.join(self.tmp, "shallow-clone")
        env = os.environ.copy()
        env["GIT_CONFIG_NOSYSTEM"] = "1"
        env["GIT_CONFIG_GLOBAL"] = os.devnull
        subprocess.run(
            [GIT, "clone", "-q", "--depth", "1", "file://" + source, clone],
            env=env,
            capture_output=True,
            timeout=60,
            check=True,
        )
        shallow = git(clone, "rev-parse", "--is-shallow-repository").stdout.strip()
        self.assertEqual(shallow, b"true")
        releases = self.new_releases()
        self.assert_refused(
            self.stage_argv(clone, sha, releases), releases, "shallow"
        )
        self.assertEqual(os.listdir(releases), [])

    # -- refusals ---------------------------------------------------------

    def test_refuses_abbreviated_sha(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.assert_refused(
            self.stage_argv(repo, sha[:8], releases), releases, "40 (or 64) lowercase hex"
        )
        self.assertEqual(os.listdir(releases), [])

    def test_refuses_unknown_40_hex_sha(self):
        repo, _sha = self.standard_repo()
        releases = self.new_releases()
        self.assert_refused(
            self.stage_argv(repo, "ab" * 20, releases), releases, "does not resolve"
        )
        self.assertEqual(os.listdir(releases), [])

    def test_refuses_commit_not_reachable_from_require_ref(self):
        repo, main_sha = self.standard_repo()
        git(repo, "checkout", "-q", "-b", "other")
        self.write(repo, "other.txt", "other\n")
        other_sha = self.commit(repo, "other branch")
        git(repo, "checkout", "-q", "main")
        self.assertNotEqual(main_sha, other_sha)

        releases = self.new_releases()
        self.assert_refused(
            self.stage_argv(repo, other_sha, releases, ref="refs/heads/main"),
            releases,
            "not reachable",
        )
        self.assertEqual(os.listdir(releases), [])

    def test_refuses_bad_require_refs(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        for bad_ref in ["", "refs/heads/main\n", "0" * 40, "refs/heads/main\t"]:
            with self.subTest(bad_ref=bad_ref):
                self.assert_refused(
                    self.stage_argv(repo, sha, releases, ref=bad_ref),
                    releases,
                    "must be HEAD or a full refs/",
                )
        self.assert_refused(
            self.stage_argv(repo, sha, releases, ref="refs/heads/missing"),
            releases,
            "exact existing ref",
        )
        self.assertEqual(os.listdir(releases), [])

    def test_refuses_require_ref_with_leading_dash(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        # The "=" form reaches the syntax check instead of being eaten by argparse.
        argv = self.stage_argv(repo, sha, releases)[:-2] + [
            "--require-ref=-refs/heads/main"
        ]
        code, stdout, stderr = self.run_cli(argv)
        self.assertEqual(code, 1)
        self.assertEqual(stdout.strip(), "")
        self.assertEqual(
            stderr.strip(),
            "stage_release: --require-ref must be HEAD or a full refs/... name without whitespace",
        )
        self.assertEqual(os.listdir(releases), [])

    def test_refuses_require_ref_that_is_not_a_full_ref(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        code, stdout, stderr = self.stage(repo, sha, releases, ref="main")
        self.assertEqual(code, 1)
        self.assertEqual(stdout.strip(), "")
        self.assertEqual(
            stderr.strip(),
            "stage_release: --require-ref must be HEAD or a full refs/... name",
        )
        self.assertEqual(os.listdir(releases), [])

    def test_refuses_existing_release_and_keeps_it_untouched(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)

        release_dir = os.path.join(releases, sha)
        manifest_path = os.path.join(release_dir, "RELEASE_MANIFEST.json")
        before = self.snapshot(release_dir)
        with open(manifest_path, "rb") as handle:
            manifest_before = handle.read()

        self.assert_refused(
            self.stage_argv(repo, sha, releases), releases, "already exists"
        )
        self.assertEqual(self.snapshot(release_dir), before)
        with open(manifest_path, "rb") as handle:
            self.assertEqual(handle.read(), manifest_before)

    def test_refuses_releases_dir_with_wrong_mode(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        os.chmod(releases, 0o755)
        try:
            self.assert_refused(self.stage_argv(repo, sha, releases), releases, "0700")
        finally:
            os.chmod(releases, 0o700)
        self.assertEqual(os.listdir(releases), [])

    def test_refuses_releases_dir_reached_through_symlink(self):
        repo, sha = self.standard_repo()
        real = self.new_releases("real-releases")
        link = os.path.join(self.tmp, "linked-releases")
        os.symlink(real, link)
        self.assert_refused(self.stage_argv(repo, sha, link), real, "canonical path")
        self.assertEqual(os.listdir(real), [])

    def test_refuses_relative_releases_dir(self):
        repo, sha = self.standard_repo()
        code, stdout, stderr = self.stage(repo, sha, "relative-releases")
        self.assertEqual(code, 1)
        self.assertEqual(stdout.strip(), "")
        self.assertIn("absolute path", stderr)
        self.assertEqual(len(stderr.strip().splitlines()), 1)

    def test_refuses_releases_dir_with_dotdot(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        dotted = os.path.join(releases, "nested", "..", "releases")
        code, stdout, stderr = self.stage(repo, sha, dotted)
        self.assertEqual(code, 1)
        self.assertEqual(stdout.strip(), "")
        self.assertIn(".. components", stderr)
        self.assertEqual(os.listdir(releases), [])

    def test_refuses_releases_dir_with_wrong_owner(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        real_fstat = os.fstat
        target = os.stat(releases)

        def fake_fstat(descriptor):
            info = real_fstat(descriptor)
            if (info.st_dev, info.st_ino) == (target.st_dev, target.st_ino):
                return SimpleNamespace(st_mode=info.st_mode, st_uid=os.geteuid() + 1)
            return info

        with mock.patch.object(stage_release.os, "fstat", side_effect=fake_fstat):
            code, stdout, stderr = self.stage(repo, sha, releases)
        self.assertEqual(code, 1)
        self.assertEqual(stdout.strip(), "")
        self.assertIn("owned by the current user", stderr)
        self.assertEqual(len(stderr.strip().splitlines()), 1)
        self.assertEqual(os.listdir(releases), [])

    def test_refuses_commit_containing_symlink(self):
        repo = self.new_repo("symlink-repo")
        self.write(repo, "a.txt", "alpha\n")
        os.symlink("a.txt", os.path.join(repo, "link.txt"))
        sha = self.commit(repo, "symlink")
        releases = self.new_releases()
        self.assert_refused(self.stage_argv(repo, sha, releases), releases, "120000")
        self.assertEqual(os.listdir(releases), [])

    def test_refuses_commit_containing_submodule(self):
        repo = self.new_repo("gitlink-repo")
        self.write(repo, "a.txt", "alpha\n")
        sha = self.commit(repo, "base")
        git(repo, "update-index", "--add", "--cacheinfo", f"160000,{sha},submod")
        git(repo, "commit", "-q", "-m", "gitlink")
        commit = git(repo, "rev-parse", "HEAD").stdout.decode().strip()
        releases = self.new_releases()
        self.assert_refused(self.stage_argv(repo, commit, releases), releases, "160000")
        self.assertEqual(os.listdir(releases), [])

    def test_refuses_tree_with_top_level_manifest(self):
        repo = self.new_repo("manifest-repo")
        self.write(repo, "a.txt", "alpha\n")
        self.write(repo, "RELEASE_MANIFEST.json", "{}\n")
        sha = self.commit(repo, "tracks manifest")
        releases = self.new_releases()
        self.assert_refused(
            self.stage_argv(repo, sha, releases), releases, "RELEASE_MANIFEST.json"
        )
        self.assert_refused(
            self.stage_argv(repo, sha, releases, extra=["--dry-run"]),
            releases,
            "RELEASE_MANIFEST.json",
        )
        self.assertEqual(os.listdir(releases), [])

    def test_refuses_empty_tree(self):
        repo = self.new_repo("empty-repo")
        git(repo, "commit", "--allow-empty", "-q", "-m", "empty")
        sha = git(repo, "rev-parse", "HEAD").stdout.decode().strip()
        releases = self.new_releases()
        self.assert_refused(self.stage_argv(repo, sha, releases), releases, "no files")
        self.assert_refused(
            self.stage_argv(repo, sha, releases, extra=["--dry-run"]),
            releases,
            "no files",
        )
        self.assertEqual(os.listdir(releases), [])

    def test_tree_path_rules_reject_unsafe_paths(self):
        for unsafe in ["..", "../x", "a/../b", "/abs", "", "a//b", "a/./b", "a\x00b"]:
            with self.subTest(path=unsafe):
                with self.assertRaisesRegex(stage_release.StageError, "unsafe"):
                    stage_release._check_tree_path(unsafe, set(), set())

        files = set()
        directories = set()
        stage_release._check_tree_path("a", files, directories)
        with self.assertRaisesRegex(stage_release.StageError, "duplicate"):
            stage_release._check_tree_path("a", files, directories)
        with self.assertRaisesRegex(
            stage_release.StageError, "both file and directory"
        ):
            stage_release._check_tree_path("a/b", files, directories)

    # -- failure handling -------------------------------------------------

    def test_failure_after_extraction_leaves_nothing_behind(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        with mock.patch.object(
            stage_release,
            "_write_manifest_file",
            side_effect=RuntimeError("injected failure"),
        ):
            code, stdout, stderr = self.stage(repo, sha, releases)
        self.assertNotEqual(code, 0)
        self.assertEqual(stdout.strip(), "")
        self.assertIn("injected failure", stderr)
        self.assertEqual(len(stderr.strip().splitlines()), 1)
        self.assert_no_staging(releases)
        self.assertEqual(os.listdir(releases), [])
        self.assertFalse(os.path.exists(os.path.join(releases, sha)))

    def test_keyboard_interrupt_prints_one_line_and_cleans_up(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        with mock.patch.object(
            stage_release, "_write_manifest_file", side_effect=KeyboardInterrupt
        ):
            code, stdout, stderr = self.stage(repo, sha, releases)
        self.assertEqual(code, 1)
        self.assertEqual(stdout.strip(), "")
        self.assertEqual(stderr.strip(), "stage_release: interrupted")
        self.assert_no_staging(releases)
        self.assertEqual(os.listdir(releases), [])

    def test_blob_id_mismatch_aborts_and_leaves_nothing(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        original = stage_release._read_blobs

        def corrupt(git_runner, entries, object_format):
            blobs = original(git_runner, entries, object_format)
            path, mode, object_id, content = blobs[0]
            blobs[0] = (path, mode, object_id, content + b"tampered")
            return blobs

        with mock.patch.object(stage_release, "_read_blobs", side_effect=corrupt):
            code, stdout, stderr = self.stage(repo, sha, releases)
        self.assertEqual(code, 1)
        self.assertEqual(stdout.strip(), "")
        self.assertIn("does not match its object id", stderr)
        self.assertEqual(len(stderr.strip().splitlines()), 1)
        self.assert_no_staging(releases)
        self.assertEqual(os.listdir(releases), [])
        self.assertFalse(os.path.exists(os.path.join(releases, sha)))

    def test_sigterm_during_staging_cleans_up(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        marker = os.path.join(self.tmp, "pause-on")
        with open(marker, "w", encoding="utf-8") as handle:
            handle.write("pause\n")
        process = self.start_stage_subprocess(repo, sha, releases, marker)
        try:
            self.wait_for_staging(releases, ["a.txt", "dir/b.txt", "dir/sub/c.txt", "run.sh"])
            process.send_signal(signal.SIGTERM)
            _stdout, stderr = process.communicate(timeout=30)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()
        self.assertEqual(process.returncode, 1)
        self.assertEqual(len([line for line in stderr.splitlines() if line.strip()]), 1, stderr)
        self.assert_no_staging(releases)
        self.assertEqual(os.listdir(releases), [])
        self.assertFalse(os.path.exists(os.path.join(releases, sha)))

    def test_rename_is_anchored_to_the_open_descriptor(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        marker = os.path.join(self.tmp, "pause-on")
        with open(marker, "w", encoding="utf-8") as handle:
            handle.write("pause\n")
        process = self.start_stage_subprocess(repo, sha, releases, marker)
        moved = os.path.join(self.tmp, "moved-releases")
        attacker = os.path.join(self.tmp, "attacker")
        os.makedirs(attacker, mode=0o700)
        try:
            self.wait_for_staging(releases, ["a.txt", "dir/b.txt", "dir/sub/c.txt", "run.sh"])
            os.rename(releases, moved)
            os.symlink(attacker, releases)
            os.remove(marker)
            _stdout, stderr = process.communicate(timeout=30)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()
            if os.path.islink(releases):
                os.unlink(releases)
        self.assertEqual(process.returncode, 0, stderr)
        self.assertEqual(os.listdir(attacker), [])
        self.assertTrue(os.path.isdir(os.path.join(moved, sha)))
        self.assert_no_staging(moved)

    # -- dry run ----------------------------------------------------------

    def test_dry_run_creates_nothing(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        result = self.stage_ok(repo, sha, releases, extra=["--dry-run"])
        self.assertTrue(result["dry_run"])
        self.assertIsNone(result["manifest_sha256"])
        self.assertEqual(result["file_count"], 4)
        self.assertEqual(result["object_format"], "sha1")
        self.assertTrue(result["release_dir"].endswith(sha))
        self.assertEqual(os.listdir(releases), [])

    # -- verify -----------------------------------------------------------

    def test_verify_detects_same_length_change(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)
        with open(os.path.join(release_dir, "a.txt"), "rb") as handle:
            original = handle.read()
        self.assertEqual(len(original), 6)
        with open(os.path.join(release_dir, "a.txt"), "wb") as handle:
            handle.write(b"alphb\n")

        code, _stdout, _stderr, result = self.verify(release_dir)
        self.assertEqual(code, 1)
        self.assertFalse(result["ok"])
        self.assertEqual(result["mismatched"], ["a.txt"])
        self.assertEqual(result["checked"], 3)

    def test_verify_detects_missing_extra_and_ignores_pycache(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)

        os.remove(os.path.join(release_dir, "dir", "b.txt"))
        with open(os.path.join(release_dir, "extra.txt"), "wb") as handle:
            handle.write(b"extra\n")
        cache_dir = os.path.join(release_dir, "pkg", "__pycache__")
        os.makedirs(cache_dir)
        with open(os.path.join(cache_dir, "mod.cpython-312.pyc"), "wb") as handle:
            handle.write(b"cache\n")

        before = self.snapshot(release_dir)
        code, _stdout, _stderr, result = self.verify(release_dir)
        after = self.snapshot(release_dir)

        self.assertEqual(code, 1)
        self.assertFalse(result["ok"])
        self.assertEqual(result["checked"], 3)
        self.assertEqual(result["mismatched"], [])
        self.assertEqual(result["missing"], ["dir/b.txt"])
        self.assertEqual(result["extra"], ["extra.txt"])
        self.assertEqual(
            result["ignored"],
            ["RELEASE_MANIFEST.json", "pkg/__pycache__/mod.cpython-312.pyc"],
        )
        self.assertEqual(before, after)

    def test_verify_reports_symlinked_subdirectory(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)

        outside = os.path.join(self.tmp, "outside-dir")
        os.makedirs(outside)
        with open(os.path.join(outside, "b.txt"), "wb") as handle:
            handle.write(b"bravo\n")
        with open(os.path.join(outside, "evil.py"), "wb") as handle:
            handle.write(b"evil\n")
        shutil.rmtree(os.path.join(release_dir, "dir"))
        os.symlink(outside, os.path.join(release_dir, "dir"))

        code, _stdout, _stderr, result = self.verify(release_dir)
        self.assertEqual(code, 1)
        self.assertFalse(result["ok"])
        self.assertIn("dir/b.txt", result["mismatched"])
        self.assertIn("dir/sub/c.txt", result["mismatched"])
        self.assertIn("dir", result["extra"])
        self.assertEqual(result["checked"], 2)

    def test_verify_reports_symlinked_listed_file(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)

        copy = os.path.join(self.tmp, "a-copy.txt")
        shutil.copy(os.path.join(release_dir, "a.txt"), copy)
        os.remove(os.path.join(release_dir, "a.txt"))
        os.symlink(copy, os.path.join(release_dir, "a.txt"))

        code, _stdout, _stderr, result = self.verify(release_dir)
        self.assertEqual(code, 1)
        self.assertFalse(result["ok"])
        self.assertIn("a.txt", result["mismatched"])

    def test_verify_reports_injected_directory_symlink(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)

        outside = os.path.join(self.tmp, "outside-pkg")
        os.makedirs(outside)
        with open(os.path.join(outside, "x.py"), "wb") as handle:
            handle.write(b"x\n")
        os.symlink(outside, os.path.join(release_dir, "injected_pkg"))

        code, _stdout, _stderr, result = self.verify(release_dir)
        self.assertEqual(code, 1)
        self.assertFalse(result["ok"])
        self.assertEqual(result["extra"], ["injected_pkg"])
        self.assertEqual(result["checked"], 4)

    def test_verify_refuses_symlinked_manifest(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)
        manifest_path = os.path.join(release_dir, "RELEASE_MANIFEST.json")
        copy = os.path.join(self.tmp, "manifest-copy.json")
        shutil.copy(manifest_path, copy)
        os.remove(manifest_path)
        os.symlink(copy, manifest_path)

        code, _stdout, _stderr, result = self.verify(release_dir)
        self.assertEqual(code, 1)
        self.assertFalse(result["ok"])
        self.assertEqual(result["mismatched"], ["RELEASE_MANIFEST.json"])

    def test_verify_refuses_symlinked_release_directory(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)
        link = os.path.join(self.tmp, "release-link")
        os.symlink(release_dir, link)

        code, _stdout, _stderr, result = self.verify(link)
        self.assertEqual(code, 1)
        self.assertFalse(result["ok"])
        self.assertEqual(result["mismatched"], ["."])

    def test_verify_file_named_pycache_is_extra(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)
        with open(os.path.join(release_dir, "__pycache__"), "wb") as handle:
            handle.write(b"not a directory\n")
        with open(os.path.join(release_dir, "dir", "__pycache__"), "wb") as handle:
            handle.write(b"not a directory\n")

        code, _stdout, _stderr, result = self.verify(release_dir)
        self.assertEqual(code, 1)
        self.assertFalse(result["ok"])
        self.assertEqual(result["extra"], ["__pycache__", "dir/__pycache__"])
        self.assertEqual(result["ignored"], ["RELEASE_MANIFEST.json"])

    def test_verify_empty_unlisted_directory_is_extra(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)
        os.makedirs(os.path.join(release_dir, "empty-unlisted"))

        code, _stdout, _stderr, result = self.verify(release_dir)
        self.assertEqual(code, 1)
        self.assertFalse(result["ok"])
        self.assertEqual(result["extra"], ["empty-unlisted"])

    def test_verify_rejects_bool_size(self):
        repo = self.new_repo("bool-repo")
        self.write(repo, "x", "z")
        sha = self.commit(repo, "one byte")
        releases = self.new_releases()
        result = self.stage_ok(repo, sha, releases)
        release_dir = result["release_dir"]

        self.rewrite_manifest(
            release_dir, lambda manifest: manifest["files"]["x"].__setitem__("bytes", True)
        )
        code, _stdout, _stderr, verification = self.verify(release_dir)
        self.assertEqual(code, 1)
        self.assertFalse(verification["ok"])
        self.assertEqual(verification["mismatched"], ["x"])
        self.assertEqual(verification["checked"], 0)

    def test_verify_rejects_trailing_slash_key(self):
        repo = self.new_repo("trailing-repo")
        self.write(repo, "x", "z")
        sha = self.commit(repo, "one byte")
        releases = self.new_releases()
        result = self.stage_ok(repo, sha, releases)
        release_dir = result["release_dir"]

        def add_trailing_slash_key(manifest):
            manifest["files"]["x/"] = dict(manifest["files"]["x"])

        self.rewrite_manifest(release_dir, add_trailing_slash_key)

        code, _stdout, _stderr, verification = self.verify(release_dir)
        self.assertEqual(code, 1)
        self.assertFalse(verification["ok"])
        self.assertEqual(verification["mismatched"], ["x/"])
        self.assertNotIn("x", verification["mismatched"])
        self.assertEqual(verification["checked"], 1)

    def test_verify_reports_malformed_manifest_keys_as_mismatched(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)
        with open(os.path.join(release_dir, "dir", "b.txt"), "rb") as handle:
            payload = handle.read()
        valid = {"sha256": sha256_bytes(payload), "bytes": len(payload)}
        malformed = ["/absolute.txt", "dir/../escape.txt", "dir//double.txt", "dir/"]

        def add_malformed_keys(manifest):
            for key in malformed:
                manifest["files"][key] = dict(valid)

        self.rewrite_manifest(release_dir, add_malformed_keys)

        code, _stdout, _stderr, verification = self.verify(release_dir)
        self.assertEqual(code, 1)
        self.assertFalse(verification["ok"])
        self.assertEqual(sorted(verification["mismatched"]), sorted(malformed))
        self.assertEqual(verification["missing"], [])
        self.assertEqual(verification["checked"], 4)

    def test_verify_refuses_manifest_path_traversal(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)
        payload = b"outside\n"
        with open(os.path.join(releases, "outside.txt"), "wb") as handle:
            handle.write(payload)

        def add_traversal_key(manifest):
            manifest["files"]["../outside.txt"] = {
                "sha256": sha256_bytes(payload),
                "bytes": len(payload),
            }

        self.rewrite_manifest(release_dir, add_traversal_key)

        code, _stdout, _stderr, verification = self.verify(release_dir)
        self.assertEqual(code, 1)
        self.assertFalse(verification["ok"])
        self.assertEqual(verification["mismatched"], ["../outside.txt"])
        self.assertEqual(verification["missing"], [])
        self.assertEqual(verification["checked"], 4)

    def test_verify_reports_malformed_sha256_as_mismatched_not_missing(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)
        with open(os.path.join(release_dir, "a.txt"), "rb") as handle:
            payload = handle.read()

        def add_malformed_sha256(manifest):
            manifest["files"]["ghost-upper.txt"] = {"sha256": "A" * 64, "bytes": 4}
            manifest["files"]["ghost-short.txt"] = {"sha256": "a" * 63, "bytes": 4}
            manifest["files"]["a.txt"] = {
                "sha256": sha256_bytes(payload).upper(),
                "bytes": len(payload),
            }

        self.rewrite_manifest(release_dir, add_malformed_sha256)

        code, _stdout, _stderr, verification = self.verify(release_dir)
        self.assertEqual(code, 1)
        self.assertFalse(verification["ok"])
        self.assertEqual(
            sorted(verification["mismatched"]),
            ["a.txt", "ghost-short.txt", "ghost-upper.txt"],
        )
        self.assertEqual(verification["missing"], [])
        self.assertEqual(verification["checked"], 3)

    def test_verify_accepts_old_manifest_without_schema_or_file_count(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)
        manifest_path = os.path.join(release_dir, "RELEASE_MANIFEST.json")

        with open(manifest_path) as handle:
            manifest = json.load(handle)
        del manifest["schema"]
        del manifest["file_count"]
        payload = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        with open(manifest_path, "wb") as handle:
            handle.write(payload)

        code, _stdout, _stderr, result = self.verify(release_dir)
        self.assertEqual(code, 0)
        self.assertTrue(result["ok"])
        self.assertEqual(result["checked"], 4)

        # A legacy extra file is still reported as extra, as specified.
        with open(os.path.join(release_dir, "guard-spec.json"), "wb") as handle:
            handle.write(b"{}\n")
        code, _stdout, _stderr, result = self.verify(release_dir)
        self.assertEqual(code, 1)
        self.assertFalse(result["ok"])
        self.assertEqual(result["extra"], ["guard-spec.json"])


    # -- R3a2 findings ----------------------------------------------------

    def test_verify_refuses_symlinked_release_directory_with_trailing_slash(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)
        link = os.path.join(self.tmp, "release-link")
        os.symlink(release_dir, link)
        for argument in [link, link + "/", link + "///", link + "/.", link + "/./"]:
            with self.subTest(argument=argument):
                code, stdout, stderr, result = self.verify(argument)
                self.assertEqual(code, 1, stderr)
                self.assertTrue(stdout.strip().startswith("{"), stdout)
                self.assertFalse(result["ok"])
                self.assertEqual(result["mismatched"], ["."])

    def test_verify_refuses_symlink_in_a_parent_component(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        link = os.path.join(self.tmp, "linked-releases")
        os.symlink(releases, link)
        target = os.path.join(link, sha)
        for argument in [target, target + "/"]:
            with self.subTest(argument=argument):
                code, _stdout, stderr, result = self.verify(argument)
                self.assertEqual(code, 1, stderr)
                self.assertFalse(result["ok"])
                self.assertEqual(result["mismatched"], ["."])

    def test_verify_refuses_relative_release_directory(self):
        code, stdout, stderr = self.run_cli(["verify", "--release-dir", "relative-release"])
        self.assertEqual(code, 1)
        self.assertEqual(stdout.strip(), "")
        self.assertEqual(
            stderr.strip(), "stage_release: --release-dir must be an absolute path"
        )

    def test_verify_refuses_release_directory_containing_dotdot(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        argument = os.path.join(releases, "..", os.path.basename(releases), sha)
        code, stdout, stderr = self.run_cli(["verify", "--release-dir", argument])
        self.assertEqual(code, 1)
        self.assertEqual(stdout.strip(), "")
        self.assertEqual(
            stderr.strip(),
            "stage_release: --release-dir must not contain empty, . or .. components",
        )

    def test_verify_accepts_trailing_separator_on_a_real_directory(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)
        for argument in [
            release_dir + "/",
            release_dir + "///",
            release_dir + "/.",
            release_dir + "/./",
        ]:
            with self.subTest(argument=argument):
                code, _stdout, stderr, result = self.verify(argument)
                self.assertEqual(code, 0, stderr)
                self.assertTrue(result["ok"])
                self.assertEqual(result["checked"], 4)

    def test_refuses_case_colliding_tree_paths(self):
        cases = [
            (
                [(b"100644", b"a\n", b"Dir/a.txt"), (b"100644", b"b\n", b"dir/b.txt")],
                "refusing tree paths that collide on a case-insensitive filesystem: "
                "'Dir' and 'dir'",
            ),
            (
                [(b"100644", b"a\n", b"A.txt"), (b"100644", b"b\n", b"a.txt")],
                "refusing tree paths that collide on a case-insensitive filesystem: "
                "'A.txt' and 'a.txt'",
            ),
        ]
        for index, (entries, message) in enumerate(cases):
            repo = self.new_repo(f"case-repo-{index}")
            sha = self.build_commit(repo, entries)
            releases = self.new_releases(f"case-releases-{index}")
            for extra in (None, ["--dry-run"]):
                with self.subTest(case=index, dry_run=bool(extra)):
                    code, stdout, stderr = self.run_cli(
                        self.stage_argv(repo, sha, releases, extra=extra)
                    )
                    self.assertEqual(code, 1, stderr)
                    self.assertEqual(stdout.strip(), "")
                    self.assertEqual(len(stderr.strip().splitlines()), 1)
                    self.assertEqual(stderr.strip(), f"stage_release: {message}")
                    self.assert_no_staging(releases)
                    self.assertEqual(os.listdir(releases), [])

    def test_refuses_normalization_colliding_tree_paths(self):
        nfc = "caf\u00e9"
        nfd = "cafe\u0301"
        cases = [
            (
                [
                    (b"100644", b"a\n", f"{nfc}/a.txt".encode("utf-8")),
                    (b"100644", b"b\n", f"{nfd}/b.txt".encode("utf-8")),
                ],
                [nfc, nfd],
            ),
            (
                [
                    (b"100644", b"a\n", f"{nfc}.txt".encode("utf-8")),
                    (b"100644", b"b\n", f"{nfd}.txt".encode("utf-8")),
                ],
                [f"{nfc}.txt", f"{nfd}.txt"],
            ),
        ]
        for index, (entries, names) in enumerate(cases):
            repo = self.new_repo(f"normalization-repo-{index}")
            sha = self.build_commit(repo, entries)
            releases = self.new_releases(f"normalization-releases-{index}")
            for extra in (None, ["--dry-run"]):
                with self.subTest(case=index, dry_run=bool(extra)):
                    code, stdout, stderr = self.run_cli(
                        self.stage_argv(repo, sha, releases, extra=extra)
                    )
                    self.assertEqual(code, 1, stderr)
                    self.assertEqual(stdout.strip(), "")
                    self.assertEqual(len(stderr.strip().splitlines()), 1)
                    self.assertTrue(
                        stderr.strip().startswith(
                            "stage_release: refusing tree paths that collide on a "
                            "case-insensitive filesystem: "
                        ),
                        stderr,
                    )
                    for name in names:
                        self.assertIn(name, stderr)
                    self.assert_no_staging(releases)
                    self.assertEqual(os.listdir(releases), [])

    def test_refuses_non_utf8_tree_path(self):
        repo = self.new_repo("utf8-repo")
        sha = self.build_commit(
            repo,
            [(b"100644", b"a\n", b"bad\xffname.txt"), (b"100644", b"b\n", b"ok.txt")],
        )
        releases = self.new_releases()
        expected = (
            "stage_release: refusing a tree path that is not valid UTF-8: "
            f"{b'bad\xffname.txt'!r}"
        )
        for extra in (None, ["--dry-run"]):
            with self.subTest(dry_run=bool(extra)):
                code, stdout, stderr = self.run_cli(
                    self.stage_argv(repo, sha, releases, extra=extra)
                )
                self.assertEqual(code, 1, stderr)
                self.assertEqual(stdout.strip(), "")
                self.assertEqual(stderr.strip(), expected)
                self.assert_no_staging(releases)
                self.assertEqual(os.listdir(releases), [])

    def test_refuses_top_level_entry_colliding_with_the_manifest_name(self):
        cases = [
            ([(b"100644", b"a\n", b"release_manifest.json")], "release_manifest.json"),
            ([(b"100644", b"a\n", b"Release_Manifest.json/x.txt")], "Release_Manifest.json"),
        ]
        for index, (entries, name) in enumerate(cases):
            repo = self.new_repo(f"manifest-name-repo-{index}")
            sha = self.build_commit(repo, entries)
            releases = self.new_releases(f"manifest-name-releases-{index}")
            expected = (
                "stage_release: refusing a tree with a top-level entry that collides "
                f"with RELEASE_MANIFEST.json: {name!r}"
            )
            for extra in (None, ["--dry-run"]):
                with self.subTest(case=index, dry_run=bool(extra)):
                    code, stdout, stderr = self.run_cli(
                        self.stage_argv(repo, sha, releases, extra=extra)
                    )
                    self.assertEqual(code, 1, stderr)
                    self.assertEqual(stdout.strip(), "")
                    self.assertEqual(stderr.strip(), expected)
                    self.assert_no_staging(releases)
                    self.assertEqual(os.listdir(releases), [])

    def test_verify_does_not_block_on_a_manifest_fifo(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)
        manifest_path = os.path.join(release_dir, "RELEASE_MANIFEST.json")
        os.remove(manifest_path)
        os.mkfifo(manifest_path)

        started = time.monotonic()
        try:
            completed = self.verify_subprocess(release_dir, timeout=10)
        except subprocess.TimeoutExpired:
            self.fail("verify blocked on a FIFO at the manifest path")
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(completed.returncode, 1)
        self.assertEqual(completed.stdout.strip(), "")
        self.assertEqual(len(completed.stderr.strip().splitlines()), 1)
        self.assertIn("is not a regular file", completed.stderr)

    def test_verify_refuses_a_manifest_directory_without_leaking_descriptors(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)
        manifest_path = os.path.join(release_dir, "RELEASE_MANIFEST.json")
        os.remove(manifest_path)
        os.makedirs(manifest_path)

        before = len(os.listdir("/dev/fd"))
        code, stdout, stderr, _result = self.verify(release_dir)
        after = len(os.listdir("/dev/fd"))

        self.assertEqual(code, 1)
        self.assertEqual(stdout.strip(), "")
        self.assertIn("is not a regular file", stderr)
        self.assertEqual(before, after)

    def test_verify_does_not_block_on_a_listed_file_fifo(self):
        repo = self.new_repo("fifo-repo")
        self.write(repo, "a.txt", "alpha\n")
        self.write(repo, "empty.txt", "")
        sha = self.commit(repo, "files")
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)
        for name in ("a.txt", "empty.txt"):
            os.remove(os.path.join(release_dir, name))
            os.mkfifo(os.path.join(release_dir, name))

        started = time.monotonic()
        try:
            completed = self.verify_subprocess(release_dir, timeout=10)
        except subprocess.TimeoutExpired:
            self.fail("verify blocked on a FIFO at a listed file path")
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(completed.returncode, 1)
        result = json.loads(completed.stdout)
        self.assertEqual(result["mismatched"], ["a.txt", "empty.txt"])
        self.assertEqual(result["checked"], 0)

    def test_sigterm_during_the_git_phase_removes_the_temporary_home(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        homes = os.path.join(self.tmp, "homes")
        os.makedirs(homes, mode=0o700)
        driver = (
            "import os, signal, sys\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from tools import stage_release\n"
            "def interrupt(*args, **kwargs):\n"
            "    os.kill(os.getpid(), signal.SIGTERM)\n"
            "    raise AssertionError('SIGTERM was not handled')\n"
            "stage_release._read_blobs = interrupt\n"
            f"sys.exit(stage_release.main({self.stage_argv(repo, sha, releases)!r}))\n"
        )
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["TMPDIR"] = homes
        env.pop("STAGE_RELEASE_TEST_PAUSE", None)
        completed = subprocess.run(
            [sys.executable, "-c", driver],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertEqual(completed.stdout.strip(), "")
        self.assertEqual(
            completed.stderr.strip(), "stage_release: interrupted by signal 15"
        )
        self.assertEqual(os.listdir(homes), [])
        self.assertEqual(os.listdir(releases), [])

    def test_second_sigterm_during_cleanup_does_not_abort_the_cleanup(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        previous = signal.getsignal(signal.SIGTERM)
        original_remove = stage_release._remove_tree

        def removing(parent_fd, name):
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(0.02)
            original_remove(parent_fd, name)

        with mock.patch.object(
            stage_release, "_remove_tree", side_effect=removing
        ), mock.patch.object(
            stage_release,
            "_write_manifest_file",
            side_effect=RuntimeError("injected failure"),
        ):
            code, stdout, stderr = self.stage(repo, sha, releases)

        self.assertEqual(code, 1)
        self.assertEqual(stdout.strip(), "")
        self.assertIn("injected failure", stderr)
        self.assertNotIn("interrupted by signal", stderr)
        self.assert_no_staging(releases)
        self.assertEqual(os.listdir(releases), [])
        self.assertEqual(signal.getsignal(signal.SIGTERM), previous)

    def test_verify_reports_an_unreadable_subdirectory_as_extra(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)
        unreadable = os.path.join(release_dir, "unreadable")
        os.makedirs(unreadable)
        with open(os.path.join(unreadable, "secret.txt"), "wb") as handle:
            handle.write(b"secret\n")
        os.chmod(unreadable, 0o000)
        try:
            code, stdout, stderr, result = self.verify(release_dir)
        finally:
            os.chmod(unreadable, 0o700)

        self.assertEqual(code, 1, stderr)
        self.assertTrue(stdout.strip().startswith("{"), stdout)
        self.assertFalse(result["ok"])
        self.assertEqual(result["extra"], ["unreadable"])
        self.assertEqual(result["checked"], 4)
        self.assertEqual(stderr.strip(), "")

    def test_verify_checks_a_listed_file_under_pycache(self):
        repo = self.new_repo("pycache-repo")
        self.write(repo, "pkg/__pycache__/x.pyc", "cached\n")
        self.write(repo, "a.txt", "alpha\n")
        sha = self.commit(repo, "pycache")
        releases = self.new_releases()
        self.stage_ok(repo, sha, releases)
        release_dir = os.path.join(releases, sha)
        with open(
            os.path.join(release_dir, "pkg", "__pycache__", "unlisted.pyc"), "wb"
        ) as handle:
            handle.write(b"cache\n")

        code, _stdout, stderr, result = self.verify(release_dir)
        self.assertEqual(code, 0, stderr)
        self.assertTrue(result["ok"])
        self.assertEqual(result["checked"], 2)
        self.assertEqual(
            result["ignored"],
            ["RELEASE_MANIFEST.json", "pkg/__pycache__/unlisted.pyc"],
        )

    def test_no_descriptor_leak_when_fchmod_on_the_staging_directory_fails(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        before = len(os.listdir("/dev/fd"))
        with mock.patch.object(
            stage_release.os, "fchmod", side_effect=OSError(5, "injected fchmod failure")
        ):
            code, stdout, stderr = self.stage(repo, sha, releases)
        after = len(os.listdir("/dev/fd"))

        self.assertEqual(code, 1)
        self.assertEqual(stdout.strip(), "")
        self.assertEqual(len(stderr.strip().splitlines()), 1)
        self.assertIn("injected fchmod failure", stderr)
        self.assertLessEqual(after, before)
        self.assert_no_staging(releases)
        self.assertEqual(os.listdir(releases), [])

    def test_no_descriptor_leak_when_fchmod_on_a_child_directory_fails(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        real_fstat = os.fstat
        directory_calls = []

        def failing_fchmod(descriptor, mode):
            if stat.S_ISDIR(real_fstat(descriptor).st_mode):
                directory_calls.append(descriptor)
                if len(directory_calls) == 2:
                    raise OSError(5, "injected fchmod failure")

        before = len(os.listdir("/dev/fd"))
        with mock.patch.object(stage_release.os, "fchmod", side_effect=failing_fchmod):
            code, stdout, stderr = self.stage(repo, sha, releases)
        after = len(os.listdir("/dev/fd"))

        self.assertEqual(len(directory_calls), 2)
        self.assertEqual(code, 1)
        self.assertEqual(stdout.strip(), "")
        self.assertEqual(len(stderr.strip().splitlines()), 1)
        self.assertIn("injected fchmod failure", stderr)
        self.assertLessEqual(after, before)
        self.assert_no_staging(releases)
        self.assertEqual(os.listdir(releases), [])

    def test_read_blobs_rejects_trailing_object_data(self):
        content = b"alpha\n"
        object_id = hashlib.sha1(
            b"blob " + str(len(content)).encode("ascii") + b"\0" + content
        ).hexdigest()
        entries = [("a.txt", 0o644, object_id)]
        header = (
            object_id.encode("ascii")
            + b" blob "
            + str(len(content)).encode("ascii")
            + b"\n"
        )

        exact = SimpleNamespace(
            run=lambda *_args, **_kwargs: SimpleNamespace(stdout=header + content + b"\n")
        )
        self.assertEqual(
            stage_release._read_blobs(exact, entries, "sha1"),
            [("a.txt", 0o644, object_id, content)],
        )

        trailing = SimpleNamespace(
            run=lambda *_args, **_kwargs: SimpleNamespace(
                stdout=header + content + b"\nEXTRA_GARBAGE\n"
            )
        )
        with self.assertRaisesRegex(stage_release.StageError, "trailing object data"):
            stage_release._read_blobs(trailing, entries, "sha1")

    def test_refuses_empty_repository(self):
        repo, sha = self.standard_repo()
        releases = self.new_releases()
        code, stdout, stderr = self.stage("", sha, releases)
        self.assertEqual(code, 1)
        self.assertEqual(stdout.strip(), "")
        self.assertEqual(stderr.strip(), "stage_release: --repo must not be empty")
        self.assertEqual(os.listdir(releases), [])

    def test_test_pause_hook_is_capped(self):
        with mock.patch.dict(os.environ, {"STAGE_RELEASE_TEST_PAUSE": self.tmp}):
            with mock.patch.object(stage_release, "TEST_PAUSE_MAX_SECONDS", 0.2):
                started = time.monotonic()
                stage_release._test_pause_hook()
                elapsed = time.monotonic() - started
        self.assertLess(elapsed, 5.0)

    def test_test_pause_hook_is_inert_without_a_path(self):
        for value in ("", None):
            with self.subTest(value=value):
                if value is None:
                    patcher = mock.patch.dict(os.environ, {}, clear=True)
                else:
                    patcher = mock.patch.dict(
                        os.environ, {"STAGE_RELEASE_TEST_PAUSE": value}
                    )
                with patcher:
                    started = time.monotonic()
                    stage_release._test_pause_hook()
                    self.assertLess(time.monotonic() - started, 1.0)

    def test_help_documents_the_sha256_commit_length(self):
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        completed = subprocess.run(
            [sys.executable, str(SCRIPT), "stage", "--help"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout.count("64-hex in a sha256 repository"), 2)

    def test_git_grafts_do_not_change_the_ancestry_check(self):
        repo, main_sha = self.standard_repo()
        git(repo, "checkout", "-q", "-b", "other")
        self.write(repo, "other.txt", "other\n")
        other_sha = self.commit(repo, "other branch")
        git(repo, "checkout", "-q", "main")
        self.assertNotEqual(main_sha, other_sha)

        grafts = os.path.join(repo, ".git", "info", "grafts")
        os.makedirs(os.path.dirname(grafts), exist_ok=True)
        with open(grafts, "w", encoding="utf-8") as handle:
            handle.write(f"{main_sha} {other_sha}\n")
        try:
            plain = git(
                repo, "merge-base", "--is-ancestor", other_sha, main_sha, check=False
            )
            self.assertEqual(
                plain.returncode, 0, "the graft file did not take effect for plain git"
            )
            releases = self.new_releases()
            self.assert_refused(
                self.stage_argv(repo, other_sha, releases, ref="refs/heads/main"),
                releases,
                "not reachable",
            )
            self.assertEqual(os.listdir(releases), [])
        finally:
            os.remove(grafts)

    def test_inherited_git_location_variables_are_ignored(self):
        repo, sha = self.standard_repo("real-repo")
        other = self.new_repo("other-repo")
        self.write(other, "a.txt", "other\n")
        self.commit(other, "other")

        with mock.patch.dict(
            os.environ,
            {
                "GIT_COMMON_DIR": os.path.join(other, ".git"),
                "GIT_NAMESPACE": "evil",
                "GIT_CONFIG_PARAMETERS": "'core.bare'='true'",
                "GIT_ALTERNATE_OBJECT_DIRECTORIES": os.path.join(other, ".git", "objects"),
            },
        ):
            result = self.stage_ok(repo, sha, self.new_releases())
        with open(os.path.join(result["release_dir"], "a.txt"), "rb") as handle:
            self.assertEqual(handle.read(), b"alpha\n")


if __name__ == "__main__":
    unittest.main()
