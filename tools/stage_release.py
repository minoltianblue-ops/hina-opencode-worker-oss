#!/usr/bin/env python3
"""Stage and verify immutable release directories from a Git commit.

``stage`` writes the exact blob contents of one commit into
``<releases-dir>/<commit>/`` and records the SHA-256 and size of every file
in ``RELEASE_MANIFEST.json``.  Blobs are read directly from the object
database with ``git cat-file --batch``, and every blob's Git object id is
recomputed from the bytes before they are written, so no attribute, filter,
end-of-line or working-tree conversion can change the result.  ``verify``
re-checks a release directory against its manifest without changing it.

The script does not activate or deploy releases, never fetches from a network
remote, never writes outside the given releases directory and never overwrites
an existing release.  A commit whose paths cannot be represented faithfully on
a case-insensitive, normalization-insensitive filesystem (invalid UTF-8, or two
paths whose components differ only by case or Unicode normalization) is refused
before anything is written.  Known limitation: on POSIX a rename may replace an
existing empty directory at the target path, so an empty directory created by
another party between the final existence check and the rename can be
replaced.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
from datetime import datetime, timezone

GIT = "/usr/bin/git"
GIT_TIMEOUT_SECONDS = 120
GIT_CONFIG_ARGS = ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"]
GIT_ENVIRONMENT = {
    "PATH": "/usr/bin:/bin",
    "LANG": "C",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_NO_REPLACE_OBJECTS": "1",
    "GIT_GRAFT_FILE": "/dev/null",
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_OPTIONAL_LOCKS": "0",
}

COMMIT_ARG_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
OBJECT_ID_RE = {
    "sha1": re.compile(r"^[0-9a-f]{40}$"),
    "sha256": re.compile(r"^[0-9a-f]{64}$"),
}

MANIFEST_NAME = "RELEASE_MANIFEST.json"
MANIFEST_SCHEMA = "release-manifest/2"

DIRECTORY_MODE = 0o700
FILE_MODE = 0o644
EXECUTABLE_FILE_MODE = 0o755
MANIFEST_MODE = 0o600

CHUNK_SIZE = 1024 * 1024

TEST_PAUSE_MAX_SECONDS = 60.0


class StageError(Exception):
    """A refusal or failure with a single-line message for the operator."""


# ---------------------------------------------------------------------------
# Git access
# ---------------------------------------------------------------------------


class _Git:
    """Run git with an environment built from scratch and a pinned git dir."""

    def __init__(self, repository):
        if not isinstance(repository, str) or not repository:
            raise StageError("--repo must not be empty")
        self._home = tempfile.mkdtemp(prefix="stage-release-home-")
        self._repository = repository
        self._environment = dict(GIT_ENVIRONMENT)
        self._environment["HOME"] = self._home
        try:
            process = self._execute(
                [
                    GIT,
                    "--no-replace-objects",
                    "-C",
                    repository,
                    *GIT_CONFIG_ARGS,
                    "rev-parse",
                    "--absolute-git-dir",
                ]
            )
            if process.returncode != 0:
                lines = process.stderr.decode("utf-8", "replace").strip().splitlines()
                detail = lines[-1] if lines else f"exit status {process.returncode}"
                raise StageError(f"git rev-parse failed: {detail}")
            resolved = process.stdout.decode("utf-8", "surrogateescape").strip()
            if not resolved or not os.path.isabs(resolved):
                raise StageError("could not resolve an absolute git directory")
            self.git_dir = resolved
        except BaseException:
            self.close()
            raise

    def close(self):
        shutil.rmtree(self._home, ignore_errors=True)

    def _execute(self, command, input_bytes=None):
        try:
            if input_bytes is None:
                return subprocess.run(
                    command,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=GIT_TIMEOUT_SECONDS,
                    env=self._environment,
                    shell=False,
                )
            return subprocess.run(
                command,
                input=input_bytes,
                capture_output=True,
                timeout=GIT_TIMEOUT_SECONDS,
                env=self._environment,
                shell=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise StageError(f"git could not run: {exc}") from exc

    def _command(self, args):
        return [
            GIT,
            "--no-replace-objects",
            f"--git-dir={self.git_dir}",
            *GIT_CONFIG_ARGS,
            *args,
        ]

    def run(self, args, *, check=True, input_bytes=None):
        process = self._execute(self._command(args), input_bytes)
        if check and process.returncode != 0:
            lines = process.stderr.decode("utf-8", "replace").strip().splitlines()
            detail = lines[-1] if lines else f"exit status {process.returncode}"
            raise StageError(f"git {args[0]} failed: {detail}")
        return process

    def text(self, args):
        return self.run(args).stdout.decode("utf-8", "surrogateescape").strip()


def _validate_require_ref_syntax(require_ref):
    if (
        not isinstance(require_ref, str)
        or not require_ref
        or require_ref.startswith("-")
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in require_ref)
    ):
        raise StageError("--require-ref must be HEAD or a full refs/... name without whitespace")
    if require_ref != "HEAD" and not require_ref.startswith("refs/"):
        raise StageError("--require-ref must be HEAD or a full refs/... name")


def _resolve_require_ref(git, require_ref, object_id_re):
    if require_ref != "HEAD":
        verified = git.run(["show-ref", "--verify", "--", require_ref], check=False)
        if verified.returncode != 0:
            raise StageError(f"--require-ref {require_ref} is not an exact existing ref")
    resolved = git.run(
        ["rev-parse", "--verify", "--end-of-options", f"{require_ref}^{{commit}}"]
    )
    value = resolved.stdout.decode("ascii", "replace").strip()
    if not object_id_re.fullmatch(value):
        raise StageError(f"--require-ref {require_ref} did not resolve to a full commit id")
    return value


# ---------------------------------------------------------------------------
# Tree listing, blob reading and object-id proof
# ---------------------------------------------------------------------------


def _check_tree_path(path, file_paths, directory_paths):
    if not path or path.startswith("/") or "\x00" in path:
        raise StageError(f"refusing unsafe tree path: {path!r}")
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise StageError(f"refusing unsafe tree path: {path!r}")
    if path in file_paths or path in directory_paths:
        raise StageError(f"refusing duplicate tree path: {path!r}")
    for index in range(1, len(parts)):
        ancestor = "/".join(parts[:index])
        if ancestor in file_paths:
            raise StageError(f"refusing tree path that is both file and directory: {path!r}")
        directory_paths.add(ancestor)
    file_paths.add(path)


def _fold_component(component):
    return unicodedata.normalize("NFC", component).casefold()


def _folded_path(path):
    return "/".join(_fold_component(part) for part in path.split("/"))


def _decode_tree_path(path_bytes):
    try:
        return path_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StageError(
            f"refusing a tree path that is not valid UTF-8: {path_bytes!r}"
        ) from exc


def _collision_message(first, second):
    return (
        "refusing tree paths that collide on a case-insensitive filesystem: "
        f"{first!r} and {second!r}"
    )


def _check_filesystem_collisions(path, folded_paths):
    """Refuse paths that a case- or normalization-insensitive filesystem merges."""
    folded = _folded_path(path)
    original = folded_paths.get(folded)
    if original is not None and original != path:
        raise StageError(_collision_message(original, path))
    folded_paths.setdefault(folded, path)
    parts = path.split("/")
    for index in range(1, len(parts)):
        prefix = "/".join(parts[:index])
        folded_prefix = _folded_path(prefix)
        original_prefix = folded_paths.get(folded_prefix)
        if original_prefix is not None and original_prefix != prefix:
            raise StageError(_collision_message(original_prefix, prefix))
        folded_paths.setdefault(folded_prefix, prefix)


def _list_tree(git, commit, object_format):
    object_id_re = OBJECT_ID_RE[object_format]
    raw = git.run(
        ["ls-tree", "-r", "-z", "--full-tree", "--end-of-options", commit]
    ).stdout
    entries = []
    file_paths = set()
    directory_paths = set()
    folded_paths = {}
    manifest_fold = _fold_component(MANIFEST_NAME)
    for piece in raw.split(b"\0"):
        if not piece:
            continue
        metadata, separator, path_bytes = piece.partition(b"\t")
        if not separator:
            raise StageError("malformed tree listing")
        fields = metadata.split(b" ")
        if len(fields) != 3:
            raise StageError("malformed tree listing")
        mode_bytes, type_bytes, object_id_bytes = fields
        path = _decode_tree_path(path_bytes)
        object_id = object_id_bytes.decode("ascii", "replace")
        if not object_id_re.fullmatch(object_id):
            raise StageError(f"refusing tree entry {path!r}: invalid object id")
        top_level = path.split("/")[0]
        if _fold_component(top_level) == manifest_fold:
            raise StageError(
                f"refusing a tree with a top-level entry that collides with {MANIFEST_NAME}: "
                f"{top_level!r}"
            )
        _check_tree_path(path, file_paths, directory_paths)
        _check_filesystem_collisions(path, folded_paths)
        if type_bytes != b"blob" or mode_bytes not in (b"100644", b"100755"):
            mode_text = mode_bytes.decode("ascii", "replace")
            type_text = type_bytes.decode("ascii", "replace")
            raise StageError(
                f"refusing tree entry {path!r}: mode {mode_text} type {type_text}"
            )
        mode = EXECUTABLE_FILE_MODE if mode_bytes == b"100755" else FILE_MODE
        entries.append((path, mode, object_id))
    if not entries:
        raise StageError("refusing a commit with no files")
    return entries


def _read_blobs(git, entries, object_format):
    """Read every blob through one ``git cat-file --batch`` child."""
    request = "".join(entry[2] + "\n" for entry in entries).encode("ascii")
    raw = git.run(["cat-file", "--batch"], input_bytes=request).stdout
    position = 0
    blobs = []
    for path, mode, object_id in entries:
        newline = raw.find(b"\n", position)
        if newline < 0:
            raise StageError("truncated object data")
        header = raw[position:newline].split(b" ")
        if len(header) != 3 or header[1] != b"blob":
            raise StageError(f"git cat-file did not return a blob for {object_id}")
        returned_id = header[0].decode("ascii", "replace")
        if returned_id != object_id:
            raise StageError(f"git cat-file returned {returned_id} for {object_id}")
        try:
            size = int(header[2])
        except ValueError as exc:
            raise StageError("malformed object data") from exc
        start = newline + 1
        end = start + size
        if end > len(raw):
            raise StageError("truncated object data")
        content = raw[start:end]
        if len(content) != size or raw[end : end + 1] != b"\n":
            raise StageError("malformed object data")
        position = end + 1
        blobs.append((path, mode, object_id, content))
    if position != len(raw):
        raise StageError("unexpected trailing object data from git cat-file")
    return blobs


def _git_object_id(object_format, content):
    digest = hashlib.new(object_format)
    digest.update(b"blob " + str(len(content)).encode("ascii") + b"\0")
    digest.update(content)
    return digest.hexdigest()


def _prove_blob_ids(blobs, object_format):
    for path, _mode, object_id, content in blobs:
        if _git_object_id(object_format, content) != object_id:
            raise StageError(f"blob content for {path!r} does not match its object id")


# ---------------------------------------------------------------------------
# Releases directory (pinned by descriptor)
# ---------------------------------------------------------------------------


def _open_releases_dir(path):
    if not isinstance(path, str) or not os.path.isabs(path):
        raise StageError("--releases-dir must be an absolute path")
    components = path.split("/")
    if any(component in ("", ".", "..") for component in components[1:]):
        raise StageError("--releases-dir must not contain empty, . or .. components")
    if os.path.realpath(path) != path:
        raise StageError("--releases-dir must be a canonical path with no symlink component")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise StageError(f"could not open --releases-dir {path}: {exc.strerror or exc}") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode):
            raise StageError("--releases-dir must be a directory")
        if info.st_uid != os.geteuid():
            raise StageError("--releases-dir must be owned by the current user")
        mode = stat.S_IMODE(info.st_mode)
        if mode != DIRECTORY_MODE:
            raise StageError(f"--releases-dir must have mode 0700 (found {mode:04o})")
    except BaseException:
        os.close(descriptor)
        raise
    return path, descriptor


def _target_exists(releases_fd, commit):
    try:
        os.stat(commit, dir_fd=releases_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise StageError(f"could not check the release target: {exc.strerror or exc}") from exc
    return True


def _create_staging_dir(releases_fd):
    for _attempt in range(16):
        name = ".staging-" + os.urandom(6).hex()
        try:
            os.mkdir(name, DIRECTORY_MODE, dir_fd=releases_fd)
        except FileExistsError:
            continue
        except OSError as exc:
            raise StageError(f"could not create a staging directory: {exc.strerror or exc}") from exc
        return name
    raise StageError("could not create a staging directory")


def _write_all(descriptor, content):
    view = memoryview(content)
    while view:
        written = os.write(descriptor, view)
        view = view[written:]


def _write_file_at(root_fd, relative_path, mode, content):
    try:
        _write_file_at_inner(root_fd, relative_path, mode, content)
    except OSError as exc:
        raise StageError(
            f"could not write {relative_path!r}: {exc.strerror or exc}"
        ) from exc


def _write_file_at_inner(root_fd, relative_path, mode, content):
    parts = relative_path.split("/")
    opened = []
    try:
        current = root_fd
        for component in parts[:-1]:
            try:
                os.mkdir(component, DIRECTORY_MODE, dir_fd=current)
            except FileExistsError:
                pass
            child = os.open(
                component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current
            )
            opened.append(child)
            os.fchmod(child, DIRECTORY_MODE)
            current = child
        descriptor = os.open(
            parts[-1],
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            mode,
            dir_fd=current,
        )
        try:
            _write_all(descriptor, content)
            os.fchmod(descriptor, mode)
        finally:
            os.close(descriptor)
    finally:
        for child in reversed(opened):
            os.close(child)


def _write_manifest_file(staging_fd, payload):
    _write_file_at(staging_fd, MANIFEST_NAME, MANIFEST_MODE, payload)


def _remove_tree(parent_fd, name):
    try:
        info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(info.st_mode):
        os.unlink(name, dir_fd=parent_fd)
        return
    child_fd = os.open(
        name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd
    )
    try:
        for child in os.listdir(child_fd):
            _remove_tree(child_fd, child)
    finally:
        os.close(child_fd)
    os.rmdir(name, dir_fd=parent_fd)


# ---------------------------------------------------------------------------
# Signals and test hook
# ---------------------------------------------------------------------------


def _install_signal_handlers():
    previous = {}

    def handler(signum, _frame):
        raise StageError(f"interrupted by signal {signum}")

    for signum in (signal.SIGTERM, signal.SIGINT):
        try:
            previous[signum] = signal.signal(signum, handler)
        except (OSError, ValueError):
            continue
    return previous


def _restore_signal_handlers(previous):
    for signum, handler in previous.items():
        try:
            signal.signal(signum, handler)
        except (OSError, ValueError):
            continue


def _ignore_signal_handlers():
    """Ignore SIGTERM/SIGINT for the duration of the cleanup path."""
    previous = {}
    for signum in (signal.SIGTERM, signal.SIGINT):
        try:
            previous[signum] = signal.signal(signum, signal.SIG_IGN)
        except (OSError, ValueError):
            continue
    return previous


def _test_pause_hook():
    """Test-only: block while STAGE_RELEASE_TEST_PAUSE names an existing path."""
    pause_file = os.environ.get("STAGE_RELEASE_TEST_PAUSE")
    if not pause_file:
        return
    deadline = time.monotonic() + TEST_PAUSE_MAX_SECONDS
    while os.path.exists(pause_file):
        if time.monotonic() >= deadline:
            return
        time.sleep(0.05)


# ---------------------------------------------------------------------------
# stage
# ---------------------------------------------------------------------------


def _utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _manifest_payload(manifest):
    return (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _run_stage(args):
    if not COMMIT_ARG_RE.fullmatch(args.commit):
        raise StageError("--commit must be 40 (or 64) lowercase hex characters")
    if args.reviewed_commit is not None and not COMMIT_ARG_RE.fullmatch(args.reviewed_commit):
        raise StageError("--reviewed-commit must be 40 (or 64) lowercase hex characters")
    _validate_require_ref_syntax(args.require_ref)

    # Installed before the first Git child so an interrupt during the Git phase
    # still runs the ``finally`` that removes the temporary HOME.
    previous_handlers = _install_signal_handlers()
    try:
        git = _Git(args.repo)
        try:
            return _stage_with_git(args, git)
        finally:
            git.close()
    finally:
        _restore_signal_handlers(previous_handlers)


def _stage_with_git(args, git):
    if git.text(["rev-parse", "--is-shallow-repository"]) == "true":
        raise StageError("refusing a shallow repository; ancestry cannot be trusted")
    object_format = git.text(["rev-parse", "--show-object-format"])
    if object_format not in OBJECT_ID_RE:
        raise StageError(f"unsupported object format: {object_format}")
    object_id_re = OBJECT_ID_RE[object_format]
    if not object_id_re.fullmatch(args.commit):
        raise StageError(
            f"--commit must be a full {object_format} object id of lowercase hex"
        )
    if args.reviewed_commit is not None and not object_id_re.fullmatch(
        args.reviewed_commit
    ):
        raise StageError(
            f"--reviewed-commit must be a full {object_format} object id of lowercase hex"
        )

    kind = git.run(["cat-file", "-t", "--end-of-options", args.commit], check=False)
    if kind.returncode != 0:
        raise StageError(f"--commit {args.commit} does not resolve to an object")
    if kind.stdout.decode("ascii", "replace").strip() != "commit":
        raise StageError(f"--commit {args.commit} is not a commit object")

    ref_sha = _resolve_require_ref(git, args.require_ref, object_id_re)
    ancestor = git.run(
        ["merge-base", "--is-ancestor", "--end-of-options", args.commit, ref_sha],
        check=False,
    )
    if ancestor.returncode == 1:
        raise StageError(
            f"commit {args.commit} is not reachable from --require-ref {args.require_ref}"
        )
    if ancestor.returncode != 0:
        lines = ancestor.stderr.decode("utf-8", "replace").strip().splitlines()
        detail = lines[-1] if lines else f"exit status {ancestor.returncode}"
        raise StageError(f"git merge-base failed: {detail}")

    tree = git.text(
        ["rev-parse", "--verify", "--end-of-options", f"{args.commit}^{{tree}}"]
    )
    if not object_id_re.fullmatch(tree):
        raise StageError(f"--commit {args.commit} did not resolve to a full tree id")

    entries = _list_tree(git, args.commit, object_format)
    blobs = _read_blobs(git, entries, object_format)
    _prove_blob_ids(blobs, object_format)

    releases_path, releases_fd = _open_releases_dir(args.releases_dir)
    try:
        return _stage_into(
            args,
            object_format,
            tree,
            blobs,
            releases_path,
            releases_fd,
        )
    finally:
        os.close(releases_fd)


def _stage_into(args, object_format, tree, blobs, releases_path, releases_fd):
    commit = args.commit
    release_dir = os.path.join(releases_path, commit)
    if _target_exists(releases_fd, commit):
        raise StageError(f"release directory already exists: {release_dir}")

    files_map = {
        path: {"sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)}
        for path, _mode, _object_id, content in blobs
    }

    if args.dry_run:
        return {
            "release_dir": release_dir,
            "commit": commit,
            "tree": tree,
            "object_format": object_format,
            "file_count": len(blobs),
            "manifest_sha256": None,
            "dry_run": True,
        }

    previous_handlers = _install_signal_handlers()
    staging_name = None
    try:
        staging_name = _create_staging_dir(releases_fd)
        staging_fd = os.open(
            staging_name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
            dir_fd=releases_fd,
        )
        try:
            os.fchmod(staging_fd, DIRECTORY_MODE)
            for path, mode, _object_id, content in blobs:
                _write_file_at(staging_fd, path, mode, content)
            _test_pause_hook()
            manifest = {
                "schema": MANIFEST_SCHEMA,
                "observed_at": _utc_now(),
                "remote_main_sha": commit,
                "reviewed_commit": args.reviewed_commit,
                "pr": args.pr,
                "tree": tree,
                "release_dir": release_dir,
                "object_format": object_format,
                "file_count": len(blobs),
                "files": files_map,
            }
            payload = _manifest_payload(manifest)
            _write_manifest_file(staging_fd, payload)
        finally:
            os.close(staging_fd)

        if _target_exists(releases_fd, commit):
            raise StageError(f"release directory appeared while staging: {release_dir}")
        try:
            os.rename(
                staging_name,
                commit,
                src_dir_fd=releases_fd,
                dst_dir_fd=releases_fd,
            )
        except OSError as exc:
            raise StageError(
                f"could not move the staging directory into place: {exc.strerror or exc}"
            ) from exc
        staging_name = None

        return {
            "release_dir": release_dir,
            "commit": commit,
            "tree": tree,
            "object_format": object_format,
            "file_count": len(blobs),
            "manifest_sha256": hashlib.sha256(payload).hexdigest(),
        }
    finally:
        cleanup_handlers = _ignore_signal_handlers()
        try:
            if staging_name is not None:
                try:
                    _remove_tree(releases_fd, staging_name)
                except OSError:
                    pass
        finally:
            _restore_signal_handlers(cleanup_handlers)
            _restore_signal_handlers(previous_handlers)


# ---------------------------------------------------------------------------
# verify
# ---------------------------------------------------------------------------


def _verification_result(checked=0, mismatched=(), missing=(), extra=(), ignored=()):
    mismatched = sorted(mismatched)
    missing = sorted(missing)
    extra = sorted(extra)
    return {
        "ok": not mismatched and not missing and not extra,
        "checked": checked,
        "mismatched": mismatched,
        "missing": missing,
        "extra": extra,
        "ignored": sorted(ignored),
    }


def _manifest_parts(relative_path):
    if (
        not isinstance(relative_path, str)
        or not relative_path
        or relative_path.startswith("/")
        or relative_path.endswith("/")
        or "\x00" in relative_path
    ):
        return None
    parts = relative_path.split("/")
    # A trailing separator is refused above, so the last component is never the
    # empty one; every other component must be a plain non-dot name.
    if any(part in ("", ".", "..") for part in parts[:-1]):
        return None
    if parts[-1] in (".", ".."):
        return None
    return parts


def _entry_is_well_formed(entry):
    if not isinstance(entry, dict):
        return False
    sha256 = entry.get("sha256")
    size = entry.get("bytes")
    if not isinstance(sha256, str) or not SHA256_RE.fullmatch(sha256):
        return False
    if type(size) is not int or size < 0:
        return False
    return True


def _clean_release_dir(path):
    """Return the lexically cleaned absolute path for --release-dir."""
    if not isinstance(path, str) or not path or not os.path.isabs(path):
        raise StageError("--release-dir must be an absolute path")
    cleaned = path
    while True:
        if len(cleaned) > 1 and cleaned.endswith("/"):
            cleaned = cleaned[:-1]
        elif cleaned.endswith("/."):
            cleaned = cleaned[:-2] or "/"
        else:
            break
    if cleaned != "/" and any(
        component in ("", ".", "..") for component in cleaned.split("/")[1:]
    ):
        raise StageError("--release-dir must not contain empty, . or .. components")
    return cleaned


def _open_release_dir(path):
    """Open a release directory that no symlink component can redirect."""
    cleaned = _clean_release_dir(path)
    if os.path.realpath(cleaned) != cleaned:
        # A symlink component (the trailing slash forms included) is refused.
        return cleaned, None
    try:
        descriptor = os.open(cleaned, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):
            return cleaned, None
        raise StageError(f"release directory is not a directory: {cleaned}") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode):
            raise StageError(f"release directory is not a directory: {cleaned}")
    except BaseException:
        os.close(descriptor)
        raise
    return cleaned, descriptor


def _check_listed_file(release_fd, parts, entry):
    current = release_fd
    opened = []
    try:
        for component in parts[:-1]:
            try:
                child = os.open(
                    component,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=current,
                )
            except FileNotFoundError:
                return "missing"
            except OSError:
                return "mismatched"
            opened.append(child)
            current = child
        try:
            descriptor = os.open(
                parts[-1],
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=current,
            )
        except FileNotFoundError:
            return "missing"
        except OSError:
            return "mismatched"
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                return "mismatched"
            digest = hashlib.sha256()
            size = 0
            while True:
                chunk = os.read(descriptor, CHUNK_SIZE)
                if not chunk:
                    break
                digest.update(chunk)
                size += len(chunk)
        except OSError:
            return "mismatched"
        finally:
            os.close(descriptor)
        if digest.hexdigest() != entry["sha256"] or size != entry["bytes"]:
            return "mismatched"
        return "ok"
    finally:
        for child in reversed(opened):
            os.close(child)


def _scan_unlisted(release_fd, listed_files, listed_dirs):
    extra = []
    ignored = []

    def visit(directory_fd, prefix):
        try:
            names = sorted(os.listdir(directory_fd))
        except OSError:
            extra.append(prefix or ".")
            return
        if prefix and not names and prefix not in listed_dirs:
            extra.append(prefix)
        for name in names:
            relative_path = name if not prefix else prefix + "/" + name
            if relative_path == MANIFEST_NAME:
                ignored.append(relative_path)
                continue
            try:
                info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            except OSError:
                extra.append(relative_path)
                continue
            if stat.S_ISLNK(info.st_mode):
                extra.append(relative_path)
                continue
            if stat.S_ISDIR(info.st_mode):
                try:
                    child_fd = os.open(
                        name,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                        dir_fd=directory_fd,
                    )
                except OSError:
                    extra.append(relative_path)
                    continue
                try:
                    visit(child_fd, relative_path)
                finally:
                    os.close(child_fd)
                continue
            if relative_path in listed_files:
                continue
            if "__pycache__" in relative_path.split("/")[:-1]:
                ignored.append(relative_path)
            else:
                extra.append(relative_path)

    visit(release_fd, "")
    return extra, ignored


def _read_manifest(release_dir, release_fd):
    try:
        descriptor = os.open(
            MANIFEST_NAME,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=release_fd,
        )
    except FileNotFoundError as exc:
        raise StageError(
            f"cannot read {MANIFEST_NAME} in {release_dir}: {exc.strerror or exc}"
        ) from exc
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):
            return None
        raise StageError(
            f"cannot read {MANIFEST_NAME} in {release_dir}: {exc.strerror or exc}"
        ) from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise StageError(f"{MANIFEST_NAME} in {release_dir} is not a regular file")
        chunks = []
        while True:
            chunk = os.read(descriptor, CHUNK_SIZE)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise StageError(
            f"cannot read {MANIFEST_NAME} in {release_dir}: {exc.strerror or exc}"
        ) from exc
    finally:
        os.close(descriptor)


def _run_verify(args):
    release_dir, release_fd = _open_release_dir(args.release_dir)
    if release_fd is None:
        return _verification_result(mismatched=["."])
    try:
        return _verify_open_release(release_dir, release_fd)
    finally:
        os.close(release_fd)


def _verify_open_release(release_dir, release_fd):
    raw = _read_manifest(release_dir, release_fd)
    if raw is None:
        return _verification_result(mismatched=[MANIFEST_NAME])
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise StageError(f"cannot parse {MANIFEST_NAME} in {release_dir}: {exc}") from exc
    files = manifest.get("files") if isinstance(manifest, dict) else None
    if not isinstance(files, dict):
        raise StageError(f"{MANIFEST_NAME} in {release_dir} has no files map")

    mismatched = []
    missing = []
    checked = 0
    listed_files = set()
    listed_dirs = set()
    for relative_path, entry in files.items():
        parts = _manifest_parts(relative_path)
        if parts is None or not _entry_is_well_formed(entry):
            mismatched.append(relative_path)
            continue
        listed_files.add(relative_path)
        for index in range(1, len(parts)):
            listed_dirs.add("/".join(parts[:index]))
        status = _check_listed_file(release_fd, parts, entry)
        if status == "missing":
            missing.append(relative_path)
        elif status == "mismatched":
            mismatched.append(relative_path)
        else:
            checked += 1

    extra, ignored = _scan_unlisted(release_fd, listed_files, listed_dirs)
    return _verification_result(
        checked=checked,
        mismatched=mismatched,
        missing=missing,
        extra=extra,
        ignored=ignored,
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise StageError(message)


def _build_parser():
    parser = _ArgumentParser(
        prog="stage_release.py",
        description="Stage or verify an immutable release directory from a Git commit.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    stage_parser = subparsers.add_parser("stage", help="stage a commit as a release directory")
    stage_parser.add_argument("--repo", required=True, help="git work tree or git dir")
    stage_parser.add_argument(
        "--commit", required=True, help="full 40-hex (64-hex in a sha256 repository) commit SHA"
    )
    stage_parser.add_argument(
        "--releases-dir", required=True, help="existing 0700 releases directory"
    )
    stage_parser.add_argument(
        "--require-ref", required=True, help="HEAD or a full refs/... ref the commit is reachable from"
    )
    stage_parser.add_argument("--pr", type=int, default=None, help="pull request number")
    stage_parser.add_argument(
        "--reviewed-commit",
        default=None,
        help="full 40-hex (64-hex in a sha256 repository) SHA that was reviewed",
    )
    stage_parser.add_argument(
        "--dry-run", action="store_true", help="check everything but create nothing"
    )

    verify_parser = subparsers.add_parser("verify", help="verify a release directory")
    verify_parser.add_argument("--release-dir", required=True, help="release directory to verify")
    return parser


def _report_failure(message):
    text = str(message).replace("\r", " ").replace("\n", " ")
    print(f"stage_release: {text}", file=sys.stderr)


def main(argv=None):
    try:
        args = _build_parser().parse_args(argv)
        if args.command == "stage":
            print(json.dumps(_run_stage(args)))
            return 0
        result = _run_verify(args)
        print(json.dumps(result))
        return 0 if result["ok"] else 1
    except StageError as exc:
        _report_failure(exc)
        return 1
    except KeyboardInterrupt:
        _report_failure("interrupted")
        return 1
    except Exception as exc:  # keep every failure to one line and a non-zero status
        _report_failure(f"unexpected error: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
