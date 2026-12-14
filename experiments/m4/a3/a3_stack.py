#!/usr/bin/env python3
"""M4-A3 shared constants and read-only discovery helpers.

Fixed addressing (A3 brief): the tunnel-local endpoint listens on the
FIXED loopback endpoint below — never an ephemeral port, never a
non-loopback bind. These constants are the single source of truth for
the values recorded in HANDOFF-A3 and CHATGPT-SETUP.md.

Discovery here is deliberately read-only (lsof): the
A3 run never starts, restarts or touches the V1 `opencode serve`
runtime or cokacremote — it only observes where they already are.
"""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT_REPO = HERE.parents[2]

# --- fixed localhost endpoint (recorded in HANDOFF-A3/CHATGPT-SETUP.md) ---
FIXED_HOST = "127.0.0.1"
FIXED_PORT = 8899                    # manual-fixed; NOT ephemeral
# Port of the worker's own dedicated OpenCode server (ADR-004), started
# by the launchd shim (stack-order.sh). The probe resolves the listener
# owner on this port and never looks at any other OpenCode process.
OPENCODE_SERVICE_PORT = 48374
MCP_PATH = "/mcp"                    # connector-side path convention
# SUT is USER-designated every time (coordinator decision 2026-10-20,
# dispatch ctx_207ca37eaf95): the original opencode/glm-5.3-flash-free is
# provider-403 FreeTierError-blocked on this network and the insistence
# on it was withdrawn. Never auto-switch; this constant only records the
# current user selection.
SUT_MODEL = "opencode-go/muse-spark-1.3-contributor"

# supervisor root: the documented product runtime path (MCP.md §1).
# Manual start only — this run installs no service (launchd stays a draft).
DEFAULT_ROOT = os.path.expanduser(
    "~/Library/Application Support/HinaOpenCodeWorker")

TOOLS_DOC = str(ROOT_REPO / "docs" / "contracts" / "mcp-tools.json")


def root_paths(root: str) -> dict:
    return {
        "root": root,
        "sock": os.path.join(root, "run", "supervisor.sock"),
        "pid": os.path.join(root, "run", "supervisor.pid"),
        "endpoint_info": os.path.join(root, "run", "endpoint-info.json"),
        "endpoint_pid": os.path.join(root, "run", "endpoint.pid"),
        "wrapper_pid": os.path.join(root, "run", "wrapper.pid"),
        "logs": os.path.join(root, "logs"),
        "fixture_repo": os.path.join(root, "fixture", "a3-repo"),
    }


def _run(argv: list[str], timeout: float = 10.0) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, timeout=timeout,
                          check=False)


def discover_serve_pid() -> int | None:
    """PID owning the worker's dedicated OpenCode listener (ADR-004).

    Read-only lsof on 127.0.0.1:OPENCODE_SERVICE_PORT; never a signal,
    never a start. No other OpenCode process is inspected. Any lsof
    failure, non-zero exit or ambiguous answer returns None."""
    try:
        p = _run(["lsof", "-nP", "-iTCP:%d" % OPENCODE_SERVICE_PORT,
                  "-sTCP:LISTEN", "-Fpn"])
    except (OSError, subprocess.SubprocessError):
        return None
    if p.returncode != 0:
        return None
    lines = p.stdout.decode("utf-8", "replace").splitlines()
    pids = {line[1:] for line in lines if line.startswith("p")}
    names = {line[1:] for line in lines if line.startswith("n")}
    if len(pids) != 1 or names != {"127.0.0.1:%d" % OPENCODE_SERVICE_PORT}:
        return None
    pid = pids.pop()
    return int(pid) if pid.isdigit() else None


def discover_server_url() -> str:
    """http://127.0.0.1:48374 of the worker's dedicated OpenCode listener.

    The service port is fixed by the launchd shim (stack-order.sh), so
    discovery resolves the listener owner on that port with lsof
    (read-only) instead of taking the first `opencode serve` process.
    Loopback-only listener is a hard requirement."""
    pid = discover_serve_pid()
    if pid is None:
        raise RuntimeError("no listener on the worker's dedicated OpenCode "
                           "port — start the worker chain first (ADR-004); "
                           "this probe never starts it")
    p = _run(["lsof", "-nP", "-a", "-p", str(pid), "-iTCP", "-sTCP:LISTEN"])
    ports = []
    for line in p.stdout.decode().splitlines()[1:]:
        m = re.search(r"127\.0\.0\.1:(\d+)\s*\(LISTEN\)", line)
        if m:
            ports.append(int(m.group(1)))
    if not ports:
        raise RuntimeError("opencode serve pid %s has no loopback LISTEN "
                           "socket (observed via lsof) — refusing to guess"
                           % pid)
    if len(set(ports)) > 1:
        raise RuntimeError("opencode serve pid %s listens on multiple"
                           " loopback ports %s — manual inspection needed"
                           % (pid, sorted(set(ports))))
    return "http://%s:%d" % (FIXED_HOST, ports[0])


PASSWORD_FILE_NAME = "keys/opencode-server-password"
PASSWORD_LIMIT = 4096
PASSWORD_MIN_LENGTH = 32


def _read_server_password(root: str) -> str | None:
    """Read the worker's own server password; values never leave memory.

    Applies the launcher's checks: owned regular single-link file, mode
    0600, no symlink, at most 4096 bytes, and at least 32 printable
    non-whitespace ASCII characters after stripping one trailing newline.
    Any mismatch returns None instead of guessing or falling back."""
    path = os.path.join(root, PASSWORD_FILE_NAME)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o600):
            return None
        chunks = []
        remaining = PASSWORD_LIMIT + 1
        while remaining > 0:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError:
        return None
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    if len(raw) > PASSWORD_LIMIT:
        return None
    try:
        value = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    if value.endswith("\n"):
        value = value[:-1]
    if (len(value) < PASSWORD_MIN_LENGTH or not value.isprintable()
            or any(char.isspace() for char in value)):
        return None
    return value


def ensure_opencode_password_env(root: str | None = None) -> bool:
    """Resolve OPENCODE_PASSWORD without any shared-service fallback.

    Order (ADR-004): an existing shell value wins; otherwise the worker's
    own file ``<root>/keys/opencode-server-password`` is read after the
    launcher's safety checks. ``root`` defaults to DEFAULT_ROOT so callers
    keep working; tests pass a temporary root. Values are never printed or
    logged."""
    if os.environ.get("OPENCODE_PASSWORD"):
        return True
    value = _read_server_password(root or DEFAULT_ROOT)
    if value is None:
        return False
    os.environ["OPENCODE_PASSWORD"] = value
    return True


def check_binaries() -> dict:
    out = {}
    for name in ("lsof", "git"):
        out[name] = shutil.which(name)
    return out


def die(msg: str, code: int = 2) -> None:
    sys.stderr.write("a3: %s\n" % msg)
    raise SystemExit(code)


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def read_pid(path: str) -> int | None:
    try:
        return int(Path(path).read_text().strip())
    except (OSError, ValueError):
        return None
