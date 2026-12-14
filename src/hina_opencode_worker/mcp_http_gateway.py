"""Muse MCP HTTP gateway (ADR-001) — Streamable HTTP MCP in front of the
stdio MCP proxy.

This is a relay only. It translates one HTTP POST into one JSON-RPC
message for a short-lived ``mcp_proxy.py`` child and back. It owns no job
state, no tool schemas, no approvals and no model selection: all of that
lives in the supervisor and in ``docs/contracts/mcp-tools.json``, which the
proxy child loads verbatim. The gateway never parses or rewrites tool
arguments; it only parses the JSON-RPC envelope to tell a notification
(no ``id``) from a request.

One narrow exception to ADR-001 decision 5 (see its 2026-12-11 (2)
revision): a server-side allowlist. After authentication the gateway reads
the JSON-RPC ``method`` and, only when it is exactly ``tools/call``, the
string ``params.name``. An unlisted tool is refused with a JSON-RPC error
before any child is spawned. No other part of a request is read or changed
and no response is rewritten.

Trust boundaries (ADR-001):
- bind host must be 127.0.0.1 or a Tailscale IPv4 address (100.64.0.0/10).
  Anything else is refused BEFORE bind() (exit 2); getsockname() is
  re-checked after bind and a mismatch exits with 3 (E_NOT_LOOPBACK).
  There is no --public option.
- Bearer token only. The token value lives in a 0600 file owned by the
  same UID with exactly one link; it must be ASCII with no whitespace.
  Only its path is in the config. No token, challenge, approval key or
  raw command is ever logged.
- Origin is checked only when the header is present (browser defence);
  non-browser MCP clients send none. Origin is not authentication.
- One proxy child per HTTP POST; the child closing never cancels a job
  (MCP.md §1, T15). The gateway is stateless: no Mcp-Session-Id is
  issued, and any session header a client sends is ignored. Job state
  lives in the supervisor/SQLite journal.
- TLS is terminated either by this process (cert/key paths in config)
  or, preferably, by ``tailscale serve --https=443`` in front of a
  loopback plain-HTTP gateway. Plain HTTP is only ever bound to
  loopback or a Tailscale address.

Hardening added after independent review R1:
- every response carries ``Connection: close`` (no keep-alive), so an
  unread body can never be parsed as a second request;
- a 15 s socket timeout and a bounded ``max_concurrent_requests``
  semaphore (503 + Retry-After when full);
- one deadline governs the whole proxy round trip; the child is killed
  and reaped immediately on timeout, oversize output or abnormal end;
- the relayed response is capped at 256 KiB, never truncated;
- secret and log files are opened with ``O_NOFOLLOW`` and verified by
  ``fstat`` (regular, own UID, 0600; secrets also exactly one link).

Stdlib only. Python 3.12+.
"""
from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import os
import re
import select
import signal
import socketserver
import ssl
import stat as statmod
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:  # package import
    from .artifacts import redact_text
    from .mcp_proxy import load_tools_doc
except ImportError:  # pragma: no cover - direct script execution
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from hina_opencode_worker.artifacts import redact_text  # noqa: E402
    from hina_opencode_worker.mcp_proxy import load_tools_doc  # noqa: E402

MAX_BODY_BYTES = 256 * 1024            # MCP.md §5 input envelope bound
MAX_RESPONSE_BYTES = 256 * 1024        # MCP.md §5 relayed response bound
MAX_TOKEN_FILE_BYTES = 4096            # cap on the bearer token read
TAILNET_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
MIN_TOKEN_LENGTH = 32
MAX_CLIENT_TOKENS = 16
RESERVED_CLIENTS = {"primary", "default", "anonymous", "unknown"}
DEFAULT_TIMEOUT_SECONDS = 40.0         # client timeout is 45s; stay under it
HANDLER_TIMEOUT_SECONDS = 15           # slow/idle client cannot hold a thread
DEFAULT_MAX_CONCURRENT_REQUESTS = 4
MAX_CONCURRENT_REQUESTS_LIMIT = 16
CHILD_ENV_KEYS = ("HOME", "PATH", "LANG", "LC_ALL", "TMPDIR")
SECRET_FILE_MODE = 0o600

REQUIRED_CONFIG_KEYS = {"bind_host", "port", "socket", "tools", "python",
                        "bearer_token_file", "allowed_tools"}
OPTIONAL_CONFIG_KEYS = {"allowed_origins", "tls_cert_file", "tls_key_file",
                        "proxy_log", "log_file", "request_timeout_seconds",
                        "max_concurrent_requests", "client_tokens"}

E_OK, E_REFUSED, E_NOT_LOOPBACK = 0, 2, 3

_CONTENT_LENGTH_RE = re.compile(r"[0-9]+")


class GatewayError(Exception):
    """Config or bind refusal. Message is safe to show (no secrets)."""


class NotLoopbackError(GatewayError):
    """The kernel bound something other than the configured host (exit 3)."""


class ProxyError(Exception):
    """The proxy child failed. Never a job verdict."""


class ProxyTimeout(ProxyError):
    """The proxy child did not answer before the request deadline."""


class ProxyResponseTooLarge(ProxyError):
    """The proxy child wrote a line above the 256 KiB response cap."""


# ------------------------------------------------------------- validation

def validate_bind_host(host: str) -> None:
    """Allow only loopback or a Tailscale IPv4 address."""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        raise GatewayError("bind host %r is not a plain IPv4 address" % host)
    if isinstance(addr, ipaddress.IPv6Address):
        raise GatewayError("bind host %r: IPv6 is not supported" % host)
    if addr.is_loopback or addr in TAILNET_NETWORK:
        return
    raise GatewayError(
        "bind host %r is not loopback or Tailscale (100.64.0.0/10); "
        "public exposure needs a separate ADR" % host)


def owned_file(path: str, key: str, flags: int = os.O_RDONLY,
               mode: int = SECRET_FILE_MODE) -> int:
    """Open a secret file without following links and verify the descriptor.

    The ``owned_file()`` pattern from
    ``docs/deploy/launchd/opencode-service.py`` (commit 537b772): open with
    O_NOFOLLOW | O_NONBLOCK, then fstat the descriptor. The file must be
    regular, owned by this UID, have exactly one link and mode 0600.
    Returns the open descriptor; callers read from it and close it. Every
    OSError becomes a GatewayError that names the config key only.
    """
    try:
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, mode)
    except (OSError, ValueError) as exc:
        raise GatewayError("%s: cannot open (%s)"
                           % (key, type(exc).__name__)) from None
    try:
        info = os.fstat(fd)
        if not statmod.S_ISREG(info.st_mode):
            raise GatewayError("%s must be a regular file" % key)
        if info.st_uid != os.getuid():
            raise GatewayError("%s must be owned by this user" % key)
        if info.st_nlink != 1:
            raise GatewayError("%s must have exactly one link" % key)
        if statmod.S_IMODE(info.st_mode) != mode:
            raise GatewayError("%s must have mode %04o" % (key, mode))
        return fd
    except BaseException:
        os.close(fd)
        raise


def _close_quietly(fh) -> None:
    if fh is None:
        return
    try:
        fh.close()
    except OSError:
        pass


def _close_fd_quietly(fd: int | None) -> None:
    if fd is None:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _tool_names(tools_path: str) -> list:
    """Read the tool names from the contract file the ``tools`` key names.

    The gateway must not hard-code the eight names: the contract file is the
    only definition. Every failure becomes a GatewayError that names the
    config key, never a raw traceback. The file is read here with a context
    manager (``mcp_proxy.load_tools_doc`` leaves its file handle to the GC).
    """
    try:
        with open(tools_path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise GatewayError("tools doc unreadable: %s" % type(exc).__name__)
    if not isinstance(doc, dict):
        raise GatewayError("tools doc must be a JSON object")
    tools = doc.get("tools")
    if not isinstance(tools, list):
        raise GatewayError("tools doc has no tool list")
    names = []
    for entry in tools:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"),
                                                           str):
            raise GatewayError("tools doc has a tool without a string name")
        names.append(entry["name"])
    return names


def _validate_clients(clients: dict) -> None:
    if not isinstance(clients, dict) or len(clients) > MAX_CLIENT_TOKENS:
        raise GatewayError("client_tokens must be an object with at most 16 entries")
    for name, value in clients.items():
        if (not isinstance(name, str) or name in RESERVED_CLIENTS
                or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", name)):
            raise GatewayError("invalid or reserved client name")
        if not isinstance(value, str) or not value:
            raise GatewayError("client_tokens entry must be a non-empty string")


def load_config(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise GatewayError("cannot read config: %s" % type(exc).__name__)
    if not isinstance(cfg, dict):
        raise GatewayError("config must be a JSON object")
    unknown = set(cfg) - REQUIRED_CONFIG_KEYS - OPTIONAL_CONFIG_KEYS
    if unknown:
        raise GatewayError("unknown config keys: %s" % sorted(unknown))
    missing = REQUIRED_CONFIG_KEYS - set(cfg)
    if missing:
        raise GatewayError("missing config keys: %s" % sorted(missing))
    validate_bind_host(str(cfg["bind_host"]))
    port = cfg["port"]
    if not isinstance(port, int) or isinstance(port, bool) \
            or not 1 <= port <= 65535:
        raise GatewayError("port must be an integer 1..65535")
    for key in ("socket", "tools", "python"):
        if not isinstance(cfg[key], str) or not cfg[key]:
            raise GatewayError("%s must be a non-empty path" % key)
    if not os.path.isfile(cfg["tools"]):
        raise GatewayError("tools doc missing: %s" % cfg["tools"])
    if not (os.path.isfile(cfg["python"]) and os.access(cfg["python"], os.X_OK)):
        raise GatewayError("python interpreter missing/not executable: %s"
                           % cfg["python"])
    known_tools = _tool_names(cfg["tools"])
    allowed = cfg["allowed_tools"]
    if not isinstance(allowed, list):
        raise GatewayError("allowed_tools must be a list")
    if not all(isinstance(name, str) for name in allowed):
        raise GatewayError("allowed_tools must contain only strings")
    if len(set(allowed)) != len(allowed):
        raise GatewayError("allowed_tools must not contain duplicates")
    unknown_tools = sorted(set(allowed) - set(known_tools))
    if unknown_tools:
        raise GatewayError("allowed_tools names unknown tools: %s"
                           % unknown_tools)
    origins = cfg.get("allowed_origins", [])
    if not isinstance(origins, list) or not all(
            isinstance(o, str) for o in origins):
        raise GatewayError("allowed_origins must be a list of strings")
    timeout = cfg.get("request_timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) \
            or not 1 <= timeout <= 45:
        raise GatewayError("request_timeout_seconds must be 1..45")
    limit = cfg.get("max_concurrent_requests",
                    DEFAULT_MAX_CONCURRENT_REQUESTS)
    if not isinstance(limit, int) or isinstance(limit, bool) \
            or not 1 <= limit <= MAX_CONCURRENT_REQUESTS_LIMIT:
        raise GatewayError("max_concurrent_requests must be an integer 1..%d"
                           % MAX_CONCURRENT_REQUESTS_LIMIT)
    cert, key = cfg.get("tls_cert_file"), cfg.get("tls_key_file")
    if bool(cert) != bool(key):
        raise GatewayError("tls_cert_file and tls_key_file go together")
    if cert:
        if not os.path.isfile(cert):
            raise GatewayError("TLS cert file missing: %s" % cert)
        _close_fd_quietly(owned_file(key, "tls_key_file"))
    clients = cfg.setdefault("client_tokens", {})
    _validate_clients(clients)
    paths = {"bearer_token_file": cfg["bearer_token_file"]}
    paths.update({f"client_tokens.{name}": path for name, path in clients.items()})
    identities = set()
    for key, token_path in paths.items():
        if not isinstance(token_path, str) or not token_path:
            raise GatewayError("%s must be a non-empty path" % key)
        fd = owned_file(token_path, key)
        try:
            info = os.fstat(fd)
        finally:
            _close_fd_quietly(fd)
        identity = (info.st_dev, info.st_ino)
        if identity in identities:
            raise GatewayError("duplicate bearer token file across clients")
        identities.add(identity)
    cfg = dict(cfg)
    cfg.setdefault("allowed_origins", [])
    cfg.setdefault("request_timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
    cfg.setdefault("max_concurrent_requests",
                   DEFAULT_MAX_CONCURRENT_REQUESTS)
    return cfg


def load_bearer_token(path: str, key: str = "bearer_token_file") -> str:
    """Read the token from the already-verified descriptor (max 4096 B).

    The token must be ASCII, at least 32 characters and contain no
    whitespace or other non-printable characters.
    """
    fd = owned_file(path, key)
    try:
        fh = os.fdopen(fd, "rb")
    except (OSError, ValueError):
        _close_fd_quietly(fd)
        raise GatewayError(f"{key} unreadable")
    try:
        with fh:
            data = fh.read(MAX_TOKEN_FILE_BYTES + 1)
    except OSError as exc:
        raise GatewayError(f"{key} unreadable: {type(exc).__name__}") from None
    if len(data) > MAX_TOKEN_FILE_BYTES:
        raise GatewayError(f"{key} must be at most {MAX_TOKEN_FILE_BYTES} bytes")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise GatewayError(f"{key} must be ASCII") from None
    token = text.rstrip("\r\n")
    if len(token) < MIN_TOKEN_LENGTH:
        raise GatewayError(f"{key} must hold one token of at least {MIN_TOKEN_LENGTH} characters")
    if any(ch.isspace() or not ch.isprintable() for ch in token):
        raise GatewayError(f"{key} must not contain whitespace")
    return token


def _merge_tokens(primary: str, extra: dict[str, str]) -> dict[str, str]:
    if not isinstance(primary, str) or not primary:
        raise GatewayError("invalid primary bearer token")
    _validate_clients(extra)
    tokens = {"primary": primary}
    for name, token in extra.items():
        if any(hmac.compare_digest(token.encode(), other.encode())
               for other in tokens.values()):
            raise GatewayError("duplicate bearer token across clients")
        tokens[name] = token
    return tokens


def load_client_tokens(cfg: dict) -> dict[str, str]:
    primary = load_bearer_token(cfg["bearer_token_file"])
    extra = {name: load_bearer_token(path, f"client_tokens.{name}")
             for name, path in (cfg.get("client_tokens") or {}).items()}
    return _merge_tokens(primary, extra)


# --------------------------------------------------------------- auth

def _header_values(headers, name: str) -> list:
    """All values for a header, also for a plain dict in unit tests."""
    get_all = getattr(headers, "get_all", None)
    if callable(get_all):
        values = get_all(name)
        if values is not None:
            return list(values)
    value = headers.get(name)
    return [] if value is None else [value]


def check_bearer(headers, token: str) -> bool:
    """Exactly one ``Authorization: Bearer <token>``; never raises."""
    try:
        values = _header_values(headers, "Authorization")
        if len(values) != 1 or not token:
            return False
        auth = values[0]
        if not auth.startswith("Bearer "):
            return False
        presented = auth[len("Bearer "):]
        if not presented:
            return False
        return hmac.compare_digest(presented.encode("utf-8"),
                                   token.encode("utf-8"))
    except Exception:  # never let a malformed header crash the handler
        return False


def authenticate_bearer(headers, client_tokens: dict[str, str]) -> str | None:
    """Check every client even after a match."""
    try:
        values = _header_values(headers, "Authorization")
        if len(values) != 1 or not values[0].startswith("Bearer "):
            return None
        presented = values[0][len("Bearer "):].encode("utf-8")
        if not presented:
            return None
        matched = None
        for name, token in client_tokens.items():
            if hmac.compare_digest(presented, token.encode("utf-8")):
                matched = name
        return matched
    except Exception:
        return None


def check_origin(headers, allowed_origins) -> bool:
    """Origin is enforced only when the header is present; duplicates 403."""
    values = _header_values(headers, "Origin")
    if not values:
        return True
    if len(values) > 1:
        return False
    return values[0] in (allowed_origins or ())


# -------------------------------------------------------- proxy session

def _src_dir() -> str:
    return str(Path(__file__).resolve().parents[1])


# In-flight children, so SIGTERM can kill and reap them (R1-16.3).
_ACTIVE_CHILDREN: set = set()
_ACTIVE_LOCK = threading.Lock()


def _kill_process(proc) -> None:
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=1.0)
    except (subprocess.TimeoutExpired, OSError):
        pass


def kill_active_children() -> None:
    """Kill and reap any child still running; never wait for it."""
    with _ACTIVE_LOCK:
        procs = list(_ACTIVE_CHILDREN)
        _ACTIVE_CHILDREN.clear()
    for proc in procs:
        _kill_process(proc)


class StdioProxySession:
    """One short-lived mcp_proxy.py child for one HTTP POST.

    The child gets an allowlisted environment only. One deadline governs
    the whole round trip; stdout is read with non-blocking ``os.read``
    inside ``select`` (never a blocking ``readline``).
    """

    def __init__(self, *, python: str, socket_path: str, tools_path: str,
                 proxy_log=None, timeout: float = DEFAULT_TIMEOUT_SECONDS):
        self.python = python
        self.socket_path = socket_path
        self.tools_path = tools_path
        self.proxy_log = proxy_log
        self.timeout = timeout
        self.proc = None
        self._log_fh = None

    # -- lifecycle ----------------------------------------------------
    def __enter__(self):
        src = _src_dir()
        env = {key: os.environ[key] for key in CHILD_ENV_KEYS
               if key in os.environ}
        env["PYTHONPATH"] = src
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        stderr = subprocess.DEVNULL
        if self.proxy_log:
            try:
                self._log_fh = _open_verified_log(self.proxy_log, "proxy_log")
            except (GatewayError, OSError):
                self._log_fh = None
                raise ProxyError("proxy log unusable")
            stderr = self._log_fh
        try:
            proc = subprocess.Popen(
                [self.python, "-m", "hina_opencode_worker.mcp_proxy",
                 "--socket", self.socket_path, "--tools", self.tools_path],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=stderr, env=env)
        except OSError:
            _close_quietly(self._log_fh)
            self._log_fh = None
            raise ProxyError("proxy spawn failed")
        self.proc = proc
        with _ACTIVE_LOCK:
            _ACTIVE_CHILDREN.add(proc)
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def close(self) -> None:
        proc, log_fh = self.proc, self._log_fh
        self.proc = None
        self._log_fh = None
        if proc is not None:
            with _ACTIVE_LOCK:
                _ACTIVE_CHILDREN.discard(proc)
            try:
                if proc.stdin and not proc.stdin.closed:
                    proc.stdin.close()
            except OSError:
                pass
            # No 5 s wait for stdin EOF: a child that ignores EOF is killed.
            try:
                proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                _kill_process(proc)
            except OSError:
                pass
            try:
                if proc.stdout is not None:
                    proc.stdout.close()
            except OSError:
                pass
        _close_quietly(log_fh)

    # -- relay --------------------------------------------------------
    def request(self, msg: dict) -> dict | None:
        """Send one JSON-RPC message; return the response, or None for a
        notification. Raises ProxyTimeout / ProxyResponseTooLarge /
        ProxyError on transport failure. Never a job verdict."""
        proc = self.proc
        if proc is None:
            raise ProxyError("proxy session is closed")
        line = (json.dumps(msg, ensure_ascii=False,
                           separators=(",", ":")) + "\n").encode("utf-8")
        if len(line) > MAX_BODY_BYTES:
            raise ProxyError("request exceeds 256KiB")
        deadline = time.monotonic() + self.timeout
        self._write_line(proc, line, deadline)
        if "id" not in msg:
            return None  # notification: no response is expected
        return self._read_response(proc, deadline)

    @staticmethod
    def _abort(proc) -> None:
        with _ACTIVE_LOCK:
            _ACTIVE_CHILDREN.discard(proc)
        _kill_process(proc)

    def _write_line(self, proc, line: bytes, deadline: float) -> None:
        stdin = proc.stdin
        if stdin is None:
            raise ProxyError("proxy stdin unavailable")
        try:
            fd = stdin.fileno()
            os.set_blocking(fd, False)
        except (OSError, ValueError):
            raise ProxyError("proxy stdin unavailable")
        view = memoryview(line)
        while view:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._abort(proc)
                raise ProxyTimeout("proxy stdin timed out")
            try:
                _, writable, _ = select.select([], [fd], [], remaining)
            except (OSError, ValueError):
                self._abort(proc)
                raise ProxyError("proxy stdin select failed")
            if not writable:
                self._abort(proc)
                raise ProxyTimeout("proxy stdin timed out")
            try:
                written = os.write(fd, view)
            except BlockingIOError:
                continue
            except (BrokenPipeError, OSError):
                self._abort(proc)
                raise ProxyError("proxy stdin failed")
            view = view[written:]

    def _read_response(self, proc, deadline: float) -> dict:
        out = proc.stdout
        if out is None:
            raise ProxyError("proxy stdout unavailable")
        try:
            fd = out.fileno()
            os.set_blocking(fd, False)
        except (OSError, ValueError):
            raise ProxyError("proxy stdout unavailable")
        buf = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._abort(proc)
                raise ProxyTimeout("proxy response timed out")
            try:
                ready, _, _ = select.select([fd], [], [], remaining)
            except (OSError, ValueError):
                self._abort(proc)
                raise ProxyError("proxy stdout select failed")
            if not ready:
                self._abort(proc)
                raise ProxyTimeout("proxy response timed out")
            try:
                chunk = os.read(fd, 65536)
            except BlockingIOError:
                continue
            except OSError:
                self._abort(proc)
                raise ProxyError("proxy stdout failed")
            if not chunk:
                self._abort(proc)
                raise ProxyError("proxy closed stdout without a response")
            buf.extend(chunk)
            newline = buf.find(b"\n")
            if newline < 0:
                if len(buf) > MAX_RESPONSE_BYTES:
                    self._abort(proc)
                    raise ProxyResponseTooLarge("proxy response too large")
                continue
            line = bytes(buf[:newline])
            if len(line) > MAX_RESPONSE_BYTES:
                self._abort(proc)
                raise ProxyResponseTooLarge("proxy response too large")
            try:
                resp = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
                self._abort(proc)
                raise ProxyError("proxy returned invalid JSON")
            if not isinstance(resp, dict):
                self._abort(proc)
                raise ProxyError("proxy returned a non-object")
            return resp


# Proxy session factory, patchable by tests (offline fake).
PROXY_SESSION_FACTORY = StdioProxySession


# ------------------------------------------------------------ HTTP layer

def _is_json_rpc_object(obj) -> bool:
    return (isinstance(obj, dict) and obj.get("jsonrpc") == "2.0"
            and isinstance(obj.get("method"), str))


# Serialize _log() writes; redact before writing anywhere.
_LOG_LOCK = threading.Lock()


def _emit_log(message: str) -> None:
    safe, _ = redact_text(message)
    line = safe[:500] + "\n"
    with _LOG_LOCK:
        try:
            sys.stderr.write(line)
            sys.stderr.flush()
        except (OSError, ValueError):
            pass


class GatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = ""
    sys_version = ""
    timeout = HANDLER_TIMEOUT_SECONDS   # slow/idle client cannot hold a thread

    # -- plumbing -----------------------------------------------------
    def log_message(self, *args):  # silence default access logging
        return

    def _log_request_line(self, line: str) -> None:
        if self._client_id:
            line += f" client={self._client_id}"
        tokens = getattr(self.server, "client_tokens", None) or {"primary": self.server.token}
        for token in tokens.values():
            line = line.replace(token, "[REDACTED]")
        _emit_log(line)

    def _log(self, status: int) -> None:
        # Query strings never reach the log (they may carry a token).
        self._log_request_line("%s %s -> %d" % (
            self.command, self.path.split("?", 1)[0], status))

    def _start_response(self, status: int, *, content_type=None,
                        content_length: int = 0,
                        extra_headers: dict | None = None) -> None:
        self.send_response(status)
        if content_type is not None:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(content_length))
        self.send_header("Connection", "close")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self._headers_sent = True
        self.close_connection = True    # no keep-alive: no request desync
        self.end_headers()

    def _send_json(self, status: int, obj: dict,
                   extra_headers: dict | None = None) -> None:
        body = json.dumps(obj, ensure_ascii=False,
                          separators=(",", ":")).encode("utf-8")
        self._start_response(status, content_type="application/json",
                             content_length=len(body),
                             extra_headers=extra_headers)
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except OSError:
                pass
        self._log(status)

    def _send_empty(self, status: int) -> None:
        self._start_response(status, content_length=0)
        self._log(status)

    def _error(self, status: int, code: str, message: str) -> None:
        self._send_json(status, {"error": {"code": code, "message": message}})

    def _method_not_allowed(self) -> None:
        self._send_json(405, {"error": "method not allowed"},
                        extra_headers={"Allow": "POST"})

    def handle_one_request(self):
        self._client_id: str | None = None
        try:
            super().handle_one_request()
        except Exception as exc:  # fixed 500, never a traceback to a client
            _emit_log("unhandled handler error: %s" % type(exc).__name__)
            if not getattr(self, "_headers_sent", False):
                try:
                    self._send_json(500, {"error": "internal error"})
                except Exception:
                    pass
            self.close_connection = True

    # -- auth ---------------------------------------------------------
    def _authorized(self) -> bool:
        client = authenticate_bearer(self.headers, getattr(self.server, "client_tokens", None)
                                     or {"primary": self.server.token})
        if client is None:
            self._send_json(401, {"error": {
                "code": "UNAUTHENTICATED", "message": "bearer token required"}},
                extra_headers={"WWW-Authenticate": "Bearer"})
            return False
        self._client_id = client
        if not check_origin(self.headers, self.server.config.get(
                "allowed_origins", [])):
            self._error(403, "FORBIDDEN", "origin not allowed")
            return False
        return True

    # -- routes -------------------------------------------------------
    def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler naming
        if self.path == "/healthz":
            self._send_json(200, {"status": "ok"})
            return
        if self.path == "/readyz":
            if not self._authorized():
                return
            cfg = self.server.config
            ready = (os.path.exists(cfg["socket"])
                     and os.path.isfile(cfg["tools"]))
            if ready:
                self._send_json(200, {"status": "ready"})
            else:
                self._send_json(503, {"status": "not_ready"})
            return
        if self.path == "/mcp":
            self._method_not_allowed()   # Streamable HTTP: no SSE on GET
            return
        self._error(404, "NOT_FOUND", "unknown path")

    def do_POST(self):  # noqa: N802 - BaseHTTPRequestHandler naming
        if self.path != "/mcp":
            self._error(404, "NOT_FOUND", "unknown path")
            return
        if not self._authorized():
            return
        semaphore = getattr(self.server, "semaphore", None)
        if semaphore is not None and not semaphore.acquire(blocking=False):
            self._send_json(503, {"error": "busy"},
                            extra_headers={"Retry-After": "1"})
            return
        try:
            self._handle_mcp_post()
        finally:
            if semaphore is not None:
                semaphore.release()

    # -- server-side tool allowlist (ADR-001 rev. 2026-12-11 (2)) ------
    @staticmethod
    def _refusal_id(msg):
        """The request id, or null for a missing or non-scalar id."""
        rid = msg.get("id")
        return None if isinstance(rid, (dict, list)) else rid

    def _refuse_tool_call(self, msg, message: str) -> None:
        # HTTP 200 + JSON-RPC error: the request was well-formed and
        # authenticated, the gateway policy simply refuses it. The tool
        # name is never echoed back.
        self._send_json(200, {"jsonrpc": "2.0",
                              "id": self._refusal_id(msg),
                              "error": {"code": -32001, "message": message}})

    def _log_tool_refusal(self, msg, refused_name) -> None:
        known = getattr(self.server, "known_tools", frozenset())
        name = refused_name if refused_name in known else "unknown"
        self._log_request_line("%s refused name=%s" % (msg.get("method"), name))

    def _tool_call_allowed(self, msg) -> bool:
        """False when the request was refused (the response is already sent).

        Only the exact method string ``tools/call`` is inspected. Any other
        method -- ``tools/call `` with a trailing space, ``Tools/Call``,
        ``tools/list``, a notification -- is relayed exactly as before.
        """
        if msg.get("method") != "tools/call":
            return True
        params = msg.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        if not isinstance(params, dict) or not isinstance(name, str):
            self._log_tool_refusal(msg, None)
            self._refuse_tool_call(msg, "invalid tools/call")
            return False
        allowed = getattr(self.server, "allowed_tools", frozenset())
        if name == "worker_approve" or name not in allowed:
            self._log_tool_refusal(msg, name)
            self._refuse_tool_call(msg, "tool not allowed by gateway policy")
            return False
        return True

    def _handle_mcp_post(self) -> None:
        ctype = self.headers.get("Content-Type") or ""
        media_type = ctype.split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            self._error(415, "INVALID_ARGUMENT",
                        "Content-Type must be application/json")
            return
        if _header_values(self.headers, "Transfer-Encoding"):
            self._error(400, "INVALID_ARGUMENT",
                        "Transfer-Encoding is not supported")
            return
        lengths = _header_values(self.headers, "Content-Length")
        if not lengths:
            self._error(411, "INVALID_ARGUMENT", "Content-Length required")
            return
        if len(lengths) > 1:
            self._error(400, "INVALID_ARGUMENT", "duplicate Content-Length")
            return
        value = lengths[0].strip()
        if not _CONTENT_LENGTH_RE.fullmatch(value):
            self._error(400, "INVALID_ARGUMENT", "bad Content-Length")
            return
        # Never call int() on an arbitrarily long digit string: Python caps
        # int<->str conversion (4300 digits by default) and raises ValueError,
        # which would surface as a 500 (R1b-04). Compare digit counts instead.
        digits = value.lstrip("0")
        if len(digits) > len(str(MAX_BODY_BYTES)):
            self._error(413, "INVALID_ARGUMENT",
                        "request body must be at most 256KiB")
            return
        length = int(digits or "0")
        if length > MAX_BODY_BYTES:
            self._error(413, "INVALID_ARGUMENT",
                        "request body must be at most 256KiB")
            return
        try:
            raw = self.rfile.read(length)
        except OSError:
            self._error(400, "INVALID_ARGUMENT", "request body unreadable")
            return
        if len(raw) != length:
            self._error(400, "INVALID_ARGUMENT", "short request body")
            return
        try:
            msg = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {
                "code": -32700, "message": "parse error"}})
            return
        if isinstance(msg, list):
            self._send_json(400, {"error": "batch requests are not supported"})
            return
        if not _is_json_rpc_object(msg):
            self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {
                "code": -32600, "message": "invalid request"}})
            return
        if not self._tool_call_allowed(msg):
            return
        cfg = self.server.config
        try:
            with PROXY_SESSION_FACTORY(
                    python=cfg["python"], socket_path=cfg["socket"],
                    tools_path=cfg["tools"],
                    proxy_log=cfg.get("proxy_log"),
                    timeout=cfg.get("request_timeout_seconds",
                                    DEFAULT_TIMEOUT_SECONDS)) as session:
                resp = session.request(msg)
        except ProxyTimeout:
            # R1-16.1: distinguish the failure for the client.
            self._send_json(504, {"error": "upstream timeout"})
            return
        except ProxyResponseTooLarge:
            self._send_json(502, {"error": "upstream response too large"})
            return
        except ProxyError:
            self._send_json(502, {"error": "upstream failed"})
            return
        if resp is None:  # notification: 202, no body (MCP Streamable HTTP)
            self._send_empty(202)
            return
        body = json.dumps(resp, ensure_ascii=False,
                          separators=(",", ":")).encode("utf-8")
        if len(body) > MAX_RESPONSE_BYTES:  # defensive: never truncate
            self._send_json(502, {"error": "upstream response too large"})
            return
        self._start_response(200, content_type="application/json",
                             content_length=len(body))
        try:
            self.wfile.write(body)
        except OSError:
            pass
        self._log(200)

    # Anything but POST on /mcp is 405 with Allow: POST; other paths 404.
    def _reject_method(self) -> None:
        if self.path == "/mcp":
            self._method_not_allowed()
        else:
            self._error(404, "NOT_FOUND", "unknown path")

    def do_HEAD(self):  # noqa: N802
        self._reject_method()

    def do_PUT(self):  # noqa: N802
        self._reject_method()

    def do_DELETE(self):  # noqa: N802
        self._reject_method()

    def do_PATCH(self):  # noqa: N802
        self._reject_method()

    def do_OPTIONS(self):  # noqa: N802
        self._reject_method()


# -------------------------------------------------------------- server

class GatewayServer(ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):
        # Skip HTTPServer's socket.getfqdn() reverse-DNS lookup: this is a
        # loopback-only server and the lookup can stall startup for tens
        # of seconds on hosts with slow/unreachable DNS.
        socketserver.TCPServer.server_bind(self)
        self.server_name = self.server_address[0]
        self.server_port = self.server_address[1]
    # R1b-01: listening backlog. ``Connection: close`` forces one TCP
    # connection per request, so a burst must queue here and be answered
    # with a clean 503 instead of a TCP reset (stdlib default is 5).
    request_queue_size = 64

    def handle_error(self, request, client_address):
        """One short redacted line; never a traceback, header or body."""
        exc = sys.exc_info()[1]
        name = type(exc).__name__ if exc is not None else "UnknownError"
        _emit_log("handler error: %s" % name)


def make_server(config: dict, token: str, *,
                extra_tokens: dict[str, str] | None = None) -> ThreadingHTTPServer:
    validate_bind_host(str(config["bind_host"]))
    tokens = _merge_tokens(token, {} if extra_tokens is None else extra_tokens)
    server = GatewayServer(
        (str(config["bind_host"]), int(config["port"])), GatewayHandler)
    server.config = config
    server.token = token
    server.client_tokens = tokens
    server.allowed_tools = frozenset(config.get("allowed_tools", ()))
    try:
        server.known_tools = frozenset(_tool_names(config["tools"]))
    except (KeyError, GatewayError):
        # make_server() is also called with minimal configs in tests; the
        # refusal log then falls back to the fixed word "unknown".
        server.known_tools = frozenset()
    server.semaphore = threading.BoundedSemaphore(
        int(config.get("max_concurrent_requests",
                       DEFAULT_MAX_CONCURRENT_REQUESTS)))
    actual = server.socket.getsockname()[0]
    try:
        validate_bind_host(actual)
        matched = actual == str(config["bind_host"])
    except GatewayError:
        matched = False
    if not matched:
        server.server_close()            # close the listening socket first
        raise NotLoopbackError("kernel bound %r, not %r"
                               % (actual, config["bind_host"]))
    cert, key = config.get("tls_cert_file"), config.get("tls_key_file")
    if cert and key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=cert, keyfile=key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    return server


def _open_verified_log(path: str, key: str = "log_file"):
    """Open a log with O_NOFOLLOW|O_APPEND|O_CREAT|O_NONBLOCK, verify by fstat.

    O_NONBLOCK keeps a pre-existing FIFO at the log path from blocking the
    open (R1b-02); the fstat regular-file check then refuses it. Blocking
    mode is restored only after the descriptor is known to be a regular file.
    """
    if not path:
        return None
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT
                     | os.O_NOFOLLOW | os.O_NONBLOCK, SECRET_FILE_MODE)
    except OSError as exc:
        raise GatewayError("%s: cannot open (%s)"
                           % (key, type(exc).__name__))
    try:
        info = os.fstat(fd)
        if not (statmod.S_ISREG(info.st_mode)
                and info.st_uid == os.getuid()
                and statmod.S_IMODE(info.st_mode) == SECRET_FILE_MODE):
            raise GatewayError(
                "%s must be a 0600 regular file owned by this user" % key)
        os.set_blocking(fd, True)
        return os.fdopen(fd, "a", encoding="utf-8")
    except BaseException:
        os.close(fd)
        raise


def _open_log(path: str | None):
    return _open_verified_log(path, "log_file") if path else None


def check_config(path: str) -> int:
    """Validate config, token and tools doc without binding or listening."""
    try:
        cfg = load_config(path)
        tokens = load_client_tokens(cfg)
        load_tools_doc(cfg["tools"])
    except (GatewayError, SystemExit) as exc:
        print("check: FAIL: %s" % exc, file=sys.stderr)
        return E_REFUSED
    print("check: OK bind=%s:%d tools=%s allowed_tools=%s clients=%s"
          % (cfg["bind_host"], cfg["port"], cfg["tools"],
             ",".join(sorted(cfg["allowed_tools"])), ",".join(sorted(tokens))))
    return E_OK


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", required=True,
                    help="JSON config file (paths only; no secrets inside)")
    ap.add_argument("--check", action="store_true",
                    help="validate config/token/tools and exit; do not serve")
    ap.add_argument("--log-file", default=None,
                    help="0600 append file for gateway stderr (redacted)")
    ns = ap.parse_args(argv)

    if ns.check:
        return check_config(ns.config)

    log_fh = None
    try:
        cfg = load_config(ns.config)
        tokens = load_client_tokens(cfg)
        extra = {name: value for name, value in tokens.items() if name != "primary"}
        log_path = ns.log_file or cfg.get("log_file")
        try:
            log_fh = _open_log(log_path)
        except GatewayError as exc:
            print("REFUSED: %s" % exc, file=sys.stderr)
            return E_REFUSED
        if log_fh is not None:
            sys.stderr = log_fh
        try:
            if extra:
                server = make_server(cfg, tokens["primary"], extra_tokens=extra)
            else:
                server = make_server(cfg, tokens["primary"])
        except NotLoopbackError as exc:
            print("REFUSED: %s" % exc, file=sys.stderr)
            return E_NOT_LOOPBACK
        except GatewayError as exc:
            print("REFUSED: %s" % exc, file=sys.stderr)
            return E_REFUSED
        except OSError as exc:
            print("REFUSED: bind failed: %s" % type(exc).__name__,
                  file=sys.stderr)
            return E_REFUSED
        safe, _ = redact_text(
            "gateway listening on %s:%d" % (cfg["bind_host"], cfg["port"]))
        print(safe, file=sys.stderr, flush=True)

        def _stop(signum, _frame):
            # shutdown() blocks until serve_forever notices, so run it
            # off the signal handler thread.
            threading.Thread(target=server.shutdown, daemon=True).start()

        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
        server.serve_forever(poll_interval=0.5)
        server.server_close()
        # Stop accepting, then kill and reap any child still running
        # (R1-16.3): do not wait for it.
        kill_active_children()
        print("gateway stopped", file=sys.stderr, flush=True)
        return E_OK
    except GatewayError as exc:
        print("REFUSED: %s" % exc, file=sys.stderr)
        return E_REFUSED
    finally:
        _close_quietly(log_fh)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
