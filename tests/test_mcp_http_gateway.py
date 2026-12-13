"""Offline tests for the Muse MCP HTTP gateway (ADR-001).

No supervisor, no network beyond loopback, no real mcp_proxy child: the
unit tests patch PROXY_SESSION_FACTORY with a fake that returns canned
JSON-RPC responses. The process-level tests use a generated "python"
executable (a small stdio script) so the real StdioProxySession spawns a
real child that we fully control; it never touches the supervisor.

Run from the repo root:  PYTHONPATH=src python -m unittest discover -s tests -q
"""
from __future__ import annotations

import contextlib
import hmac
import http.client
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import hina_opencode_worker.mcp_http_gateway as gw

TOKEN = "t" * 40  # fake token: 40 chars, never a real secret
DOTS_TOKEN = "d" * 40
PYTHON = sys.executable
REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_CONFIG = REPO_ROOT / "docs/deploy/mcp-http-gateway.example.json"


# --------------------------------------------------------------- helpers

def _write_token(directory: Path, name: str = "token",
                 content: str | None = None, mode: int = 0o600) -> str:
    path = directory / name
    path.write_text((TOKEN if content is None else content) + "\n",
                    encoding="utf-8")
    os.chmod(path, mode)
    return str(path)


ALL_TOOL_NAMES = ("worker_catalog", "worker_start", "worker_status",
                  "worker_wait", "worker_result", "worker_followup",
                  "worker_cancel", "worker_approve")
READ_ONLY_TOOLS = ["worker_catalog", "worker_status", "worker_result"]


def _write_tools(directory: Path, names=None,
                 filename: str = "mcp-tools.json") -> str:
    path = directory / filename
    path.write_text(json.dumps({
        "kind": "implementation_spec_not_live_tools",
        "contract_version": "0.3",
        "tools": [{"name": n} for n in (ALL_TOOL_NAMES if names is None
                                        else names)]}), encoding="utf-8")
    return str(path)


def _base_config(directory: Path, **overrides) -> dict:
    """A VALID config: a real port and a real temporary tools file."""
    cfg = {
        "bind_host": "127.0.0.1",
        "port": 8898,
        "socket": str(directory / "supervisor.sock"),
        "tools": _write_tools(directory),
        "python": PYTHON,
        "bearer_token_file": _write_token(directory),
        "allowed_tools": list(READ_ONLY_TOOLS),
    }
    cfg.update(overrides)
    return cfg


def _parse_http(raw: bytes):
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        raise AssertionError("no HTTP response: %r" % raw[:200])
    lines = head.split(b"\r\n")
    status = int(lines[0].split(b" ")[1])
    headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        key, _, value = line.partition(b":")
        headers.setdefault(key.strip().decode("latin-1"), []).append(
            value.strip().decode("latin-1"))
    return status, headers, body


def _fake_python_script(directory: Path, mode: str) -> tuple[str, Path]:
    """Write an executable that behaves like ``python -m mcp_proxy``.

    The gateway always spawns ``<python> -m hina_opencode_worker.mcp_proxy``;
    this script ignores those arguments and implements one stdio mode. It
    records its PID and its received environment so tests can check the
    child's environment allowlist and that the child was reaped.
    """
    pidfile = directory / "child.pid"
    envfile = directory / "child-env.json"
    linesfile = directory / "child-lines.txt"
    script = directory / "fake-python"
    script.write_text(
        "#!%s\n"
        "import json, os, sys, time\n"
        "MODE = %r\n"
        "PIDFILE = %r\n"
        "ENVFILE = %r\n"
        "LINESFILE = %r\n"
        "ALL = ['worker_catalog', 'worker_start', 'worker_status',\n"
        "       'worker_wait', 'worker_result', 'worker_followup',\n"
        "       'worker_cancel', 'worker_approve']\n"
        "with open(PIDFILE, 'w') as fh:\n"
        "    fh.write(str(os.getpid()))\n"
        "with open(ENVFILE, 'w') as fh:\n"
        "    json.dump(dict(os.environ), fh)\n"
        "def reply(obj):\n"
        "    sys.stdout.write(json.dumps(obj) + '\\n')\n"
        "    sys.stdout.flush()\n"
        "line = sys.stdin.buffer.readline()\n"
        "with open(LINESFILE, 'ab') as fh:\n"
        "    fh.write(line)\n"
        "try:\n"
        "    message = json.loads(line.decode('utf-8'))\n"
        "except Exception:\n"
        "    message = {}\n"
        "mid = message.get('id')\n"
        "if MODE == 'echo':\n"
        "    if message.get('method') == 'tools/list':\n"
        "        reply({'jsonrpc': '2.0', 'id': mid,\n"
        "               'result': {'tools': [{'name': n} for n in ALL]}})\n"
        "    else:\n"
        "        reply({'jsonrpc': '2.0', 'id': mid,\n"
        "               'result': {'echoed': True}})\n"
        "elif MODE == 'nojsonrpc':\n"
        "    reply({'ok': True})\n"
        "elif MODE == 'badjson':\n"
        "    sys.stdout.write('this is not json\\n')\n"
        "    sys.stdout.flush()\n"
        "elif MODE == 'array':\n"
        "    reply([1, 2, 3])\n"
        "elif MODE == 'exit':\n"
        "    sys.exit(1)\n"
        "elif MODE == 'partial':\n"
        "    sys.stdout.write('{\"jsonrpc\": \"2.0\"')\n"
        "    sys.stdout.flush()\n"
        "    time.sleep(30)\n"
        "elif MODE == 'oversize_newline':\n"
        "    sys.stdout.write('x' * (262144 + 1) + '\\n')\n"
        "    sys.stdout.flush()\n"
        "    time.sleep(30)\n"
        "elif MODE == 'oversize_nonewline':\n"
        "    sys.stdout.write('x' * 300000)\n"
        "    sys.stdout.flush()\n"
        "    time.sleep(30)\n"
        "elif MODE == 'hang':\n"
        "    time.sleep(30)\n"
        % (PYTHON, mode, str(pidfile), str(envfile), str(linesfile)),
        encoding="utf-8")
    os.chmod(script, 0o755)
    return str(script), pidfile


class FakeProxySession:
    """Canned proxy: echoes initialize/ping, answers tools/list."""

    def __init__(self, *args, **kwargs):
        self.requests = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def request(self, msg):
        self.requests.append(msg)
        method = msg.get("method")
        if "id" not in msg:
            return None
        if method == "initialize":
            result = {"protocolVersion": "2025-06-18",
                      "capabilities": {"tools": {}},
                      "serverInfo": {"name": "fake", "version": "0"}}
        elif method == "tools/list":
            result = {"tools": [{"name": "worker_catalog"}]}
        else:
            result = {}
        return {"jsonrpc": "2.0", "id": msg["id"], "result": result}


class BlockingProxySession:
    """Holds one request open so a second one can hit the semaphore."""

    started = threading.Event()
    release = threading.Event()

    def __init__(self, *args, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def request(self, msg):
        BlockingProxySession.started.set()
        BlockingProxySession.release.wait(5)
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {}}


# ------------------------------------------------------------ unit tests

class ValidateBindHostTests(unittest.TestCase):
    def test_loopback_ok(self):
        gw.validate_bind_host("127.0.0.1")

    def test_tailnet_ok(self):
        for host in ("100.64.0.1", "100.99.187.64", "100.100.100.100",
                     "100.127.255.254"):
            gw.validate_bind_host(host)

    def test_refused(self):
        for host in ("0.0.0.0", "::", "::1", "192.168.1.10", "10.0.0.5",
                     "8.8.8.8", "100.128.0.1", "101.0.0.1", "localhost",
                     "mac-mini", ""):
            with self.subTest(host=host):
                with self.assertRaisesRegex(gw.GatewayError, "bind host"):
                    gw.validate_bind_host(host)


class BearerAndOriginTests(unittest.TestCase):
    def test_authenticate_checks_every_token(self):
        tokens = {"primary": TOKEN, "dots": DOTS_TOKEN}
        for expected, presented in [*tokens.items(), (None, "wrong")]:
            with self.subTest(expected=expected), mock.patch.object(
                    gw.hmac, "compare_digest", wraps=hmac.compare_digest) as compare:
                headers = {"Authorization": "Bearer " + presented}
                self.assertEqual(gw.authenticate_bearer(headers, tokens), expected)
                self.assertEqual(compare.call_args_list, [
                    mock.call(presented.encode(), value.encode()) for value in tokens.values()])
        duplicate = mock.Mock()
        duplicate.get_all.return_value = ["Bearer " + TOKEN, "Bearer " + DOTS_TOKEN]
        for headers in ({}, duplicate, {"Authorization": "Bearer "},
                        {"Authorization": "bearer " + TOKEN}, {"Authorization": 42}):
            self.assertIsNone(gw.authenticate_bearer(headers, tokens))

    def test_bearer_ok(self):
        self.assertTrue(gw.check_bearer({"Authorization": "Bearer " + TOKEN},
                                        TOKEN))

    def test_bearer_refused(self):
        cases = ({}, {"Authorization": "Bearer " + "x" * 40},
                 {"Authorization": "Bearer"},
                 {"Authorization": "Bearer "},
                 {"Authorization": "Basic " + TOKEN},
                 {"Authorization": "bearer " + TOKEN})
        for headers in cases:
            with self.subTest(headers=headers):
                self.assertFalse(gw.check_bearer(headers, TOKEN))

    def test_bearer_non_ascii_never_raises(self):
        # http.server decodes header bytes as latin-1; such a value must
        # simply fail the comparison (R1-01), never raise TypeError.
        headers = {"Authorization": "Bearer " + "\xc3\xa9" * 20}
        self.assertFalse(gw.check_bearer(headers, TOKEN))

    def test_bearer_empty_token_never_matches(self):
        self.assertFalse(gw.check_bearer({"Authorization": "Bearer "}, ""))

    def test_bearer_duplicate_headers_refused(self):
        class MultiHeaders:
            def get_all(self, name):
                if name == "Authorization":
                    return ["Bearer " + TOKEN, "Bearer wrong"]
                return None

            def get(self, name):  # pragma: no cover - get_all wins
                return None

        self.assertFalse(gw.check_bearer(MultiHeaders(), TOKEN))

    def test_bearer_uses_constant_time_compare(self):
        with mock.patch.object(gw.hmac, "compare_digest",
                               wraps=hmac.compare_digest) as compare:
            self.assertTrue(gw.check_bearer(
                {"Authorization": "Bearer " + TOKEN}, TOKEN))
        compare.assert_called_once()
        presented, expected = compare.call_args[0]
        self.assertIsInstance(presented, bytes)
        self.assertIsInstance(expected, bytes)

    def test_origin_absent_allowed(self):
        self.assertTrue(gw.check_origin({}, ["https://example.invalid"]))

    def test_origin_listed_allowed(self):
        self.assertTrue(gw.check_origin(
            {"Origin": "https://example.invalid"}, ["https://example.invalid"]))

    def test_origin_unlisted_refused(self):
        self.assertFalse(gw.check_origin(
            {"Origin": "https://evil.invalid"}, ["https://example.invalid"]))

    def test_origin_duplicate_refused(self):
        class MultiHeaders:
            def get_all(self, name):
                if name == "Origin":
                    return ["https://example.invalid", "https://evil.invalid"]
                return None

            def get(self, name):  # pragma: no cover - get_all wins
                return None

        self.assertFalse(gw.check_origin(
            MultiHeaders(), ["https://example.invalid"]))


class SecretFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _config_path(self, cfg: dict) -> str:
        path = self.dir / "config.json"
        path.write_text(json.dumps(cfg), encoding="utf-8")
        return str(path)

    # -- owned_file ---------------------------------------------------
    def test_token_file_accepted(self):
        fd = gw.owned_file(_write_token(self.dir), "bearer_token_file")
        os.close(fd)

    def test_token_mode_refused(self):
        path = _write_token(self.dir, mode=0o644)
        with self.assertRaisesRegex(gw.GatewayError,
                                    "bearer_token_file must have mode 0600"):
            gw.owned_file(path, "bearer_token_file")

    def test_token_symlink_refused(self):
        target = _write_token(self.dir)
        link = self.dir / "token-link"
        os.symlink(target, link)
        with self.assertRaisesRegex(gw.GatewayError, "bearer_token_file"):
            gw.owned_file(str(link), "bearer_token_file")

    def test_token_hardlink_refused(self):
        path = _write_token(self.dir)
        os.link(path, self.dir / "token-hardlink")
        with self.assertRaisesRegex(gw.GatewayError,
                                    "must have exactly one link"):
            gw.owned_file(path, "bearer_token_file")

    def test_token_missing_refused(self):
        with self.assertRaisesRegex(gw.GatewayError, "bearer_token_file"):
            gw.owned_file(str(self.dir / "missing"),
                          "bearer_token_file")

    def test_token_wrong_owner_refused(self):
        path = _write_token(self.dir)
        with mock.patch.object(gw.os, "getuid",
                               return_value=os.getuid() + 1):
            with self.assertRaisesRegex(gw.GatewayError,
                                        "must be owned by this user"):
                gw.owned_file(path, "bearer_token_file")

    # -- token content ------------------------------------------------
    def test_token_read(self):
        self.assertEqual(gw.load_bearer_token(_write_token(self.dir)), TOKEN)

    def test_token_short_refused(self):
        path = _write_token(self.dir, name="short", content="tiny")
        with self.assertRaisesRegex(gw.GatewayError, "at least 32"):
            gw.load_bearer_token(path)

    def test_token_non_ascii_refused(self):
        path = self.dir / "nonascii"
        path.write_bytes(b"\xff" * 40)
        os.chmod(path, 0o600)
        with self.assertRaisesRegex(gw.GatewayError, "must be ASCII"):
            gw.load_bearer_token(str(path))

    def test_token_whitespace_refused(self):
        path = _write_token(self.dir, name="space",
                            content="abc def " + "x" * 40)
        with self.assertRaisesRegex(gw.GatewayError,
                                    "must not contain whitespace"):
            gw.load_bearer_token(path)

    def test_token_too_large_refused(self):
        path = self.dir / "huge"
        path.write_bytes(b"a" * 5000)
        os.chmod(path, 0o600)
        with self.assertRaisesRegex(gw.GatewayError, "at most 4096"):
            gw.load_bearer_token(str(path))

    # -- config-level integration -------------------------------------
    def test_config_token_mode_refused(self):
        cfg = _base_config(self.dir)
        os.chmod(cfg["bearer_token_file"], 0o644)
        with self.assertRaisesRegex(gw.GatewayError,
                                    "bearer_token_file must have mode 0600"):
            gw.load_config(self._config_path(cfg))

    def test_config_tls_key_checked(self):
        cert = self.dir / "cert.pem"
        cert.write_text("not a real cert", encoding="utf-8")
        cfg = _base_config(self.dir, tls_cert_file=str(cert),
                           tls_key_file=str(self.dir / "missing-key"))
        with self.assertRaisesRegex(gw.GatewayError, "tls_key_file"):
            gw.load_config(self._config_path(cfg))


class LogFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_log_created_0600(self):
        path = self.dir / "gateway.log"
        fh = gw._open_verified_log(str(path), "log_file")
        fh.close()
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_log_existing_0644_refused(self):
        path = self.dir / "gateway.log"
        path.write_text("x", encoding="utf-8")
        os.chmod(path, 0o644)
        with self.assertRaisesRegex(gw.GatewayError, "log_file"):
            gw._open_verified_log(str(path), "log_file")

    def test_log_symlink_refused(self):
        target = self.dir / "real.log"
        target.write_text("", encoding="utf-8")
        os.chmod(target, 0o600)
        link = self.dir / "link.log"
        os.symlink(target, link)
        with self.assertRaisesRegex(gw.GatewayError, "log_file"):
            gw._open_verified_log(str(link), "log_file")

    def test_log_fifo_refused_after_open(self):
        # R1b-02: O_NONBLOCK lets the open return even for a FIFO; the fstat
        # regular-file check then refuses it. A reader keeps the FIFO open so
        # this test measures the refusal, not a block.
        path = self.dir / "gateway.log"
        os.mkfifo(path, 0o600)
        reader = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            with self.assertRaisesRegex(gw.GatewayError, "regular file"):
                gw._open_verified_log(str(path), "log_file")
        finally:
            os.close(reader)

    def test_log_fifo_without_reader_does_not_block(self):
        # R1b-02: with no reader, O_NONBLOCK makes os.open() fail at once
        # (ENXIO) instead of blocking forever. Run in a subprocess so a
        # regression is a timeout failure, not a hung suite.
        path = self.dir / "gateway.log"
        os.mkfifo(path, 0o600)
        script = ("import sys\n"
                  "sys.path.insert(0, %r)\n"
                  "import hina_opencode_worker.mcp_http_gateway as gw\n"
                  "try:\n"
                  "    gw._open_verified_log(%r, 'log_file')\n"
                  "    print('OPENED')\n"
                  "except gw.GatewayError as exc:\n"
                  "    print('REFUSED', exc)\n"
                  % (str(REPO_ROOT / "src"), str(path)))
        proc = subprocess.run([PYTHON, "-c", script], capture_output=True,
                              text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("REFUSED", proc.stdout)
        self.assertIn("log_file", proc.stdout)


class LoadConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _write_config(self, cfg: dict) -> str:
        path = self.dir / "config.json"
        path.write_text(json.dumps(cfg), encoding="utf-8")
        return str(path)

    def test_valid_config_loads(self):
        loaded = gw.load_config(self._write_config(_base_config(self.dir)))
        self.assertEqual(loaded["client_tokens"], {})
        self.assertEqual(gw.load_client_tokens(loaded), {"primary": TOKEN})
        self.assertEqual(loaded["bind_host"], "127.0.0.1")
        self.assertEqual(loaded["port"], 8898)
        self.assertEqual(loaded["allowed_origins"], [])
        self.assertEqual(loaded["request_timeout_seconds"], 40)
        self.assertEqual(loaded["max_concurrent_requests"], 4)
        self.assertEqual(loaded["allowed_tools"], READ_ONLY_TOOLS)

    def test_client_tokens_checked_and_passed_to_server(self):
        dots = _write_token(self.dir, "dots", DOTS_TOKEN)
        path = self._write_config(_base_config(self.dir, client_tokens={"dots": dots}))
        cfg = gw.load_config(path)
        self.assertEqual(gw.load_client_tokens(cfg), {"primary": TOKEN, "dots": DOTS_TOKEN})
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), \
                mock.patch.object(gw, "make_server", side_effect=gw.GatewayError("stop")) as make:
            self.assertEqual(gw.check_config(path), gw.E_OK)
            self.assertEqual(gw.main(["--config", path]), gw.E_REFUSED)
        make.assert_called_once_with(cfg, TOKEN, extra_tokens={"dots": DOTS_TOKEN})
        self.assertIn("clients=dots,primary", out.getvalue())
        for value in (TOKEN, DOTS_TOKEN):
            self.assertNotIn(value, out.getvalue())

    def test_client_token_invalid_config(self):
        cfg = _base_config(self.dir)
        dots = _write_token(self.dir, "dots", DOTS_TOKEN)
        link = self.dir / "link"
        link.symlink_to(dots)
        cases = [None, [], "dots", {str(i): _write_token(self.dir, str(i)) for i in range(17)},
                 {"dots": dots, "other": dots}]
        cases.extend({name: dots} for name in ("", "A", "_dots", "a.b", "x" * 33,
                                               "primary", "default", "anonymous", "unknown"))
        cases.extend({"dots": path} for path in (
            "", 7, str(self.dir / "missing"), str(link), cfg["bearer_token_file"],
            _write_token(self.dir, "public", mode=0o644)))
        for clients in cases:
            with self.subTest(clients=clients), self.assertRaises(gw.GatewayError):
                gw.load_config(self._write_config(dict(cfg, client_tokens=clients)))

    def test_duplicate_secrets_and_bad_contents_fail_check(self):
        dots = _write_token(self.dir, "dots", DOTS_TOKEN)
        cfg = _base_config(self.dir, client_tokens={"dots": dots})
        for content, message in ((TOKEN, "duplicate bearer token across clients"),
                                 (DOTS_TOKEN, "duplicate bearer token across clients"),
                                 ("short", "client_tokens.other")):
            cfg["client_tokens"]["other"] = _write_token(self.dir, "other", content)
            path = self._write_config(cfg)
            with self.assertRaisesRegex(gw.GatewayError, message):
                gw.load_client_tokens(gw.load_config(path))
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(gw.check_config(path), gw.E_REFUSED)
            for value in (TOKEN, DOTS_TOKEN):
                self.assertNotIn(value, err.getvalue())

    def test_invalid_extra_tokens_refused_before_bind(self):
        with mock.patch.object(gw, "GatewayServer") as bind:
            for extra in ([], {"primary": DOTS_TOKEN}, {"D": DOTS_TOKEN}, {"a": 7},
                          {"a": ""}, {"a": TOKEN}, {"a": DOTS_TOKEN, "b": DOTS_TOKEN}):
                with self.assertRaises(gw.GatewayError):
                    gw.make_server({"bind_host": "127.0.0.1", "port": 0}, TOKEN,
                                   extra_tokens=extra)
            bind.assert_not_called()

    def test_empty_allowed_tools_is_valid(self):
        cfg = _base_config(self.dir, allowed_tools=[])
        loaded = gw.load_config(self._write_config(cfg))
        self.assertEqual(loaded["allowed_tools"], [])

    def test_allowed_tools_missing_refused(self):
        cfg = _base_config(self.dir)
        del cfg["allowed_tools"]
        with self.assertRaisesRegex(gw.GatewayError,
                                    "missing config keys.*allowed_tools"):
            gw.load_config(self._write_config(cfg))

    def test_allowed_tools_not_a_list_refused(self):
        cfg = _base_config(self.dir, allowed_tools="worker_catalog")
        with self.assertRaisesRegex(gw.GatewayError,
                                    "allowed_tools must be a list"):
            gw.load_config(self._write_config(cfg))

    def test_allowed_tools_non_string_refused(self):
        cfg = _base_config(self.dir, allowed_tools=["worker_catalog", 7])
        with self.assertRaisesRegex(gw.GatewayError,
                                    "allowed_tools must contain only strings"):
            gw.load_config(self._write_config(cfg))

    def test_allowed_tools_duplicate_refused(self):
        cfg = _base_config(self.dir,
                           allowed_tools=["worker_catalog", "worker_catalog"])
        with self.assertRaisesRegex(gw.GatewayError,
                                    "allowed_tools must not contain duplicates"):
            gw.load_config(self._write_config(cfg))

    def test_allowed_tools_unknown_name_refused(self):
        cfg = _base_config(self.dir,
                           allowed_tools=["worker_catalog", "worker_exec"])
        with self.assertRaisesRegex(
                gw.GatewayError,
                r"allowed_tools names unknown tools: \['worker_exec'\]"):
            gw.load_config(self._write_config(cfg))

    def test_allowed_tools_are_read_from_tools_doc(self):
        # The gateway must not hard-code the eight names: a tools file with
        # one different name is the authority.
        tools = _write_tools(self.dir, names=["worker_catalog", "custom_tool"],
                             filename="custom-tools.json")
        cfg = _base_config(self.dir, tools=tools,
                           allowed_tools=["custom_tool"])
        loaded = gw.load_config(self._write_config(cfg))
        self.assertEqual(loaded["allowed_tools"], ["custom_tool"])
        cfg = _base_config(self.dir, tools=tools,
                           allowed_tools=["worker_status"])
        with self.assertRaisesRegex(gw.GatewayError,
                                    "allowed_tools names unknown tools"):
            gw.load_config(self._write_config(cfg))

    def test_check_config_reports_sorted_allowlist(self):
        cfg = _base_config(self.dir, allowed_tools=[
            "worker_status", "worker_catalog", "worker_result"])
        path = self._write_config(cfg)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(gw.check_config(path), gw.E_OK)
        line = out.getvalue().strip()
        self.assertIn("check: OK bind=127.0.0.1:8898", line)
        self.assertIn("allowed_tools=worker_catalog,worker_result,"
                      "worker_status", line)

    def test_example_template_loads(self):
        cfg = json.loads(EXAMPLE_CONFIG.read_text(encoding="utf-8"))
        cfg.update({
            "socket": str(self.dir / "supervisor.sock"),
            "tools": _write_tools(self.dir),
            "python": PYTHON,
            "bearer_token_file": _write_token(self.dir),
            "proxy_log": str(self.dir / "proxy.log"),
            "log_file": str(self.dir / "gateway.log"),
        })
        loaded = gw.load_config(self._write_config(cfg))
        self.assertEqual(loaded["port"], 8898)
        self.assertEqual(loaded["allowed_tools"], READ_ONLY_TOOLS)
        self.assertNotIn("_comment", loaded)
        self.assertNotIn("_tls_note", loaded)
        self.assertNotIn("_bind_note", loaded)

    def test_unknown_key_refused(self):
        cfg = _base_config(self.dir, unexpected=1)
        with self.assertRaisesRegex(gw.GatewayError, "unknown config keys"):
            gw.load_config(self._write_config(cfg))

    def test_missing_key_refused(self):
        cfg = _base_config(self.dir)
        del cfg["socket"]
        with self.assertRaisesRegex(gw.GatewayError, "missing config keys"):
            gw.load_config(self._write_config(cfg))

    def test_public_bind_refused(self):
        cfg = _base_config(self.dir, bind_host="0.0.0.0")
        with self.assertRaisesRegex(gw.GatewayError, "not loopback or Tailscale"):
            gw.load_config(self._write_config(cfg))

    def test_port_bounds(self):
        for bad in (0, 70000, "8898", True):
            cfg = _base_config(self.dir, port=bad)
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(gw.GatewayError,
                                            "port must be an integer 1..65535"):
                    gw.load_config(self._write_config(cfg))

    def test_paths_must_be_non_empty(self):
        for key in ("socket", "tools", "python"):
            cfg = _base_config(self.dir, **{key: ""})
            with self.subTest(key=key):
                with self.assertRaisesRegex(gw.GatewayError,
                                            "%s must be a non-empty path" % key):
                    gw.load_config(self._write_config(cfg))

    def test_tools_missing_refused(self):
        cfg = _base_config(self.dir, tools=str(self.dir / "missing-tools"))
        with self.assertRaisesRegex(gw.GatewayError, "tools doc missing"):
            gw.load_config(self._write_config(cfg))

    def test_python_not_executable_refused(self):
        cfg = _base_config(self.dir, python=str(self.dir / "no-python"))
        with self.assertRaisesRegex(gw.GatewayError, "python interpreter"):
            gw.load_config(self._write_config(cfg))

    def test_origins_type_refused(self):
        cfg = _base_config(self.dir, allowed_origins="https://one.invalid")
        with self.assertRaisesRegex(gw.GatewayError, "allowed_origins"):
            gw.load_config(self._write_config(cfg))

    def test_timeout_bounds(self):
        for bad in (0, 46, "40"):
            cfg = _base_config(self.dir, request_timeout_seconds=bad)
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(
                        gw.GatewayError,
                        "request_timeout_seconds must be 1..45"):
                    gw.load_config(self._write_config(cfg))

    def test_max_concurrent_bounds(self):
        for bad in (0, 17, "4", True):
            cfg = _base_config(self.dir, max_concurrent_requests=bad)
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(
                        gw.GatewayError,
                        "max_concurrent_requests must be an integer 1..16"):
                    gw.load_config(self._write_config(cfg))

    def test_tls_pair_required(self):
        cert = self.dir / "cert.pem"
        cert.write_text("not a real cert", encoding="utf-8")
        cfg = _base_config(self.dir, tls_cert_file=str(cert))
        with self.assertRaisesRegex(gw.GatewayError, "go together"):
            gw.load_config(self._write_config(cfg))

    def test_bearer_token_symlink_refused_by_config(self):
        target = _write_token(self.dir)
        link = self.dir / "token-link"
        os.symlink(target, link)
        cfg = _base_config(self.dir, bearer_token_file=str(link))
        with self.assertRaisesRegex(gw.GatewayError, "bearer_token_file"):
            gw.load_config(self._write_config(cfg))


class StdioProxySessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        gw.kill_active_children()
        self.tmp.cleanup()

    def test_request_is_compact_json(self):
        read_fd, write_fd = os.pipe()

        class Proc:
            def __init__(self):
                self.stdin = os.fdopen(write_fd, "wb", buffering=0)
                self.stdout = None

            def kill(self):
                pass

            def wait(self, timeout=None):
                return 0

        proc = Proc()
        session = gw.StdioProxySession(
            python=PYTHON, socket_path="/x", tools_path="/y", timeout=1)
        session.proc = proc
        msg = {"jsonrpc": "2.0", "method": "notifications/x",
               "params": {"k": "한글"}}
        try:
            self.assertIsNone(session.request(msg))
            line = os.read(read_fd, 65536)
        finally:
            proc.stdin.close()
            os.close(read_fd)
        self.assertTrue(line.endswith(b"\n"))
        self.assertNotIn(b", ", line)
        self.assertNotIn(b'": ', line)
        self.assertIn("한글".encode("utf-8"), line)
        self.assertEqual(json.loads(line), msg)

    def test_spawn_oserror_becomes_proxy_error(self):
        with mock.patch.object(gw.subprocess, "Popen",
                               side_effect=OSError("no such file")):
            session = gw.StdioProxySession(
                python=str(self.dir / "missing"), socket_path="/x",
                tools_path="/y", timeout=1)
            with self.assertRaisesRegex(gw.ProxyError, "spawn failed"):
                session.__enter__()

    def test_proxy_log_oserror_becomes_proxy_error(self):
        session = gw.StdioProxySession(
            python=PYTHON, socket_path="/x", tools_path="/y",
            proxy_log=str(self.dir / "missing-dir" / "proxy.log"), timeout=1)
        with self.assertRaisesRegex(gw.ProxyError, "log unusable"):
            session.__enter__()

    def test_enter_failure_closes_log_handle(self):
        handle = mock.MagicMock()
        with mock.patch.object(gw, "_open_verified_log",
                               return_value=handle), \
                mock.patch.object(gw.subprocess, "Popen",
                                  side_effect=OSError("boom")):
            session = gw.StdioProxySession(
                python=PYTHON, socket_path="/x", tools_path="/y",
                proxy_log="/any/log", timeout=1)
            with self.assertRaises(gw.ProxyError):
                session.__enter__()
        handle.close.assert_called_once()

    def test_close_closes_stdout_and_log(self):
        script, _ = _fake_python_script(self.dir, "echo")
        log_path = self.dir / "proxy.log"
        session = gw.StdioProxySession(
            python=script, socket_path="/x", tools_path="/y",
            proxy_log=str(log_path), timeout=5)
        with session:
            proc = session.proc
            resp = session.request({"jsonrpc": "2.0", "id": 7,
                                    "method": "ping"})
            self.assertEqual(resp["id"], 7)
        self.assertIsNone(session.proc)
        self.assertTrue(proc.stdout.closed)
        self.assertTrue(session._log_fh is None)


class PostBindTests(unittest.TestCase):
    def test_make_server_not_loopback_raises_and_closes(self):
        fake = mock.Mock()
        fake.socket.getsockname.return_value = ("10.1.2.3", 8898)
        with mock.patch.object(gw, "GatewayServer", return_value=fake):
            with self.assertRaises(gw.NotLoopbackError):
                gw.make_server({"bind_host": "127.0.0.1", "port": 8898}, TOKEN)
        fake.server_close.assert_called_once()

    def test_make_server_other_loopback_mismatch(self):
        fake = mock.Mock()
        fake.socket.getsockname.return_value = ("127.0.0.2", 8898)
        with mock.patch.object(gw, "GatewayServer", return_value=fake):
            with self.assertRaises(gw.NotLoopbackError):
                gw.make_server({"bind_host": "127.0.0.1", "port": 8898}, TOKEN)
        fake.server_close.assert_called_once()

    def _main_with(self, side_effect):
        cfg = {"bind_host": "127.0.0.1", "port": 8898, "socket": "/x",
               "tools": "/y", "python": "/z",
               "bearer_token_file": "/token"}
        with mock.patch.object(gw, "load_config", return_value=cfg), \
                mock.patch.object(gw, "load_bearer_token",
                                  return_value=TOKEN), \
                mock.patch.object(gw, "make_server",
                                  side_effect=side_effect), \
                contextlib.redirect_stderr(io.StringIO()):
            return gw.main(["--config", "ignored"])

    def test_main_not_loopback_exit_3(self):
        self.assertEqual(self._main_with(gw.NotLoopbackError("bound")), 3)

    def test_main_gateway_error_exit_2(self):
        self.assertEqual(self._main_with(gw.GatewayError("nope")), 2)


# ------------------------------------------------------- HTTP-level tests

class LoopbackCase(unittest.TestCase):
    """A real loopback server on an ephemeral port."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self._servers = []
        self._patches = []
        self.port = None
        BlockingProxySession.started = threading.Event()
        BlockingProxySession.release = threading.Event()

    def tearDown(self):
        gw.kill_active_children()
        for server in self._servers:
            server.shutdown()
            server.server_close()
        for patch in reversed(self._patches):
            patch.stop()
        self._tmp.cleanup()

    def start(self, *, fake_python=None, factory=None, origin_list=None, extra_tokens=None,
              **overrides):
        cfg = _base_config(self.dir, port=0, **overrides)
        cfg.setdefault("allowed_origins", origin_list or [])
        cfg.setdefault("request_timeout_seconds", 40)
        if fake_python is not None:
            cfg["python"] = fake_python
        server = gw.make_server(cfg, TOKEN, extra_tokens=extra_tokens)
        thread = threading.Thread(target=server.serve_forever,
                                  kwargs={"poll_interval": 0.02},
                                  daemon=True)
        thread.start()
        self._servers.append(server)
        if fake_python is None:
            patch = mock.patch.object(gw, "PROXY_SESSION_FACTORY",
                                      factory or FakeProxySession)
            patch.start()
            self._patches.append(patch)
        self.port = server.server_address[1]
        return server

    # -- clients ------------------------------------------------------
    def request(self, method, path="/mcp", body=b"", headers=None,
                timeout=15, auth=True):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=timeout)
        hdrs = {}
        if auth:
            hdrs["Authorization"] = "Bearer " + TOKEN
        if method == "POST":
            hdrs["Content-Type"] = "application/json"
        hdrs.update(headers or {})
        conn.request(method, path, body=body if method == "POST" else None,
                     headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        status, resp_headers = resp.status, resp.getheaders()
        conn.close()
        return status, resp_headers, data

    def post(self, body=b"{}", headers=None, path="/mcp", timeout=15,
             auth=True):
        return self.request("POST", path=path, body=body, headers=headers,
                            timeout=timeout, auth=auth)

    def raw(self, payload: bytes, timeout=15) -> bytes:
        with socket.create_connection(("127.0.0.1", self.port),
                                      timeout=timeout) as sock:
            sock.sendall(payload)
            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            chunks = []
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
        return b"".join(chunks)


class HttpAuthTests(LoopbackCase):
    def test_multi_client_access_refusal_logging_and_revocation(self):
        server = self.start(extra_tokens={"dots": DOTS_TOKEN}, allowed_tools=list(ALL_TOOL_NAMES))
        Path(server.config["socket"]).touch()
        ping = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        approval = b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"worker_approve"}}'
        with mock.patch.object(gw, "_emit_log") as emit:
            for token in (TOKEN, DOTS_TOKEN):
                headers = {"Authorization": "Bearer " + token}
                self.assertEqual(self.request("GET", "/readyz", headers=headers)[0], 200)
                self.assertEqual(self.post(ping, headers)[0], 200)
                status, _, body = self.post(approval, headers)
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(body)["error"]["code"], -32001)
            self.assertEqual(self.post(ping, {**headers, "Origin": "https://invalid"})[0], 403)
            self.request("GET", "/" + DOTS_TOKEN)
            # Rebuild from a primary-only configuration, without any stale auth cache.
            self.start()
            self.assertEqual(self.post(ping, headers)[0], 401)
            self.assertEqual(self.post(ping)[0], 200)
        log = "\n".join(call.args[0] for call in emit.call_args_list)
        for client in ("primary", "dots"):
            self.assertIn(f"GET /readyz -> 200 client={client}", log)
            self.assertIn(f"POST /mcp -> 200 client={client}", log)
            self.assertIn(f"tools/call refused name=worker_approve client={client}", log)
        self.assertIn("POST /mcp -> 403 client=dots", log)
        self.assertNotIn("401 client=", log)
        self.assertNotIn(TOKEN, log)
        self.assertNotIn(DOTS_TOKEN, log)

    def test_initialize_roundtrip(self):
        self.start()
        status, headers, data = self.post(body=json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "test", "version": "1"}}}
        ).encode())
        self.assertEqual(status, 200)
        self.assertEqual(dict(headers)["Content-Type"], "application/json")
        self.assertEqual(json.loads(data)["result"]["protocolVersion"],
                         "2025-06-18")

    def test_notification_returns_202_empty(self):
        self.start()
        status, headers, data = self.post(body=json.dumps({
            "jsonrpc": "2.0", "method": "notifications/initialized"}
        ).encode())
        self.assertEqual(status, 202)
        self.assertEqual(data, b"")

    def test_missing_bearer_401(self):
        self.start()
        status, headers, data = self.post(auth=False)
        self.assertEqual(status, 401)
        self.assertEqual(dict(headers)["WWW-Authenticate"], "Bearer")
        self.assertEqual(json.loads(data)["error"]["code"], "UNAUTHENTICATED")

    def test_non_ascii_bearer_401(self):
        self.start()
        payload = (
            b"POST /mcp HTTP/1.1\r\nHost: x\r\n"
            b"Content-Type: application/json\r\nContent-Length: 2\r\n"
            b"Authorization: Bearer \xc3\xa9\xc3\xa9\r\n\r\n{}")
        status, headers, _ = _parse_http(self.raw(payload))
        self.assertEqual(status, 401)

    def test_wrong_scheme_401(self):
        self.start()
        status, _, _ = self.post(headers={"Authorization": "Basic " + TOKEN})
        self.assertEqual(status, 401)

    def test_duplicate_authorization_401(self):
        self.start()
        payload = (
            b"POST /mcp HTTP/1.1\r\nHost: x\r\n"
            b"Content-Type: application/json\r\nContent-Length: 2\r\n"
            b"Authorization: Bearer " + TOKEN.encode() + b"\r\n"
            b"Authorization: Bearer wrong\r\n\r\n{}")
        status, _, _ = _parse_http(self.raw(payload))
        self.assertEqual(status, 401)

    def test_bad_origin_403(self):
        self.start()
        status, _, _ = self.post(headers={"Origin": "https://evil.invalid"})
        self.assertEqual(status, 403)

    def test_duplicate_origin_403(self):
        self.start()
        payload = (
            b"POST /mcp HTTP/1.1\r\nHost: x\r\n"
            b"Content-Type: application/json\r\nContent-Length: 2\r\n"
            b"Authorization: Bearer " + TOKEN.encode() + b"\r\n"
            b"Origin: https://evil.invalid\r\n"
            b"Origin: https://evil.invalid\r\n\r\n{}")
        status, _, _ = _parse_http(self.raw(payload))
        self.assertEqual(status, 403)

    def test_readyz_requires_auth(self):
        self.start()
        status, _, _ = self.request("GET", path="/readyz", auth=False)
        self.assertEqual(status, 401)

    def test_readyz_authenticated_not_ready(self):
        self.start()
        status, _, data = self.request("GET", path="/readyz")
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(data), {"status": "not_ready"})

    def test_healthz_no_auth(self):
        self.start()
        status, _, data = self.request("GET", path="/healthz", auth=False)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data), {"status": "ok"})


class HttpMethodAndPathTests(LoopbackCase):
    def test_method_not_allowed_set(self):
        self.start()
        for method in ("GET", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS"):
            with self.subTest(method=method):
                status, headers, _ = self.request(method)
                self.assertEqual(status, 405)
                self.assertEqual(dict(headers)["Allow"], "POST")

    def test_unknown_path_404(self):
        self.start()
        for method, path in (("GET", "/unknown"), ("POST", "/other"),
                             ("POST", "/mcp/"), ("POST", "/mcp?x=1"),
                             ("GET", "/healthz?x=1")):
            with self.subTest(method=method, path=path):
                status, _, _ = self.request(method, path=path)
                self.assertEqual(status, 404)

    def test_content_type_media_type_only(self):
        self.start()
        body = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        for ctype in ("application/json; charset=utf-8",
                      "Application/JSON",
                      "APPLICATION/JSON;charset=UTF-8"):
            with self.subTest(ctype=ctype):
                status, _, _ = self.post(body=body,
                                         headers={"Content-Type": ctype})
                self.assertEqual(status, 200)
        status, _, _ = self.post(body=body,
                                 headers={"Content-Type": "text/plain"})
        self.assertEqual(status, 415)

    def test_bad_json_400(self):
        self.start()
        status, _, data = self.post(body=b"{not json")
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(data)["error"]["code"], -32700)

    def test_batch_rejected(self):
        self.start()
        status, _, data = self.post(body=b"[]")
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(data),
                         {"error": "batch requests are not supported"})


class HttpFramingTests(LoopbackCase):
    def _headers(self, extra: bytes) -> bytes:
        return (b"POST /mcp HTTP/1.1\r\nHost: x\r\n"
                b"Content-Type: application/json\r\n"
                b"Authorization: Bearer " + TOKEN.encode() + b"\r\n"
                + extra + b"\r\n")

    def test_missing_content_length_411(self):
        self.start()
        raw = self._headers(b"")
        status, _, _ = _parse_http(self.raw(raw))
        self.assertEqual(status, 411)

    def test_non_numeric_content_length_400(self):
        self.start()
        raw = self._headers(b"Content-Length: abc\r\n")
        status, _, _ = _parse_http(self.raw(raw))
        self.assertEqual(status, 400)

    def test_negative_content_length_400(self):
        self.start()
        raw = self._headers(b"Content-Length: -5\r\n")
        status, _, _ = _parse_http(self.raw(raw))
        self.assertEqual(status, 400)

    def test_duplicate_content_length_400(self):
        self.start()
        raw = self._headers(b"Content-Length: 2\r\nContent-Length: 2\r\n") \
            + b"{}"
        status, _, _ = _parse_http(self.raw(raw))
        self.assertEqual(status, 400)

    def test_transfer_encoding_400(self):
        self.start()
        raw = self._headers(b"Transfer-Encoding: chunked\r\n") \
            + b"2\r\n{}\r\n0\r\n\r\n"
        status, _, _ = _parse_http(self.raw(raw))
        self.assertEqual(status, 400)

    def test_over_cap_413_before_body(self):
        self.start()
        raw = self._headers(b"Content-Length: 262145\r\n")
        started = time.monotonic()
        status, _, _ = _parse_http(self.raw(raw))
        self.assertEqual(status, 413)
        self.assertLess(time.monotonic() - started, 2.0)

    def test_short_body_400(self):
        self.start()
        raw = self._headers(b"Content-Length: 10\r\n") + b"{}"
        status, _, _ = _parse_http(self.raw(raw))
        self.assertEqual(status, 400)

    def test_leading_zero_content_length_accepted(self):
        self.start()
        body = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        raw = self._headers(b"Content-Length: 000%d\r\n" % len(body)) + body
        status, _, _ = _parse_http(self.raw(raw))
        self.assertEqual(status, 200)

    def test_huge_content_length_413_not_500(self):
        # R1b-04: more digits than Python's int-string limit must be a fixed
        # 413, never a ValueError that surfaces as 500.
        self.start()
        raw = self._headers(b"Content-Length: " + b"9" * 5000 + b"\r\n")
        status, _, body = _parse_http(self.raw(raw))
        self.assertEqual(status, 413)
        self.assertEqual(json.loads(body),
                         {"error": {"code": "INVALID_ARGUMENT",
                                    "message": "request body must be at most "
                                               "256KiB"}})

    def test_deeply_nested_json_400_not_500(self):
        # R1b-04: deeper than the json recursion limit is a parse error.
        self.start()
        body = b'{"a":' * 10000 + b"1" + b"}" * 10000
        raw = self._headers(b"Content-Length: %d\r\n" % len(body)) + body
        status, _, data = _parse_http(self.raw(raw))
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(data),
                         {"jsonrpc": "2.0", "id": None,
                          "error": {"code": -32700, "message": "parse error"}})

    def test_connection_close_on_every_response(self):
        self.start()
        ping = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        statuses = []
        for method, path, body in (("GET", "/healthz", b""),
                                   ("GET", "/readyz", b""),
                                   ("POST", "/mcp", ping),
                                   ("GET", "/nope", b""),
                                   ("HEAD", "/mcp", b""),
                                   ("POST", "/mcp", ping)):
            status, headers, _ = self.request(method, path=path, body=body)
            with self.subTest(method=method, path=path, status=status):
                self.assertEqual(dict(headers)["Connection"], "close")
                statuses.append(status)
        self.assertEqual(statuses, [200, 503, 200, 404, 405, 200])

    def test_connection_close_on_401_and_202(self):
        self.start()
        status, headers, _ = self.post(auth=False)
        self.assertEqual(status, 401)
        self.assertEqual(dict(headers)["Connection"], "close")
        status, headers, _ = self.post(body=json.dumps({
            "jsonrpc": "2.0", "method": "notifications/initialized"}
        ).encode())
        self.assertEqual(status, 202)
        self.assertEqual(dict(headers)["Connection"], "close")

    def test_no_second_response_from_unread_body(self):
        # R1-07: an unread body must never be parsed as a second request.
        self.start()
        payload = (
            b"POST /mcp HTTP/1.1\r\nHost: x\r\n"
            b"Content-Type: application/json\r\nContent-Length: 300000\r\n"
            b"Authorization: Bearer " + TOKEN.encode() + b"\r\n\r\n"
            b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
        raw = self.raw(payload)
        self.assertEqual(raw.count(b"HTTP/1.1 "), 1)
        status, _, _ = _parse_http(raw)
        self.assertEqual(status, 413)

    def test_log_strips_query_string(self):
        self.start()
        with mock.patch.object(gw, "_emit_log") as emit:
            self.request("GET", path="/healthz?token=abcdef")
            # The handler logs after writing the body; wait for the call.
            deadline = time.monotonic() + 5
            while not emit.called and time.monotonic() < deadline:
                time.sleep(0.01)
        emit.assert_called_once()
        line = emit.call_args[0][0]
        self.assertIn("/healthz", line)
        self.assertNotIn("token", line)


class HttpInternalErrorTests(LoopbackCase):
    def test_handler_timeout_is_15_seconds(self):
        self.assertEqual(gw.GatewayHandler.timeout, 15)

    def test_listen_backlog_at_least_64(self):
        # R1b-01: a short burst must be queued and answered with 503, not
        # reset by a full listen backlog.
        self.assertGreaterEqual(gw.GatewayServer.request_queue_size, 64)

    def test_unexpected_exception_500(self):
        self.start()
        with mock.patch.object(gw.GatewayHandler, "do_POST",
                               side_effect=RuntimeError("boom")):
            status, headers, data = self.post()
        self.assertEqual(status, 500)
        self.assertEqual(dict(headers)["Connection"], "close")
        self.assertEqual(json.loads(data), {"error": "internal error"})

    def test_handle_error_logs_class_name_only(self):
        server = self.start()
        with mock.patch.object(gw, "_emit_log") as emit:
            try:
                raise ValueError("SECRET-HEADER-VALUE")
            except ValueError:
                server.handle_error(None, ("127.0.0.1", 0))
        emit.assert_called_once()
        line = emit.call_args[0][0]
        self.assertIn("ValueError", line)
        self.assertNotIn("SECRET-HEADER-VALUE", line)
        self.assertNotIn("Traceback", line)


class HttpConcurrencyTests(LoopbackCase):
    def test_503_when_full_before_spawning(self):
        self.start(factory=BlockingProxySession, max_concurrent_requests=1)
        ping = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        result = {}

        def first():
            result["response"] = self.post(body=ping, timeout=15)

        thread = threading.Thread(target=first)
        thread.start()
        self.assertTrue(BlockingProxySession.started.wait(5))
        started = time.monotonic()
        status, headers, data = self.post(body=ping, timeout=15)
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(status, 503)
        self.assertEqual(dict(headers)["Retry-After"], "1")
        self.assertEqual(json.loads(data), {"error": "busy"})
        BlockingProxySession.release.set()
        thread.join(5)
        self.assertEqual(result["response"][0], 200)

    def test_burst_gets_503_not_tcp_reset(self):
        # R1b-01: with the stdlib backlog of 5, a simultaneous burst this
        # wide is reset by the kernel before accept(). With 64 it queues and
        # every request gets the clean 503.
        self.start(factory=BlockingProxySession, max_concurrent_requests=1)
        ping = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        result = {}

        def first():
            result["response"] = self.post(body=ping, timeout=20)

        thread = threading.Thread(target=first)
        thread.start()
        self.assertTrue(BlockingProxySession.started.wait(5))
        barrier = threading.Barrier(12)
        statuses, errors = [], []

        def burst():
            try:
                barrier.wait(10)
                statuses.append(self.post(body=ping, timeout=20)[0])
            except Exception as exc:  # ConnectionResetError et al.
                errors.append(exc)

        threads = [threading.Thread(target=burst) for _ in range(12)]
        for worker in threads:
            worker.start()
        for worker in threads:
            worker.join(20)
        BlockingProxySession.release.set()
        thread.join(10)
        self.assertEqual(errors, [])
        self.assertEqual(statuses, [503] * 12)
        self.assertEqual(result["response"][0], 200)


# ------------------------------------------- server-side tool allowlist

class ToolAllowlistHttpTests(LoopbackCase):
    """Real loopback server + real fake child that records every line.

    The fake child appends each received raw line to ``child-lines.txt`` and
    writes ``child.pid`` when it starts, so "the child received nothing" is
    observable, not inferred from a mock.
    """

    def setUp(self):
        super().setUp()
        self.script, self.pidfile = _fake_python_script(self.dir, "echo")
        self.lines = self.dir / "child-lines.txt"

    def spawn(self, **overrides):
        overrides.setdefault("allowed_tools", list(READ_ONLY_TOOLS))
        return self.start(fake_python=self.script, **overrides)

    def post_json(self, obj, **kwargs):
        return self.post(body=json.dumps(obj).encode("utf-8"), **kwargs)

    def raw_lines(self):
        if not self.lines.exists():
            return []
        text = self.lines.read_text(encoding="utf-8")
        return [line for line in text.splitlines() if line]

    def sent_lines(self):
        return [json.loads(line) for line in self.raw_lines()]

    def wait_lines(self, count, timeout=5.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if len(self.raw_lines()) >= count:
                return self.sent_lines()
            time.sleep(0.02)
        self.fail("child received %d lines, expected %d"
                  % (len(self.raw_lines()), count))

    def call(self, name, rid=1, arguments=None):
        return {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                "params": {"name": name, "arguments": arguments or {}}}

    def assert_refused(self, msg, pattern="tool not allowed by gateway policy"):
        status, _, data = self.post_json(msg)
        self.assertEqual(status, 200)
        rid = msg.get("id")
        expected_id = None if isinstance(rid, (dict, list)) else rid
        self.assertEqual(json.loads(data),
                         {"jsonrpc": "2.0", "id": expected_id,
                          "error": {"code": -32001, "message": pattern}})
        # The refused tool name is never echoed back.
        self.assertNotIn(b"worker_", data)

    # -- allowed path -------------------------------------------------
    def test_allowed_tool_relayed_and_answered(self):
        self.spawn()
        msg = self.call("worker_catalog", rid=7)
        status, _, data = self.post_json(msg)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data),
                         {"jsonrpc": "2.0", "id": 7,
                          "result": {"echoed": True}})
        self.assertEqual(self.sent_lines(), [msg])

    def test_relayed_bytes_are_compact_gateway_reserialization(self):
        # Spaced input and a duplicate key: the proxy must receive exactly
        # the parsed object the policy saw - one key, last value wins - in
        # the gateway's own compact serialization, not the client's bytes.
        self.spawn()
        raw = (b'{"jsonrpc" : "2.0", "id" : 4, "method" : "tools/call",'
               b' "params" : {"name" : "worker_start",'
               b' "name" : "worker_catalog", "arguments" : {}}}')
        status, _, _ = self.post(body=raw)
        self.assertEqual(status, 200)
        expected = {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "worker_catalog", "arguments": {}}}
        self.assertEqual(self.raw_lines(),
                         [json.dumps(expected, ensure_ascii=False,
                                     separators=(",", ":"))])
        self.assertEqual(self.sent_lines(), [expected])

    # -- refused path -------------------------------------------------
    def test_each_non_read_only_tool_refused(self):
        self.spawn()
        for rid, name in enumerate(("worker_start", "worker_wait",
                                    "worker_followup", "worker_cancel",
                                    "worker_approve"), 1):
            with self.subTest(tool=name):
                self.assert_refused(self.call(name, rid=rid))
        self.assertFalse(self.pidfile.exists(), "a child was spawned")
        self.assertFalse(self.lines.exists(), "a child received a line")

    def test_empty_allowlist_refuses_all_eight(self):
        self.spawn(allowed_tools=[])
        for rid, name in enumerate(ALL_TOOL_NAMES, 1):
            with self.subTest(tool=name):
                self.assert_refused(self.call(name, rid=rid))
        self.assertFalse(self.pidfile.exists(), "a child was spawned")

    def test_refusal_echoes_scalar_ids_and_null(self):
        self.spawn()
        for rid in ("abc", 12, None):
            with self.subTest(rid=rid):
                self.assert_refused(self.call("worker_start", rid=rid))
        # No id at all: still a refusal, id null.
        self.assert_refused({"jsonrpc": "2.0", "method": "tools/call",
                             "params": {"name": "worker_start"}})
        # Non-scalar id: null.
        self.assert_refused({"jsonrpc": "2.0", "id": {"x": 1},
                             "method": "tools/call",
                             "params": {"name": "worker_start"}})
        self.assertFalse(self.pidfile.exists(), "a child was spawned")

    def test_refusal_is_logged_with_safe_tool_name(self):
        self.spawn()
        with mock.patch.object(gw, "_emit_log") as emit:
            self.post_json(self.call("worker_start", rid=1))
            # A name that is not one of the known tools logs "unknown".
            self.post_json(self.call("w\u043erker_catalog", rid=2))
        lines = [call.args[0] for call in emit.call_args_list]
        self.assertTrue(any("tools/call" in line and "worker_start" in line
                            for line in lines), lines)
        self.assertTrue(any("unknown" in line for line in lines), lines)

    def test_malformed_tools_call_refused(self):
        self.spawn()
        cases = (
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": []},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": 5}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
             "params": {"name": None}},
        )
        for msg in cases:
            with self.subTest(msg=msg):
                self.assert_refused(msg, pattern="invalid tools/call")
        self.assertFalse(self.pidfile.exists(), "a child was spawned")
        self.assertFalse(self.lines.exists(), "a child received a line")

    # -- bypass attempts ----------------------------------------------
    def test_method_with_trailing_space_is_not_tools_call(self):
        # Exact, case-sensitive matching: "tools/call " is some other
        # method, so it is relayed unchanged. mcp_proxy only dispatches the
        # exact string, so the unlisted tool is never reached.
        self.spawn(allowed_tools=["worker_catalog"])
        msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call ",
               "params": {"name": "worker_start", "arguments": {}}}
        status, _, data = self.post_json(msg)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["result"], {"echoed": True})
        self.assertEqual(self.sent_lines(), [msg])

    def test_method_case_variants_are_not_tools_call(self):
        self.spawn(allowed_tools=["worker_catalog"])
        for rid, method in enumerate(("Tools/Call", "TOOLS/CALL"), 1):
            with self.subTest(method=method):
                msg = {"jsonrpc": "2.0", "id": rid, "method": method,
                       "params": {"name": "worker_start"}}
                status, _, data = self.post_json(msg)
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(data)["result"],
                                 {"echoed": True})
        self.assertEqual([line["method"] for line in self.sent_lines()],
                         ["Tools/Call", "TOOLS/CALL"])

    def test_duplicate_method_last_value_decides(self):
        self.spawn()
        # Last "method" wins in json.loads, so this IS tools/call and is
        # refused; the child never sees it.
        raw = (b'{"jsonrpc":"2.0","id":1,"method":"ping",'
               b'"method":"tools/call","params":{"name":"worker_start"}}')
        status, _, data = self.post(body=raw)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["error"]["code"], -32001)
        self.assertFalse(self.pidfile.exists(), "a child was spawned")

    def test_duplicate_method_proxy_sees_the_policy_value(self):
        self.spawn()
        # First "method" is tools/call, last is ping: the policy sees ping
        # and relays; the proxy must see exactly the same, not the raw text.
        raw = (b'{"jsonrpc":"2.0","id":2,"method":"tools/call",'
               b'"params":{"name":"worker_start"},"method":"ping"}')
        status, _, data = self.post(body=raw)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["result"], {"echoed": True})
        (line,) = self.sent_lines()
        self.assertEqual(line["method"], "ping")
        self.assertNotIn("tools/call", self.raw_lines()[0])

    def test_duplicate_name_last_value_decides(self):
        self.spawn()
        raw = (b'{"jsonrpc":"2.0","id":3,"method":"tools/call",'
               b'"params":{"name":"worker_catalog","name":"worker_start"}}')
        status, _, data = self.post(body=raw)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["error"]["code"], -32001)
        self.assertFalse(self.pidfile.exists(), "a child was spawned")

    def test_duplicate_name_proxy_sees_the_policy_value(self):
        self.spawn()
        raw = (b'{"jsonrpc":"2.0","id":4,"method":"tools/call",'
               b'"params":{"name":"worker_start","name":"worker_catalog"}}')
        status, _, data = self.post(body=raw)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["result"], {"echoed": True})
        (line,) = self.sent_lines()
        self.assertEqual(line["params"]["name"], "worker_catalog")

    def test_unicode_and_case_lookalikes_refused(self):
        self.spawn()
        lookalikes = ("w\u043erker_catalog",          # Cyrillic "o"
                      "\uff57orker_catalog",          # fullwidth "w"
                      "worker_catalog\u0301",         # combining acute
                      "WORKER_CATALOG",
                      "worker_catalog ")              # trailing space
        for rid, name in enumerate(lookalikes, 1):
            with self.subTest(name=name):
                self.assert_refused(self.call(name, rid=rid))
        self.assertFalse(self.pidfile.exists(), "a child was spawned")

    # -- concurrency and other methods --------------------------------
    def test_refused_calls_do_not_hold_a_concurrency_slot(self):
        self.spawn(max_concurrent_requests=1)
        for rid in range(1, 6):          # more than max_concurrent_requests
            self.assert_refused(self.call("worker_start", rid=rid))
        status, _, data = self.post_json(self.call("worker_catalog", rid=9))
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["result"], {"echoed": True})

    def test_other_methods_relayed_unchanged_with_restrictive_allowlist(self):
        self.spawn(allowed_tools=[])
        initialize = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                      "params": {"protocolVersion": "2025-06-18",
                                 "capabilities": {},
                                 "clientInfo": {"name": "t", "version": "1"}}}
        ping = {"jsonrpc": "2.0", "id": 2, "method": "ping"}
        listing = {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}
        note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        for msg in (initialize, ping, listing):
            status, _, data = self.post_json(msg)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(data)["id"], msg["id"])
        status, _, data = self.post_json(note)
        self.assertEqual(status, 202)
        self.assertEqual(data, b"")
        self.assertEqual(self.wait_lines(4),
                         [initialize, ping, listing, note])
        # tools/list is not filtered: all eight tools come back.
        status, _, data = self.post_json(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/list"})
        names = [tool["name"] for tool in
                 json.loads(data)["result"]["tools"]]
        self.assertEqual(names, list(ALL_TOOL_NAMES))

    def test_initialize_roundtrip(self):
        self.spawn(allowed_tools=[])
        status, _, data = self.post_json({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "test", "version": "1"}}})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["result"], {"echoed": True})

    def test_array_body_rejected_before_spawn(self):
        self.spawn()
        status, _, data = self.post(body=b'[{"jsonrpc":"2.0","id":1,'
                                         b'"method":"tools/call"}]')
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(data),
                         {"error": "batch requests are not supported"})
        self.assertFalse(self.pidfile.exists(), "a child was spawned")

    def test_non_object_json_uses_invalid_request(self):
        self.start()
        status, _, data = self.post(body=b'"just a string"')
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(data),
                         {"jsonrpc": "2.0", "id": None,
                          "error": {"code": -32600,
                                    "message": "invalid request"}})


# ------------------------------------------- process-level proxy tests

class FakeChildTests(LoopbackCase):
    def _post_ping(self, timeout=15):
        return self.post(body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
                         timeout=timeout)

    def _wait_dead(self, pid: int, timeout: float = 2.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True
            except PermissionError:  # pragma: no cover
                return False
            time.sleep(0.02)
        return False

    def test_real_child_roundtrip(self):
        script, _ = _fake_python_script(self.dir, "echo")
        self.start(fake_python=script)
        status, _, data = self._post_ping()
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data),
                         {"jsonrpc": "2.0", "id": 1,
                          "result": {"echoed": True}})

    def test_child_env_is_allowlisted(self):
        script, _ = _fake_python_script(self.dir, "echo")
        self.start(fake_python=script)
        envfile = self.dir / "child-env.json"
        with mock.patch.dict(os.environ,
                             {"HINA_TEST_SECRET_LEAK_CHECK": "leak"}):
            status, _, _ = self._post_ping()
        self.assertEqual(status, 200)
        child_env = json.loads(envfile.read_text(encoding="utf-8"))
        expected = {key for key in gw.CHILD_ENV_KEYS if key in os.environ}
        expected |= {"PYTHONPATH", "PYTHONDONTWRITEBYTECODE"}
        # macOS may inject these into every child process; they are not
        # inherited from the gateway environment.
        expected |= {"LC_CTYPE", "__CF_USER_TEXT_ENCODING"} & set(child_env)
        self.assertEqual(set(child_env), expected)
        self.assertEqual(child_env["PYTHONPATH"], str(gw._src_dir()))
        self.assertNotIn(os.pathsep, child_env["PYTHONPATH"])
        self.assertEqual(child_env["PYTHONDONTWRITEBYTECODE"], "1")
        self.assertNotIn("HINA_TEST_SECRET_LEAK_CHECK", child_env)

    def test_timeout_is_bounded_and_child_killed(self):
        script, pidfile = _fake_python_script(self.dir, "hang")
        self.start(fake_python=script, request_timeout_seconds=1)
        started = time.monotonic()
        status, _, data = self._post_ping()
        elapsed = time.monotonic() - started
        self.assertEqual(status, 504)
        self.assertEqual(json.loads(data), {"error": "upstream timeout"})
        self.assertLess(elapsed, 2.0)  # <= timeout + 1 s
        pid = int(pidfile.read_text())
        self.assertTrue(self._wait_dead(pid), "child still running")

    def test_partial_line_does_not_stall(self):
        script, pidfile = _fake_python_script(self.dir, "partial")
        self.start(fake_python=script, request_timeout_seconds=1)
        started = time.monotonic()
        status, _, data = self._post_ping()
        elapsed = time.monotonic() - started
        self.assertEqual(status, 504)
        self.assertEqual(json.loads(data), {"error": "upstream timeout"})
        self.assertLess(elapsed, 2.0)
        pid = int(pidfile.read_text())
        self.assertTrue(self._wait_dead(pid), "child still running")

    def test_oversize_nonewline_response(self):
        script, pidfile = _fake_python_script(self.dir, "oversize_nonewline")
        self.start(fake_python=script, request_timeout_seconds=5)
        started = time.monotonic()
        status, _, data = self._post_ping()
        self.assertLess(time.monotonic() - started, 3.0)
        self.assertEqual(status, 502)
        self.assertEqual(json.loads(data),
                         {"error": "upstream response too large"})
        pid = int(pidfile.read_text())
        self.assertTrue(self._wait_dead(pid), "child still running")

    def test_oversize_with_newline_response(self):
        script, _ = _fake_python_script(self.dir, "oversize_newline")
        self.start(fake_python=script, request_timeout_seconds=5)
        status, _, data = self._post_ping()
        self.assertEqual(status, 502)
        self.assertEqual(json.loads(data),
                         {"error": "upstream response too large"})

    def test_child_exit_is_upstream_failed(self):
        script, _ = _fake_python_script(self.dir, "exit")
        self.start(fake_python=script)
        status, _, data = self._post_ping()
        self.assertEqual(status, 502)
        self.assertEqual(json.loads(data), {"error": "upstream failed"})

    def test_child_bad_json_is_upstream_failed(self):
        script, _ = _fake_python_script(self.dir, "badjson")
        self.start(fake_python=script)
        status, _, data = self._post_ping()
        self.assertEqual(status, 502)
        self.assertEqual(json.loads(data), {"error": "upstream failed"})

    def test_child_non_object_is_upstream_failed(self):
        script, _ = _fake_python_script(self.dir, "array")
        self.start(fake_python=script)
        status, _, data = self._post_ping()
        self.assertEqual(status, 502)
        self.assertEqual(json.loads(data), {"error": "upstream failed"})

    def test_plain_object_forwarded_verbatim(self):
        script, _ = _fake_python_script(self.dir, "nojsonrpc")
        self.start(fake_python=script)
        status, _, data = self._post_ping()
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data), {"ok": True})

    def test_spawn_failure_502(self):
        self.start(fake_python=str(self.dir / "no-such-python"))
        status, _, data = self._post_ping()
        self.assertEqual(status, 502)
        self.assertEqual(json.loads(data), {"error": "upstream failed"})

    def test_proxy_log_failure_502(self):
        script, _ = _fake_python_script(self.dir, "echo")
        self.start(fake_python=script,
                   proxy_log=str(self.dir / "missing-dir" / "proxy.log"))
        status, _, data = self._post_ping()
        self.assertEqual(status, 502)
        self.assertEqual(json.loads(data), {"error": "upstream failed"})

    def test_shutdown_kills_in_flight_children(self):
        # R1-16.3: on shutdown, kill and reap children; never wait for them.
        script, pidfile = _fake_python_script(self.dir, "hang")
        session = gw.StdioProxySession(
            python=script, socket_path="/x", tools_path="/y", timeout=30)
        session.__enter__()
        try:
            deadline = time.monotonic() + 5
            while not pidfile.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            pid = int(pidfile.read_text())
            gw.kill_active_children()
            self.assertTrue(self._wait_dead(pid), "child still running")
        finally:
            session.close()


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
