"""Offline bridge checks. Only ephemeral loopback listeners and synthetic credentials."""
from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from hina_opencode_worker import dots_bridge as bridge
from hina_opencode_worker import mcp_http_gateway as gateway

DOTS = "d" * 40
PRIMARY = "p" * 40
JOB, ATT, ART, REQ = (f"{prefix}_{uuid.uuid4()}" for prefix in ("job", "att", "art", "req"))
START = ["start", "--repo", "/fixture", "--goal", "review", "--model", "test/model",
         "--user-request-ref", "ref", "--done-when", "report"]
FOLLOW = ["followup", JOB, "--expected-attempt-id", ATT, "--message", "next",
          "--user-request-ref", "ref"]
CANCEL = ["cancel", JOB, "--expected-attempt-id", ATT]
JSON = {"Content-Type": "application/json; charset=utf-8"}
SSE = {"Content-Type": "text/event-stream; charset=utf-8"}


def rpc(rid, result):
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def response(rid, result):
    return 200, JSON, json.dumps(rpc(rid, result)).encode()


INIT = response(1, {"protocolVersion": "2025-06-18"})
NOTE = (202, {}, b"")
SUCCESS = response(2, {"structuredContent": {"data": {"ok": True}}})


class Stub(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def handle_error(self, request, client_address):
        pass  # oversized-reply resets must not print into captured stderr

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.requests.append((self.headers, json.loads(body)))
        status, headers, data = self.server.replies.pop(0) if self.server.replies else (500, {}, b"")
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.server.requests.append((self.headers, None))
        self.send_error(405)


class BridgeTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.token = Path(scratch.name) / "dots"
        self.token.write_text(DOTS + "\n")
        self.token.chmod(0o600)
        self.enterContext(mock.patch.object(gateway, "_emit_log"))

    def serve(self, server):
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_port}/mcp"
        return server

    def stub(self, *replies):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Stub)
        server.requests = []
        server.replies = list(replies)
        return self.serve(server)

    def gateway(self):
        factory = self.enterContext(mock.patch.object(gateway, "PROXY_SESSION_FACTORY"))
        self.calls = []
        self.envelope = {"data": {"ok": True}}

        def request(msg):
            if msg["method"] == "initialize":
                return rpc(1, {"protocolVersion": bridge.PROTOCOL_VERSION})
            if "id" in msg:
                self.calls.append(msg["params"])
                return rpc(2, {"structuredContent": self.envelope})

        factory.return_value.__enter__.return_value.request.side_effect = request
        config = {"bind_host": "127.0.0.1", "port": 0, "socket": "/unused",
                  "tools": str(ROOT / "docs/contracts/mcp-tools.json"),
                  "python": sys.executable, "allowed_tools": list(bridge.ALLOWED_TOOLS)}
        return self.serve(gateway.make_server(config, PRIMARY, extra_tokens={"dots": DOTS}))

    def cli(self, *args, expected=0):
        out, err = io.StringIO(), io.StringIO()
        with warnings.catch_warnings():
            # Warnings from unrelated earlier tests must not leak into the
            # captured stderr JSON envelope.
            warnings.simplefilter("ignore", ResourceWarning)
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = bridge.main(["--url", self.url, "--token-file", str(self.token), *args])
        for value in (DOTS, PRIMARY):
            self.assertNotIn(value, out.getvalue() + err.getvalue())
        self.assertEqual(code, expected, err.getvalue())
        if code in (0, 1):
            self.assertEqual(err.getvalue(), "")
            return json.loads(out.getvalue())
        self.assertEqual(out.getvalue(), "")
        lines = [line for line in err.getvalue().splitlines()
                 if line.startswith('{')]
        self.assertTrue(lines, repr(err.getvalue()[:500]))
        failure = json.loads(lines[-1])
        self.assertFalse(failure["ok"])
        if code == 2:
            self.assertEqual(failure["error"]["code"], "VALIDATION_ERROR")
        return failure["error"]

    def test_loopback_only(self):
        for url in ("http://127.0.0.1:8898/mcp", "https://127.255.1.2:65535/mcp"):
            self.assertEqual(bridge.validate_loopback_url(url), url)
        for host in ("100.64.0.1", "8.8.8.8", "0.0.0.0", "localhost", "127.0.0.1.nip.io",
                     "[::1]", "a:b@127.0.0.1", "@127.0.0.1", "127.1", "127.0.0.1\n"):
            with self.subTest(host=host), self.assertRaises(bridge.BridgeValidationError):
                bridge.validate_loopback_url(f"http://{host}:8898/mcp")
        for suffix in ("/mcp", ":0/mcp", ":65536/mcp", ":bad/mcp", ":1/other",
                       ":1/mcp?x", ":1/mcp#x", ":1/mcp?", ":1/mcp#"):
            with self.assertRaises(bridge.BridgeValidationError):
                bridge.validate_loopback_url("http://127.0.0.1" + suffix)
        with self.assertRaises(bridge.BridgeValidationError):
            bridge.validate_loopback_url("file://127.0.0.1:1/mcp")

    def test_invalid_token_files(self):
        server = self.stub()
        link = self.token.with_name("link")
        link.symlink_to(self.token)
        for path in (link, self.token.with_name("absent")):
            self.cli("--token-file", str(path), "catalog", expected=2)
        for value, mode in ((DOTS, 0o644), ("short", 0o600), (DOTS + " x", 0o600),
                            (DOTS + "é", 0o600), ("x" * 4097, 0o600)):
            self.token.write_text(value)
            self.token.chmod(mode)
            self.cli("catalog", expected=2)
        self.assertEqual(server.requests, [])

    def test_rejects_disallowed_tools_before_io(self):
        server = self.stub()
        client = bridge.McpHttpClient(self.url, str(self.token))
        with mock.patch("socket.create_connection") as connect:
            for name in ("worker_approve", "approve", "unknown"):
                self.cli(name, expected=2)
                with self.assertRaises(bridge.BridgeValidationError):
                    client.call_tool(name, {})
            connect.assert_not_called()
        self.assertEqual(server.requests, [])

    def test_no_redirect(self):
        target = self.stub()
        origin = self.stub((302, {"Location": self.url}, b""))
        self.assertIn("redirect", self.cli("catalog", expected=3)["message"])
        self.assertEqual(len(origin.requests), 1)
        self.assertEqual(target.requests, [])

    def test_handshake_session_proxy_bypass_and_text_fallback(self):
        proxy = self.stub()
        proxy_url = self.url.removesuffix("/mcp")
        init = response(1, {"protocolVersion": "2025-03-26"})
        server = self.stub((200, {**JSON, "Mcp-Session-Id": "session"}, init[2]), NOTE,
                           response(2, {"content": [{"text": '{"data":42}'}]}))
        with mock.patch.dict(os.environ, {"HTTP_PROXY": proxy_url, "HTTPS_PROXY": proxy_url,
                                         "http_proxy": proxy_url, "https_proxy": proxy_url,
                                         "NO_PROXY": "", "no_proxy": ""}):
            self.assertEqual(self.cli("catalog"), {"data": 42})
        self.assertFalse(proxy.requests)
        first, note, call = server.requests
        self.assertEqual(first[1], {"jsonrpc": "2.0", "method": "initialize", "id": 1,
                                   "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                              "clientInfo": {"name": "dots-worker-bridge",
                                                             "version": "0.2.0"}}})
        self.assertEqual(note[1], {"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertEqual(call[1], {"jsonrpc": "2.0", "method": "tools/call", "id": 2,
                                  "params": {"name": "worker_catalog", "arguments": {}}})
        self.assertNotIn("Mcp-Session-Id", first[0])
        for headers, _ in server.requests:
            self.assertNotIn("Origin", headers)
            self.assertEqual(headers["Authorization"], "Bearer " + DOTS)
            self.assertEqual(headers["Content-Type"], "application/json")
            self.assertEqual(headers["Accept"], "application/json, text/event-stream")
        for headers, _ in (note, call):
            self.assertEqual(headers["Mcp-Session-Id"], "session")
            self.assertEqual(headers["MCP-Protocol-Version"], "2025-03-26")

    def test_event_stream_and_structured_precedence(self):
        def event(rid, result):
            return (200, SSE,
                    b':comment\r\nevent: message\r\ndata: {"jsonrpc":"2.0","method":"note"}\r\n\r\n'
                    b'data: {"jsonrpc":"2.0","id":98,"result":{}}\n\n'
                    b'data:{"jsonrpc":"2.0",\ndata: ' + json.dumps(
                        {"id": rid, "result": result}).encode()[1:])

        self.stub(event(1, {}), (204, {}, b""), event(2, {
            "structuredContent": {"data": 7}, "content": [{"text": '{"data":9}'}]}))
        self.assertEqual(self.cli("catalog"), {"data": 7})

    def test_bad_responses_and_size_limit(self):
        large = b" " * (256 * 1024 + 1)
        for reply in ((200, JSON, large + SUCCESS[2]), (200, SSE, b":" + large),
                      (200, SSE, b'data: {"method":"notify"}\n\n'),
                      (200, {"Content-Type": "text/plain"}, SUCCESS[2]),
                      (200, JSON, b"{}"), (200, JSON, b"not JSON"),
                      response(1, {}), response(2, []), response(2, {}),
                      response(2, {"structuredContent": {}})):
            with self.subTest(size=len(reply[2])):
                self.stub(INIT, NOTE, reply)
                self.cli("catalog", expected=3)
        self.stub((200, {"Content-Type": "text/plain"}, INIT[2]))
        self.cli("catalog", expected=3)

    def test_errors_redaction_and_mutation_receipts(self):
        for cmd, status in ((START, 401), (FOLLOW + ["--mode", "retry"], 503),
                            (CANCEL, 503)):
            self.stub((status, JSON, DOTS.encode()))
            error = self.cli(*cmd, expected=3)
            self.assertIn(str(status), error["message"])
            self.assertEqual(uuid.UUID(error["request_id"].removeprefix("req_")).version, 4)
        error = {"code": -32001, "message": DOTS + " password=private-value"}
        body = json.dumps({"jsonrpc": "2.0", "id": None, "error": error}).encode()
        self.stub(INIT, NOTE, (200, SSE, b"data: " + body + b"\n\n"))
        failure = self.cli(*CANCEL, "--request-id", REQ, expected=3)
        self.assertEqual(failure["request_id"], REQ)
        self.assertEqual(failure["rpc_code"], -32001)
        self.assertNotIn("private-value", failure["message"])
        self.assertIn("[REDACTED]", failure["message"])
        self.stub(INIT, (200, {}, b""), response(2, {"structuredContent": {"data": DOTS}}))
        self.assertEqual(self.cli("catalog"), {"data": "[REDACTED]"})
        self.stub(INIT, NOTE, response(2, {"isError": True, "structuredContent": {"data": None}}))
        self.cli("catalog", expected=1)

    def test_seven_tools_against_gateway(self):
        self.gateway()

        def check(argv, expected):
            self.assertEqual(self.cli(*argv), self.envelope)
            call = self.calls.pop()
            self.assertEqual(call["name"], "worker_" + argv[0])
            actual = call["arguments"]
            if argv[0] in ("start", "followup", "cancel") and "request_id" not in expected:
                rid = actual.pop("request_id")
                self.assertTrue(rid.startswith("req_"))
                self.assertEqual(uuid.UUID(rid[4:]).version, 4)
            self.assertEqual(actual, expected)

        check(["catalog"], {})
        check(["catalog", "--refresh"], {"refresh": True})
        check(["status", "--job-id", JOB], {"job_id": JOB})
        check(["status", "--state", "running", "--state", "failed", "--limit", "100",
               "--cursor", "x"], {"states": ["running", "failed"], "limit": 100, "cursor": "x"})
        check(["wait", JOB], {"job_id": JOB, "wait_ms": 10000})
        check(["wait", JOB, "--wait-ms", "0"], {"job_id": JOB, "wait_ms": 0})
        check(["result", JOB], {"job_id": JOB, "section": "summary"})
        check(["result", JOB, "--attempt-id", ATT, "--section", "content", "--artifact-id", ART,
               "--limit", "1", "--byte-limit", "65536", "--cursor", "c"],
              {"job_id": JOB, "attempt_id": ATT, "section": "content", "artifact_id": ART,
               "limit": 1, "byte_limit": 65536, "cursor": "c"})
        start = {"workspace": {"repository": "/fixture"}, "profile": "develop", "model": "test/model",
                 "goal": "review", "user_request_ref": "ref", "constraints": [], "done_when": ["report"]}
        check(START, start)
        check(START + ["--source-ref", "HEAD", "--include-existing-changes", "--context-file", "a",
                       "--context-file", "b", "--context", "ctx", "--constraint", "x",
                       "--done-when", "done", "--profile", "inspect", "--request-id", REQ],
              {**start, "workspace": {"repository": "/fixture", "source_ref": "HEAD",
                                     "include_existing_changes": True, "context_files": ["a", "b"]},
               "context": "ctx", "constraints": ["x"], "done_when": ["report", "done"],
               "profile": "inspect", "request_id": REQ})
        check(START + ["--use-committed-only"],
              {**start, "workspace": {"repository": "/fixture", "use_committed_only": True}})
        follow = {"job_id": JOB, "expected_attempt_id": ATT, "user_request_ref": "ref", "message": "next"}
        check(FOLLOW + ["--mode", "continue", "--delivery", "queue"],
              {**follow, "mode": "continue", "delivery": "queue"})
        check(FOLLOW + ["--mode", "select_model", "--model", "test/new", "--user-decision-ref", "yes"],
              {**follow, "mode": "select_model", "model": "test/new", "user_decision_ref": "yes"})
        check(CANCEL + ["--reason", "test"], {"job_id": JOB, "expected_attempt_id": ATT, "reason": "test"})
        self.envelope = {"error": {"code": "BUSY"}}
        self.assertEqual(self.cli("status", expected=1), self.envelope)

    def test_gateway_transport_errors(self):
        server = self.gateway()
        server.allowed_tools = frozenset()
        failure = self.cli(*START, "--request-id", REQ, expected=3)
        self.assertEqual(failure["rpc_code"], -32001)
        self.assertEqual(failure["request_id"], REQ)
        server.semaphore = threading.BoundedSemaphore(0)
        self.assertIn("503", self.cli("status", expected=3)["message"])
        del server.client_tokens["dots"]
        self.assertIn("401", self.cli("status", expected=3)["message"])
        self.assertFalse(self.calls)

    def test_invalid_arguments_never_reach_gateway(self):
        server = self.stub()
        cases = [
            ["--url", "http://localhost:1/mcp", "status"],
            ["--http-timeout", "nan", "catalog"], ["--http-timeout", "61", "catalog"],
            ["--http-timeout", "0", "catalog"], ["--http-timeout", "10", "wait", JOB],
            ["status", "--job-id", JOB, "--state", "completed"],
            ["status", "--job-id", JOB, "--cursor", "c"], ["status", "--job-id", JOB, "--limit", "1"],
            ["status", "--state", "failed", "--state", "failed"], ["status", "--limit", "0"],
            ["status", "--cursor", ""], ["status", "--state", "other"],
            ["wait", JOB, "--wait-ms", "25001"], ["wait", JOB, "--wait-ms", "-1"],
            ["wait", ATT], ["wait", JOB + "\n"],
            ["result", JOB, "--artifact-id", ART], ["result", JOB, "--section", "content"],
            ["result", JOB, "--section", "content", "--artifact-id", JOB],
            ["result", JOB, "--attempt-id", ART], ["result", JOB, "--limit", "101"],
            ["result", JOB, "--byte-limit", "65537"], ["result", JOB, "--cursor", "x" * 4097],
            START + ["--include-existing-changes"], START + ["--source-ref=-bad"],
            START + ["--context-file", "a", "--include-existing-changes", "--use-committed-only"],
            START + ["--model", "invalid"], START + ["--request-id", JOB],
            START + ["--request-id", ""], START + ["--context", "x" * 24001],
            START + ["--constraint", ""], START + ["--constraint", "x"] * 51,
            START + ["--context-file", "x"] * 201, START[:-2],
            FOLLOW + ["--mode", "select_model"], FOLLOW + ["--mode", "select_model", "--model", "a/b"],
            FOLLOW + ["--mode", "select_model", "--user-decision-ref", "r"],
            FOLLOW + ["--mode", "retry", "--delivery", "queue"],
            FOLLOW + ["--mode", "continue", "--model", "a/b"],
            FOLLOW + ["--mode", "retry", "--user-decision-ref", "r"],
            CANCEL + ["--reason", ""], CANCEL + ["--expected-attempt-id", JOB],
        ]
        for i, argv in enumerate(cases):
            with self.subTest(case=i):
                self.cli(*argv, expected=2)
        self.assertFalse(server.requests)

    def test_executable_wrapper_help(self):
        wrapper = ROOT / "tools/dots-worker"
        self.assertEqual(stat.S_IMODE(wrapper.stat().st_mode), 0o755)
        subprocess.run(["/bin/sh", "-n", wrapper], check=True)
        proc = subprocess.run([wrapper, "--help"], check=True, text=True, capture_output=True)
        self.assertEqual(proc.stderr, "")
        self.assertNotIn("approve", proc.stdout)
        for name in bridge.ALLOWED_TOOLS:
            self.assertIn(name.removeprefix("worker_"), proc.stdout)


if __name__ == "__main__":
    unittest.main()
