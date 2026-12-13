"""Call one worker tool over the Mac's loopback MCP gateway."""
from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

from .artifacts import redact_text
from .mcp_http_gateway import GatewayError, MAX_RESPONSE_BYTES, load_bearer_token
from .supervisor import JOB_STATES, TOOL_VALIDATORS, WorkerError

DEFAULT_URL = "http://127.0.0.1:8898/mcp"
DEFAULT_TOKEN_FILE = str(Path.home() / "Library/Application Support/HinaOpenCodeWorker/keys/mcp-gateway-token-dots")
DEFAULT_WAIT_MS = 10000
DEFAULT_HTTP_TIMEOUT = 45.0
ALLOWED_TOOLS = frozenset({
    "worker_catalog", "worker_status", "worker_wait", "worker_result",
    "worker_start", "worker_followup", "worker_cancel",
})
PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO = {"name": "dots-worker-bridge", "version": "0.2.0"}


class BridgeValidationError(Exception):
    """Local refusal before sending any request."""


class BridgeTransportError(Exception):
    """HTTP or protocol failure with an unknown job outcome."""


class BridgeRpcError(BridgeTransportError):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


def validate_loopback_url(url: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(url)
        host = ipaddress.IPv4Address(parsed.hostname)
        port = parsed.port
        # Reconstruct to exclude credentials, delimiters and stripped control bytes.
        if (parsed.scheme in ("http", "https") and host.is_loopback
                and port and parsed.path == "/mcp"
                and url == f"{parsed.scheme}://{host}:{port}/mcp"):
            return url
    except (ValueError, TypeError, AttributeError):
        pass
    raise BridgeValidationError("expected http(s)://127.x.x.x:PORT/mcp")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    # Run before HTTPErrorProcessor can dispatch any 3xx to urllib's redirect logic.
    def http_response(self, request, response):
        if 300 <= response.status < 400:
            response.close()
            raise BridgeTransportError("HTTP redirects are not allowed")
        return response

    https_response = http_response


def _matches(msg, expected_id):
    return (isinstance(msg, dict) and "id" in msg
            and ((type(msg["id"]) is int and msg["id"] == expected_id)
                 or (msg["id"] is None and "error" in msg)))


def _read_sse(response, expected_id):
    remaining = MAX_RESPONSE_BYTES
    data = []
    while True:
        raw = response.readline(remaining + 1)
        remaining -= len(raw)
        if remaining < 0:
            raise BridgeTransportError("response exceeds 256 KiB")
        line = raw.rstrip(b"\r\n")
        if line.startswith(b"data:"):
            data.append(line[5:].removeprefix(b" "))
        elif not line and data:
            msg = json.loads(b"\n".join(data).decode("utf-8"))
            if _matches(msg, expected_id):
                return msg
            data.clear()
        if not raw:
            raise BridgeTransportError("SSE ended without a matching response")


def _read_result(response, expected_id, token):
    if response.length is not None and response.length > MAX_RESPONSE_BYTES:
        raise BridgeTransportError("response exceeds 256 KiB")
    media = response.headers.get_content_type()
    if media == "text/event-stream":
        msg = _read_sse(response, expected_id)
    elif media == "application/json":
        body = response.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise BridgeTransportError("response exceeds 256 KiB")
        msg = json.loads(body.decode("utf-8"))
    else:
        raise BridgeTransportError("unexpected response content type")
    if not _matches(msg, expected_id) or msg.get("jsonrpc") != "2.0":
        raise BridgeTransportError("invalid JSON-RPC response or id")
    if "error" in msg:
        error = msg["error"]
        if (not isinstance(error, dict) or type(error.get("code")) is not int
                or not isinstance(error.get("message"), str)):
            raise BridgeTransportError("invalid JSON-RPC error")
        message = error["message"].replace(token, "[REDACTED]")
        raise BridgeRpcError(error["code"], redact_text(message)[0])
    if not isinstance(msg.get("result"), dict):
        raise BridgeTransportError("invalid JSON-RPC result")
    return msg["result"]


class McpHttpClient:
    def __init__(self, url: str = DEFAULT_URL, token_file: str = DEFAULT_TOKEN_FILE,
                 timeout: float = DEFAULT_HTTP_TIMEOUT):
        self.url = validate_loopback_url(url)
        if not 1.0 <= timeout <= 60.0:
            raise BridgeValidationError("--http-timeout must be 1..60 seconds")
        self.timeout = timeout
        self.token_file = token_file
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirectHandler())

    def _post(self, headers, msg, token):
        data = json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode()
        request = urllib.request.Request(self.url, data=data, headers=headers)
        try:
            response = self.opener.open(request, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            exc.close()
            raise BridgeTransportError(f"HTTP {exc.code}") from None
        with response:
            if "id" not in msg:
                if response.status not in (200, 202, 204):
                    raise BridgeTransportError(f"unexpected HTTP {response.status}")
                return
            if response.status != 200:
                raise BridgeTransportError(f"unexpected HTTP {response.status}")
            result = _read_result(response, msg["id"], token)
            if msg["method"] == "initialize":
                session = response.headers.get("Mcp-Session-Id")
                if session:
                    headers["Mcp-Session-Id"] = session
                version = result.get("protocolVersion")
                if isinstance(version, str):
                    headers["MCP-Protocol-Version"] = version
            return result

    def call_tool(self, tool_name: str, arguments: dict) -> tuple[dict, bool]:
        if not isinstance(tool_name, str) or tool_name not in ALLOWED_TOOLS:
            raise BridgeValidationError("tool not allowed")
        try:
            token = load_bearer_token(self.token_file, "token_file")
        except GatewayError as exc:
            raise BridgeValidationError(str(exc)) from None
        headers = {"Authorization": "Bearer " + token,
                   "Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream"}
        try:
            self._post(headers, {
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": PROTOCOL_VERSION,
                           "capabilities": {}, "clientInfo": CLIENT_INFO},
            }, token)
            self._post(headers, {"jsonrpc": "2.0", "method": "notifications/initialized"}, token)
            result = self._post(headers, {
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            }, token)
            envelope = result.get("structuredContent")
            if not isinstance(envelope, dict):
                envelope = json.loads(result["content"][0]["text"])
            if not isinstance(envelope, dict):
                raise BridgeTransportError("invalid tool envelope")
            is_error = bool(result.get("isError")) or "error" in envelope
            if not is_error and "data" not in envelope:
                raise BridgeTransportError("missing tool data")
            # A peer may reflect the credential, even in a successful result.
            encoded = json.dumps(envelope, allow_nan=False)
            escaped = json.dumps(token)[1:-1]
            if escaped in encoded:
                envelope = json.loads(encoded.replace(escaped, "[REDACTED]"))
            return envelope, is_error
        except (OSError, http.client.HTTPException) as exc:
            raise BridgeTransportError(f"connection failed ({type(exc).__name__})") from None
        except (ValueError, KeyError, IndexError, TypeError, RecursionError):
            raise BridgeTransportError("invalid MCP response") from None


class _Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, allow_abbrev=False, argument_default=argparse.SUPPRESS, **kwargs)

    def error(self, message):
        # argparse includes untrusted argv values, even for unsupported secret flags.
        raise BridgeValidationError("invalid arguments, see dots-worker --help")


def _parser():
    parser = _Parser(prog="dots-worker", description=__doc__)
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--token-file", default=DEFAULT_TOKEN_FILE)
    parser.add_argument("--http-timeout", type=float, default=DEFAULT_HTTP_TIMEOUT)
    commands = parser.add_subparsers(dest="command", required=True)
    catalog = commands.add_parser("catalog")
    catalog.add_argument("--refresh", action="store_true")
    status = commands.add_parser("status")
    status.add_argument("--job-id")
    status.add_argument("--state", dest="states", action="append", choices=JOB_STATES)
    wait = commands.add_parser("wait")
    wait.add_argument("--wait-ms", type=int, default=DEFAULT_WAIT_MS)
    result = commands.add_parser("result")
    result.add_argument("--attempt-id")
    result.add_argument("--section", default="summary",
                        choices=("summary", "checks", "changes", "artifacts", "content"))
    result.add_argument("--artifact-id")
    result.add_argument("--byte-limit", type=int)
    for cmd in (status, result):
        cmd.add_argument("--limit", type=int)
        cmd.add_argument("--cursor")

    start = commands.add_parser("start")
    start.add_argument("--repo", dest="repository", required=True)
    start.add_argument("--source-ref")
    start.add_argument("--include-existing-changes", action="store_true")
    start.add_argument("--context-file", dest="context_files", action="append")
    start.add_argument("--use-committed-only", action="store_true")
    start.add_argument("--profile", choices=("develop", "inspect"), default="develop")
    start.add_argument("--model", required=True)
    start.add_argument("--goal", required=True)
    start.add_argument("--constraint", dest="constraints", action="append", default=[])
    start.add_argument("--done-when", action="append", required=True)
    start.add_argument("--context")
    followup = commands.add_parser("followup")
    followup.add_argument("--mode", choices=("continue", "retry", "select_model"), required=True)
    followup.add_argument("--message", required=True)
    followup.add_argument("--delivery", choices=("steer", "queue"))
    followup.add_argument("--model")
    followup.add_argument("--user-decision-ref")
    cancel = commands.add_parser("cancel")
    cancel.add_argument("--reason")
    for cmd in (wait, result, followup, cancel):
        cmd.add_argument("job_id")
    for cmd in (start, followup, cancel):
        cmd.add_argument("--request-id")
    for cmd in (start, followup):
        cmd.add_argument("--user-request-ref", required=True)
    for cmd in (followup, cancel):
        cmd.add_argument("--expected-attempt-id", required=True)
    return parser


def _arguments(ns):
    tool = "worker_" + ns.command
    args = {k: v for k, v in vars(ns).items()
            if k not in ("command", "url", "token_file", "http_timeout")}
    if ns.command in ("start", "followup", "cancel") and "request_id" not in args:
        args["request_id"] = f"req_{uuid.uuid4()}"
    # The contract regexes end in $, which also matches before a final newline.
    for key in ("request_id", "job_id", "attempt_id", "expected_attempt_id",
                "artifact_id", "source_ref", "model"):
        if args.get(key, "").endswith("\n"):
            raise BridgeValidationError(f"invalid {key}")
    if ns.command == "start":
        fields = ("repository", "source_ref", "include_existing_changes",
                  "context_files", "use_committed_only")
        args["workspace"] = {key: args.pop(key) for key in fields if key in args}
    if ns.command == "wait" and ns.http_timeout * 1000 <= ns.wait_ms:
        raise BridgeValidationError("--http-timeout must exceed the wait duration")
    states = args.get("states", [])
    if len(set(states)) != len(states):
        raise BridgeValidationError("duplicate --state")
    # Validate the wire shape without sending the supervisor's internal defaults.
    try:
        TOOL_VALIDATORS[tool](args)
    except WorkerError as exc:
        raise BridgeValidationError(exc.message) from None
    return tool, args


def main(argv=None) -> int:
    try:
        ns = _parser().parse_args(argv)
        tool, args = _arguments(ns)
        client = McpHttpClient(ns.url, ns.token_file, ns.http_timeout)
        envelope, is_error = client.call_tool(tool, args)
    except BridgeValidationError as exc:
        status = 2
        error = {"code": "VALIDATION_ERROR", "message": redact_text(str(exc))[0]}
    except BridgeTransportError as exc:
        status = 3
        error = {"code": "TRANSPORT_ERROR", "message": redact_text(str(exc))[0]}
        if isinstance(exc, BridgeRpcError):
            error.update(code="JSON_RPC_ERROR", rpc_code=exc.code)
        if "request_id" in args:
            error["request_id"] = args["request_id"]
    else:
        print(json.dumps(envelope, indent=2, ensure_ascii=False))
        return 1 if is_error else 0
    print(json.dumps({"ok": False, "error": error}), file=sys.stderr)
    return status


if __name__ == "__main__":
    sys.exit(main())
