"""Review and decide OpenCode permissions through the local supervisor socket."""
import argparse
import json
import os
from pathlib import Path
import socket
import struct
import sys
import time
import uuid


MAX_FRAME = 256 * 1024


def _recv_exact(conn, size):
    data = bytearray()
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise OSError("short supervisor response")
        data.extend(chunk)
    return data


def _call(path, method, arguments):
    request = json.dumps({"client": "local_admin", "method": "local_admin." + method,
                          "arguments": arguments}, ensure_ascii=False).encode()
    if len(request) > MAX_FRAME:
        raise ValueError("request exceeds 256 KiB")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(30)
        conn.connect(str(path))
        conn.sendall(struct.pack(">I", len(request)) + request)
        size, = struct.unpack(">I", _recv_exact(conn, 4))
        if size > MAX_FRAME:
            raise ValueError("response exceeds 256 KiB")
        return json.loads(_recv_exact(conn, size))


def _show(row, *, hint=False):
    # Keep control characters in model-supplied strings out of the terminal.
    for field in ("approval_id", "job_id", "attempt_id", "model", "workspace", "goal",
                  "action", "scope_summary", "scope_sha256", "expires_at", "expired"):
        print(f"{field}  {row[field]!r}", file=sys.stderr if not hint else sys.stdout)
    if hint and not row["expired"]:
        print(f"hina-approve approve {row['approval_id']} --scope-sha256 {row['scope_sha256']}")


def _execute(ns):
    path = ns.socket or ns.root / "run/supervisor.sock"
    query = {}
    if ns.command == "list":
        if ns.job_id is not None:
            query["job_id"] = ns.job_id
        query["include_expired"] = ns.include_expired
    seen = set()
    while True:
        result = _call(path, "pending", query)
        if "error" in result:
            return result
        rows = result["data"]["approvals"]
        if ns.command == "list":
            if not ns.json:
                print("Local approval enabled" if result["data"]["local_approval_enabled"]
                      else "Local approval disabled")
                if not rows:
                    print("No matching approvals")
                for row in rows:
                    _show(row, hint=True)
            return result
        if ns.command != "watch":
            break
        for row in rows:
            if row["approval_id"] not in seen:
                _show(row, hint=True)
        seen = {row["approval_id"] for row in rows}
        if ns.once:
            return result
        time.sleep(ns.interval)

    row = next((r for r in rows if r["approval_id"] == ns.approval_id), None)
    if row is None:
        raise ValueError("approval is not pending")
    args = {key: row[key] for key in ("job_id", "attempt_id", "approval_id")}
    if ns.reason:
        args["user_decision_ref"] = ns.reason
    else:
        try:
            login = os.getlogin()
        except OSError:
            login = os.getuid()
        args["user_decision_ref"] = f"local-cli:{login}"
    if ns.command == "renew":
        return _call(path, "renew", args)
    scope = row["scope_sha256"]
    if len(scope) != 64 or any(c not in "0123456789abcdef" for c in scope):
        raise ValueError("invalid pending scope hash")
    if ns.scope_sha256 is not None and ns.scope_sha256 != scope:
        raise ValueError("--scope-sha256 does not match pending approval")
    if ns.yes:
        if not ns.scope_sha256:
            raise ValueError("--yes requires --scope-sha256")
    else:
        if not sys.stdin.isatty():
            raise ValueError("non-interactive decisions require --yes and --scope-sha256")
        _show(row)
        print(f"Type '{ns.command}' to confirm: ", end="", flush=True, file=sys.stderr)
        if input() != ns.command:
            raise ValueError("confirmation aborted")
    return _call(path, "decide", dict(args, decision=ns.command,
                                      expected_scope_sha256=scope,
                                      request_id=ns.request_id or f"req_{uuid.uuid4()}"))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="hina-approve", description=__doc__)
    location = parser.add_mutually_exclusive_group()
    location.add_argument("--root", type=Path,
                          default=Path.home() / "Library/Application Support/HinaOpenCodeWorker")
    location.add_argument("--socket", type=Path)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("list", "approve", "deny", "renew"):
        cmd = sub.add_parser(name, allow_abbrev=False)
        cmd.add_argument("--json", action="store_true")
        if name == "list":
            cmd.add_argument("--job-id")
            cmd.add_argument("--include-expired", action="store_true")
            continue
        cmd.add_argument("approval_id")
        cmd.add_argument("--reason")
        if name != "renew":
            cmd.add_argument("--scope-sha256")
            cmd.add_argument("--request-id")
            cmd.add_argument("--yes", action="store_true")
    watch = sub.add_parser("watch")
    watch.add_argument("--interval", type=float, default=2.0)
    watch.add_argument("--once", action="store_true")
    ns = parser.parse_args(argv)
    try:
        if ns.command == "watch" and not 0 < ns.interval < float("inf"):
            raise ValueError("--interval must be positive and finite")
        result = _execute(ns)
        if getattr(ns, "json", False):
            print(json.dumps(result))
        elif "error" in result:
            error = result["error"]
            print(f"{error['code']}  {error['message']!r}", file=sys.stderr)
        elif ns.command == "renew":
            print("Renewed", result["data"]["new_approval_id"], "until", result["data"]["expires_at"])
        elif ns.command in ("approve", "deny"):
            print("Decision recorded", ns.command, ns.approval_id, result["receipt"]["request_id"])
        return int("error" in result)
    except (OSError, ValueError, EOFError, KeyError, TypeError, OverflowError) as exc:
        print(f"hina-approve: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
