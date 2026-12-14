#!/usr/bin/env python3
"""One session create + exact GET, no prompt/model/tool/permission execution.

Prepare/review this script freely; run only after the coordinator's concrete
runtime-mutation checkpoint. Never retry an ambiguous create automatically.
"""
import argparse
import json
import os
from pathlib import Path
import re
import sys
import uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[2] / "src"))

from hina_opencode_worker.automatic_policy import DENY_TOOLS, REVISION
from hina_opencode_worker.opencode_v2 import SessionApiTransport, probe


def run_probe(root, transport):
    root = Path(root)
    root.mkdir(mode=0o700)  # existing path refused; never overwrite or clean up
    neutral = root / "neutral"
    neutral.mkdir(mode=0o700)
    sid = "ses_" + uuid.uuid4().hex
    report = {"policy": REVISION, "session_id": sid, "state": "prepared",
              "inference_calls": 0, "permission_replies": 0, "calls": [],
              "neutral_directory": str(neutral.resolve()), "model_selection": "not_requested"}
    report_path = root / "report.json"

    def save():
        fd = os.open(report_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())

    save()
    try:
        report["state"] = "create_attempted"
        report["calls"].append({"method": "POST", "path": "/api/session"})
        save()  # identity and attempted send durable BEFORE mutation
        created = transport.call("POST", "/api/session", {
            "id": sid, "title": "hina-policy-no-inference", "agent": "build",
            "location": {"directory": str(neutral.resolve())}, "permissions": DENY_TOOLS})
        if not created.ok or not isinstance(created.data, dict) or created.data.get("id") != sid:
            raise ValueError("create acknowledgement mismatch")
        report["state"] = "created"
        report["calls"].append({"method": "GET", "path": f"/api/session/{sid}"})
        save()
        observed = transport.call("GET", f"/api/session/{sid}")
        info = observed.data
        if (not observed.ok or not isinstance(info, dict) or info.get("id") != sid
                or info.get("permissions") != DENY_TOOLS
                or info.get("location", {}).get("directory") != str(neutral.resolve())
                or info.get("outcome") or info.get("time", {}).get("idle")):
            raise ValueError("deny/location/freshness readback mismatch")
        report.update(state="readback_passed", observed={
            key: info.get(key) for key in ("id", "permissions", "location", "time", "outcome")})
        save()
        return report
    except Exception as exc:
        report.update(state="unverified_no_retry", failure_type=type(exc).__name__)
        save()
        raise RuntimeError(f"probe unverified; preserve {report_path}; do not retry create") from None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--binary", default=os.path.expanduser("~/.opencode/bin/opencode"))
    ap.add_argument("--server-url", help="existing loopback server; default uses existing read-only discovery")
    ap.add_argument("--probe-root", default=os.path.expanduser("~/Projects/hina-auto-policy-probe-20261024"))
    args = ap.parse_args(argv)
    root = Path(args.probe_root).absolute()
    projects = (Path.home() / "Projects").resolve()
    if root.resolve() != root or not root.is_relative_to(projects) or root.exists():
        ap.error("probe-root must be a fresh canonical path under ~/Projects")
    import a3_stack
    url = args.server_url or a3_stack.discover_server_url()
    if not re.fullmatch(r"http://(127\.0\.0\.1|localhost)(:\d+)?", url):
        ap.error("existing loopback server required")
    pin = probe(args.binary)
    if not a3_stack.ensure_opencode_password_env():
        ap.error("existing server authentication unavailable")
    result = run_probe(root, SessionApiTransport(args.binary, url))
    print(json.dumps({"state": result["state"], "report": str(root / "report.json"),
                      "binary_sha256": pin.sha256, "inference_calls": 0}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
