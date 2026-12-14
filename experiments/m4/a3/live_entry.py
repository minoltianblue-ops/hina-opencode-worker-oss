#!/usr/bin/env python3
"""M4-A3 live supervisor entry — the supervised child for the ChatGPT
round-trip test (manual start only).

This is the A3 harness child for `supervise_run.py run
--child-cmd ...`: the A2 fake default and its `--backend live` refusal
stay untouched (the launchd INSTALL approval has NOT happened); A3's
explicit, manual live round-trip is a separately directed scope (M4
brief, user-approved live model = SUT opencode/glm-5.3-flash-free).

Hard guards in this file:
  - refuses to start at all unless env M4_A3_LIVE=1 is set (explicit
    manual marker; no accidental or service-path startup);
  - --server-url must be an http:// loopback 127.0.0.1/localhost URL —
    anything else is refused before the backend is constructed;
  - the catalog carries only explicitly approved models, defaulting to
    the SUT alone (D2: no substitution or fallback);
  - binary fingerprint is probed at startup — pin/version mismatch
    aborts (exit 3) before any UDS is served;
  - profiles are inspect/develop; develop uses the F1-tested supervisor
    worktree enforcement and dirty-input guards (F5D user approval);
  - the approval channel stays unverified (challenge=null path), so a
    permission-hungry job lands in waiting_approval, never auto-approved.

M1 sources are unmodified — Supervisor/LiveBackend/ModelCatalog are used
as-is (same wiring style as P4/PI). stdout/stderr belong to the A2
wrapper's rotating journal.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import signal
import sys
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[2] / "src"))

import a3_stack  # noqa: E402
from hina_opencode_worker.supervisor import (  # noqa: E402
    ModelCatalog, Supervisor, SupervisorConfig)

LIVE_ENV = "M4_A3_LIVE"
_LOOPBACK_RE = re.compile(r"^http://(127\.0\.0\.1|localhost)(:\d+)?$", re.I)
_MODEL_RE = re.compile(r"^[^\s/,]+/[^\s/,]+$")


def parse_models(raw) -> list[str]:
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple)) or not raw:
        raise ValueError("expected one or more approved model IDs")
    models = []
    for group in raw:
        if not isinstance(group, str):
            raise ValueError("model IDs must be strings")
        for model in group.split(","):
            if not _MODEL_RE.fullmatch(model):
                raise ValueError("invalid model ID %r (does not match provider/model pattern)" % model)
            if model in models:
                raise ValueError("duplicate model ID %r" % model)
            models.append(model)
    return models


def build_live_backend(binary: str, server_url: str, model,
                       probe_status: str, gate: str = "BLOCKED", *,
                       session_api_permissions: bool = False):
    """LiveBackend + catalog. The probe() call enforces the binary pin
    (sha256 + version) and raises ContractMismatch on drift — no model
    call, no account action happens here.

    ``gate`` is what worker_catalog reports. It defaults to BLOCKED:
    PASS may be passed only after the session/prompt/idle contract has
    been re-verified for the pinned binary. While BLOCKED the catalog
    also reports the inspect/launch/interrupt capabilities as false."""
    from hina_opencode_worker.supervisor import LiveBackend
    if not _LOOPBACK_RE.match(server_url or ""):
        raise ValueError(
            "server_url %r is not an http loopback URL — A3 refuses any"
            " non-loopback backend" % (server_url,))
    models = parse_models(model)
    if probe_status not in ("unverified", "help_only", "live_verified",
                            "unavailable"):
        raise ValueError("bad probe_status %r" % (probe_status,))
    if gate not in ("BLOCKED", "PASS"):
        raise ValueError("bad gate %r" % (gate,))
    # The managed wrapper can launch this child without run_stack up.
    # Recover here, before constructing a supervisor or serving its UDS.
    try:
        has_password = a3_stack.ensure_opencode_password_env()
    except Exception:
        raise RuntimeError("OPENCODE_PASSWORD recovery failed; live startup"
                           " refused") from None
    if not has_password:
        raise RuntimeError("OPENCODE_PASSWORD unresolved; live startup refused"
                           " before accepting jobs")
    # Startup and refresh both use the actual ProbeResult.sha256 field.
    from hina_opencode_worker import opencode_v2 as oc
    res = oc.probe(binary)          # pin-enforcing fingerprint (no LLM)
    info = {"version": res.version, "binary_sha256": res.sha256,
            "mapping_revision": "m4a3-live-entry"}
    backend = LiveBackend(binary=binary, server_url=server_url,
                          adapter=None, session_api_permissions=session_api_permissions)
    if gate == "PASS":
        capabilities = {"inspect": True}
    else:
        capabilities = {"inspect": False, "launch": False,
                        "interrupt": False}
    cat = ModelCatalog(profiles=("inspect", "develop"), gate=gate, engine={
        "version": info["version"],
        "binary_sha256": info["binary_sha256"],
        "mapping_revision": info["mapping_revision"],
    }, capabilities=capabilities)
    # Model selection does not establish billing classification.
    for m in models:
        cat.add(m, "unknown", enabled=True, probe_status=probe_status)
    return backend, cat


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", required=True)
    ap.add_argument("--server-url", required=True,
                    help="http://127.0.0.1:<port> of the RUNNING "
                         "opencode serve (discovered read-only)")
    ap.add_argument("--binary",
                    default=os.path.expanduser("~/.opencode/bin/opencode"))
    ap.add_argument("--model", action="append", default=None,
                    help="may be passed multiple times or as a comma-separated "
                         "list of approved model IDs")
    ap.add_argument("--automatic-policy", choices=("bounded-proposal-v1", "none"),
                    help="bounded create/replace proposals and syntax checks; no shell tests")
    ap.add_argument("--session-api-permissions", action="store_true")
    ap.add_argument("--local-approval", action="store_true")
    ap.add_argument("--model-probe-status", default="unverified",
                    choices=("unverified", "help_only", "live_verified",
                             "unavailable"),
                    help="set live_verified ONLY after the A3 readiness "
                         "live tier passed for this exact id")
    ap.add_argument("--gate", choices=("BLOCKED", "PASS"), default="BLOCKED",
                    help="catalog gate; pass PASS ONLY after the contract "
                         "was re-verified for the pinned OpenCode binary")
    ns = ap.parse_args(argv)

    if os.environ.get(LIVE_ENV) != "1":
        sys.stderr.write(
            "live_entry: REFUSED — env %s=1 is required (A3 live run is "
            "manual-start only; the service entry stays refused per "
            "M4-A2). exit 2\n" % LIVE_ENV)
        return 2

    if ns.automatic_policy == "none":
        ns.automatic_policy = None
    if ns.session_api_permissions and ns.automatic_policy:
        sys.stderr.write("live_entry: session permissions require automatic policy none\n")
        return 3
    if ns.session_api_permissions and ns.gate != "PASS":
        sys.stderr.write("live_entry: --session-api-permissions requires --gate PASS\n")
        return 3
    if ns.local_approval and not ns.session_api_permissions:
        sys.stderr.write("live_entry: --local-approval requires --session-api-permissions\n")
        return 3
    raw_models = ns.model if ns.model is not None else [a3_stack.SUT_MODEL]
    try:
        models = parse_models(raw_models)
        backend, catalog = build_live_backend(
            ns.binary, ns.server_url, models, ns.model_probe_status, ns.gate,
            session_api_permissions=ns.session_api_permissions)
    except Exception as e:
        sys.stderr.write("live_entry: backend setup refused: %s\n" % e)
        return 3

    cfg = SupervisorConfig(root=os.path.abspath(ns.root),
                           profiles=("inspect", "develop"),
                           develop_enforcement_verified=True,
                           approval_channel_verified=False,
                           local_approval_enabled=ns.local_approval,
                           automatic_policy=ns.automatic_policy)
    try:
        sup = Supervisor(cfg, backend=backend, catalog=catalog)
    except Exception as e:
        sys.stderr.write("live_entry: supervisor start failed: %s\n" % e)
        return 3
    sock = sup.start_uds()

    pid_path = Path(cfg.run_dir) / "supervisor.pid"
    fd = os.open(str(pid_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, str(os.getpid()).encode())
    os.close(fd)

    sys.stdout.write(json.dumps({
        "evt": "supervisor_up", "pid": os.getpid(), "root": cfg.root,
        "sock": sock, "backend": "live", "server_url": ns.server_url,
        "model": models[0], "models": models,
        "model_probe_status": ns.model_probe_status,
        "gate": ns.gate,
        "automatic_policy": ns.automatic_policy,
        "session_api_permissions": ns.session_api_permissions,
        "local_approval_enabled": ns.local_approval,
        "binary_version": catalog.engine.get("version"),
        "binary_sha256": catalog.engine.get("binary_sha256")}) + "\n")
    sys.stdout.flush()

    stop = threading.Event()

    def _on_signal(signum, frame):
        stop.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    rc = 0
    try:
        while not stop.is_set():
            stop.wait(0.5)
    finally:
        try:
            sup.close()
        finally:
            try:
                if pid_path.exists() and \
                        pid_path.read_text().strip() == str(os.getpid()):
                    pid_path.unlink()
            except OSError:
                pass
        sys.stdout.write(json.dumps({"evt": "supervisor_stopped",
                                     "pid": os.getpid()}) + "\n")
        sys.stdout.flush()
    return rc


if __name__ == "__main__":
    sys.exit(main())
