"""ADR-005. Real SessionApiTransport argv and supervisor socket, synthetic server only."""
import base64
from contextlib import closing, redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import sqlite3
import threading
import unittest
from unittest.mock import Mock, patch

from _p4_support import P4TestCase, Supervisor, SupervisorConfig, fake_att_id, rid
from hina_opencode_worker import local_approve
from hina_opencode_worker.supervisor import (
    APPROVAL_TTL_S, ASK_ALL_PERMISSIONS, ContractMismatch, LiveBackend, VERDICT_CLI_FAILED,
    VERDICT_COMPLETED,
)


class SessionAPI:
    def __init__(self):
        self.calls = []
        self.replies = []
        self.prompts = []
        self.readback = {}
        self.pending = []
        self.two_permissions = False
        self.messages = []
        self.prompt_rc = 0
        self.backend = LiveBackend(binary="/synthetic/opencode", server_url="http://127.0.0.1:1",
                                   adapter=None, process_runner=self.run, session_api_permissions=True)
        self.backend._probe = Mock(side_effect=lambda binary: self.calls.append(("probe", binary)))

    def run(self, argv, env):
        method, path = argv[4:6]
        body = json.loads(argv[7]) if len(argv) > 6 else None
        self.calls.append((method, path, body))
        if path == "/api/session" and method == "POST":
            self.sid = f"ses_{len(self.calls)}"
            self.session = dict(body, id=self.sid, model=dict(body["model"], variant="default"),
                                time={}, outcome=None)
            data = {"id": self.sid}
        elif path == "/api/session/active":
            data = {}
        elif path == f"/api/session/{self.sid}":
            data = {**self.session, **self.readback}
        elif path == f"/api/session/{self.sid}/prompt" and method == "POST":
            self.prompts.append(body)
            self.pending = [{"id": "per_edit", "sessionID": self.sid, "action": "edit",
                             "resources": ["README.md"], "save": ["*.md"]}]
            if self.two_permissions:
                self.pending.append(dict(self.pending[0], id="per_more", save=None))
            return self.prompt_rc, "", ""
        elif path == f"/api/session/{self.sid}/permission":
            data = self.pending
        elif (method == "POST" and self.pending
              and path == f"/api/session/{self.sid}/permission/{self.pending[0]['id']}/reply"):
            self.replies.append(body)
            self.pending.pop(0)
            if body == {"decision": "once"} and not self.pending:
                n = len(self.prompts)
                (Path(self.session["location"]["directory"]) / "README.md").write_text(f"edit {n}\n")
                self.complete()
            return 0, "", ""
        elif path == f"/api/session/{self.sid}/message":
            data = self.messages
        elif path == f"/api/session/{self.sid}/interrupt":
            data = {"interrupted": True}
        else:
            raise AssertionError((method, path))
        return 0, json.dumps({"data": data}), ""

    def complete(self):
        self.session.update(outcome="succeeded", time={"idle": 123})
        assistant = {"type": "assistant", "model": self.session["model"], "time": {"completed": 122}}
        self.messages = [
            {"type": "user"},
            dict(assistant, content=[{"type": "tool-use"}, {"type": "tool-result"}]),
            dict(assistant, content=[{"type": "reasoning"}, {"type": "text", "text": "done"},
                                     {"type": "text", "text": f" {len(self.prompts)}"}]),
            dict(assistant, content=[]),
        ]


class SessionPolling(unittest.TestCase):
    def setUp(self):
        self.api = SessionAPI()
        self.backend = self.api.backend
        self.permissions = []

    def start(self):
        return self.backend.start(job_id="job_synthetic", attempt_id="att_test", model="fake/free",
                                  cwd="/synthetic/worktree", prompt="test")

    def poll(self, run):
        return self.backend.wait(run, cancel=threading.Event(), deadline_s=0,
                                 on_permission=self.permissions.append)

    def test_probe_and_exact_fresh_session_required(self):
        self.backend._probe.side_effect = ContractMismatch("pin")
        with self.assertRaises(ContractMismatch):
            self.start()
        self.assertEqual(self.api.calls, [])
        self.backend._probe.side_effect = None
        for invalid in ({"permissions": []}, {"location": {"directory": "/other"}},
                        {"model": {"providerID": "fake", "id": "go", "variant": "default"}},
                        {"model": {"providerID": "fake", "id": "free", "variant": "fast"}},
                        {"time": {"idle": 1}}, {"outcome": "failed"}, {"id": "ses_other"}):
            with self.subTest(invalid=invalid), self.assertRaises(ContractMismatch):
                self.api.readback = invalid
                self.start()
        self.assertFalse(self.api.prompts)

    def test_permission_poll_deduplicates_and_precedes_idle(self):
        run = self.start()
        self.assertEqual(self.api.calls[0], ("probe", self.backend.binary))
        self.assertEqual(self.api.calls[1][:2], ("POST", "/api/session"))
        self.assertEqual(self.api.calls[1][2]["permissions"], ASK_ALL_PERMISSIONS)
        self.assertEqual(self.api.calls[1][2]["location"], {"directory": "/synthetic/worktree"})
        self.assertEqual(self.api.calls[2][:2], ("GET", f"/api/session/{run.session_id}"))
        self.assertIsNone(self.poll(run))
        self.api.complete()
        self.api.pending.append(dict(self.api.pending[0], id="per_more"))
        for _ in range(4):
            self.assertIsNone(self.poll(run))
        self.assertEqual([p["id"] for p in self.permissions], ["per_edit", "per_more"])
        self.assertEqual(self.api.prompts, [{"text": "test"}])
        self.api.pending.clear()
        outcome = self.poll(run)
        self.assertEqual(outcome.verdict, VERDICT_COMPLETED)
        self.assertEqual(outcome.answer_text, "done 1")
        self.assertFalse(self.backend._api_sessions)
        self.assertFalse(self.backend._api_sent)
        self.assertFalse(self.backend._api_seen_permissions)

    def test_malformed_permission_and_assistant_refused(self):
        run = self.start()
        self.poll(run)
        for change in ({"id": ""}, {"sessionID": "ses_other"}, {"resources": None}, {"action": ""},
                       {"save": False}, {"save": "file"}, {"save": [1]}):
            with self.subTest(change=change), self.assertRaises(ContractMismatch):
                with patch.object(self.api, "pending", [dict(self.api.pending[0], **change)]):
                    self.poll(run)
        self.assertFalse(self.permissions)
        self.api.pending.clear()
        self.api.complete()
        self.api.messages[1]["model"] = {}
        with self.assertRaises(ContractMismatch):
            self.poll(run)
        self.api.complete()
        self.api.messages[-1]["time"] = {}
        with self.assertRaises(ContractMismatch):
            self.poll(run)

    def test_uncertain_prompt_never_resent(self):
        run = self.start()
        self.api.prompt_rc = 1
        with self.assertRaisesRegex(ContractMismatch, "never resend"):
            self.poll(run)
        self.poll(run)
        self.assertEqual(self.api.prompts, [{"text": "test"}])


class LocalApproval(P4TestCase):
    def setUp(self):
        super().setUp()
        self.config.local_approval_enabled = True
        self.api = SessionAPI()
        self.sup.backend = self.api.backend

    def tearDown(self):
        try:
            for jid, thread in list(self.sup._runners.items()):
                if self.job_state(jid) == "waiting_approval":
                    self.finish(jid)
                thread.join(timeout=10)
                self.assertFalse(thread.is_alive())
        finally:
            super().tearDown()

    def admin(self, method, **args):
        return self.raw({"client": "local_admin", "method": "local_admin." + method, "arguments": args})

    def waiting(self, follow=False):
        if follow:
            result = self.call("worker_followup", {
                "request_id": rid(), "job_id": self.jid, "expected_attempt_id": self.row["attempt_id"],
                "mode": "continue", "message": "edit again", "user_request_ref": "synthetic"})
        else:
            result = self.call("worker_start", self.start_args(profile="develop"))
        self.assertNotIn("error", result)
        self.jid = result["data"]["job"]["job_id"]
        self.wait_for(self.jid, ("waiting_approval",))
        env = self.admin("pending", job_id=self.jid)
        self.assertNotIn("challenge", json.dumps(env))
        self.assertTrue(env["data"]["local_approval_enabled"])
        self.row, = env["data"]["approvals"]
        self.assertEqual(self.row["job_state"], "waiting_approval")
        self.assertEqual(self.row["workspace"], self.api.session["location"]["directory"])
        self.assertEqual(self.row["backend_request_id"], "per_edit")
        self.target = {k: self.row[k] for k in ("approval_id", "attempt_id", "job_id")}
        self.target["user_decision_ref"] = "synthetic"
        self.args = dict(self.target, request_id=rid(), decision="approve",
                         expected_scope_sha256=self.row["scope_sha256"])

    def settle(self, state):
        self.wait_for(self.jid, (state,))
        thread = self.sup._runners.get(self.jid)
        if thread:
            thread.join(timeout=10)
            self.assertFalse(thread.is_alive())
        if state in ("completed", "failed", "cancelled"):
            self.assertFalse(self.api.backend._api_sessions)
            self.assertFalse(self.api.backend._api_sent)
            self.assertFalse(self.api.backend._api_seen_permissions)

    def test_ask_mode_requires_develop_with_or_without_local_approver(self):
        for enabled in (True, False):
            with self.subTest(enabled=enabled), patch.object(self.config, "local_approval_enabled", enabled):
                catalog = self.call("worker_catalog", {"refresh": False})["data"]
                self.assertEqual(catalog["profiles"], ["develop"])
                self.assertIs(catalog["capabilities"]["inspect"], False)
                error = self.call("worker_start", self.start_args(profile="inspect"))["error"]
                self.assertEqual(error["code"], "FORBIDDEN")
                self.assertIn("profile=develop", error["message"])
        self.assertFalse(self.api.calls)

    def test_cancel_expires_pending_approval(self):
        self.waiting()
        result = self.call("worker_cancel", {"request_id": rid(), "job_id": self.jid,
                                             "expected_attempt_id": self.row["attempt_id"]})
        self.assertNotIn("error", result)
        self.settle("cancelled")
        self.assertEqual(self.admin("pending")["data"]["approvals"], [])
        row, = self.admin("pending", include_expired=True)["data"]["approvals"]
        self.assertEqual(row["approval_id"], self.row["approval_id"])
        self.assertEqual((row["status"], row["job_state"], row["expired"]), ("expired", "cancelled", True))
        self.assertFalse(self.api.replies)

    def test_approval_wins_between_runner_state_and_version_reads(self):
        self.waiting()
        reading_version = threading.Event()
        resumed = threading.Event()
        cas, version = self.sup._cas, self.sup._job_version

        def approve_first(jid, current, state, reason, **kwargs):
            if reason != "approval_decided":
                return cas(jid, current, state, reason, **kwargs)
            self.assertTrue(reading_version.wait(5))
            result = cas(jid, current, state, reason, **kwargs)
            resumed.set()
            return result

        def read_after_approval(jid):
            reading_version.set()
            self.assertTrue(resumed.wait(5))
            return version(jid)

        with patch.object(self.sup, "_cas", approve_first), \
                patch.object(self.sup, "_job_version", read_after_approval):
            self.assertNotIn("error", self.admin("decide", **self.args))
            self.settle("completed")
        self.assertTrue(resumed.is_set())
        self.assertEqual(self.api.replies, [{"decision": "once"}])

    def test_two_permissions_are_decided_in_order_with_nullable_save(self):
        self.api.two_permissions = True
        self.waiting()
        self.assertEqual(len(self.api.pending), 2)
        self.assertNotIn("error", self.admin("decide", **self.args))
        self.wait_for(self.jid, ("waiting_approval",))
        second, = self.admin("pending")["data"]["approvals"]
        self.assertEqual(second["backend_request_id"], "per_more")
        self.assertEqual(json.loads(second["scope_summary"])["save"], [])
        self.assertEqual(self.api.replies, [{"decision": "once"}])
        args = dict(self.args, request_id=rid(), approval_id=second["approval_id"],
                    expected_scope_sha256=second["scope_sha256"])
        self.assertNotIn("error", self.admin("decide", **args))
        self.settle("completed")
        self.assertEqual(self.api.replies, [{"decision": "once"}] * 2)
        self.assertEqual(len(self.api.prompts), 1)

    def test_unsuccessful_session_fails_job(self):
        self.waiting()
        self.api.readback = {"outcome": "failed"}
        with patch.object(self.sup, "_finish_failed", wraps=self.sup._finish_failed) as failed:
            self.assertNotIn("error", self.admin("decide", **self.args))
            self.settle("failed")
        failed.assert_called_once()
        self.assertEqual(failed.call_args.args[2].verdict, VERDICT_CLI_FAILED)
        self.assertFalse(any(c[1].endswith("/message") for c in self.api.calls))

    def test_unowned_session_explains_restart_for_both_actions(self):
        self.waiting()
        config = SupervisorConfig(root=str(self.tmp / "restart"), local_approval_enabled=True)
        Path(config.db_path).parent.mkdir(parents=True)
        with closing(self.sup._read()) as source, closing(sqlite3.connect(config.db_path)) as dest:
            source.backup(dest)
        api = SessionAPI()
        with closing(Supervisor(config, backend=api.backend, catalog=self.catalog)) as recovered:
            self.assertEqual(recovered._job_row(self.jid)["state"], "needs_attention")
            rows = recovered._local_pending({"include_expired": True}, self.uid_principal())["approvals"]
            self.assertEqual([row["status"] for row in rows], ["expired"])
            for method, args in (("renew", self.target), ("decide", self.args)):
                error = recovered.dispatch({"client": "local_admin", "method": "local_admin." + method,
                                            "arguments": args}, principal=self.uid_principal())["error"]
                self.assertEqual(error["code"], "APPROVAL_INVALID")
                self.assertIn("reattach after restart is unsupported", error["message"])
        self.assertFalse(api.calls)
        self.assertFalse(self.api.replies)

    def test_local_request_id_conflicts_on_mcp_channel(self):
        self.waiting()
        self.assertNotIn("error", self.admin("decide", **self.args))
        self.settle("completed")
        mcp = dict(self.target, request_id=self.args["request_id"], decision="approve", challenge="A" * 43)
        result = self.raw({"client": "mcp_proxy", "tool": "worker_approve", "arguments": mcp})
        self.assertEqual(result["error"]["code"], "IDEMPOTENCY_CONFLICT")
        self.assertEqual(self.api.replies, [{"decision": "once"}])

    def test_local_approval_replay_and_followup_exports(self):
        for revision in (1, 2):
            self.waiting(follow=revision == 2)
            result = self.admin("decide", **self.args)
            self.assertFalse(result["receipt"]["replayed"])
            self.assertEqual(result["data"]["decision_origin"], "local_admin")
            self.settle("completed")
            self.assertTrue(self.admin("decide", **self.args)["receipt"]["replayed"])
            conflict = self.admin("decide", **dict(self.args, decision="deny"))
            self.assertEqual(conflict["error"]["code"], "IDEMPOTENCY_CONFLICT")
            self.assertEqual(self.api.replies, [{"decision": "once"}] * revision)
            self.assertEqual(len(self.api.prompts), revision)
            journal = self.sup._request_row(self.uid_principal(), self.args["request_id"])
            self.assertEqual(journal["tool"], "worker_approve")
            self.assertEqual(json.loads(journal["normalized_json"]), dict(self.args, channel="local_admin"))
            with closing(self.sup._read()) as conn:
                row = conn.execute("SELECT status, decision_origin FROM approvals WHERE approval_id=?",
                                   (self.row["approval_id"],)).fetchone()
                self.assertEqual(tuple(row), ("approved", "local_admin"))
                self.assertTrue(conn.execute(
                    "SELECT 1 FROM state_events WHERE job_id=? AND from_state='waiting_approval'"
                    " AND to_state='running'", (self.jid,)).fetchone())
                exports = dict(conn.execute(
                    "SELECT relative_path, artifact_id FROM artifacts WHERE job_id=?"
                    " AND result_revision=? AND visibility='export'", (self.jid, revision)))
            self.assertIn("export/changes/changes.json", exports)
            patch_id = exports["export/changes/tracked.patch"]
            content = self.call("worker_result", {"job_id": self.jid, "section": "content",
                                                   "artifact_id": patch_id})["data"]
            self.assertIn(f"+edit {revision}\n".encode(), base64.b64decode(content["items"][0]["data_base64"]))
            changes = self.call("worker_result", {"job_id": self.jid, "section": "changes"})["data"]
            self.assertEqual(changes["result_revision"], revision)
            self.assertIn("README.md", [item["path"] for item in changes["items"]])
            summary = self.call("worker_result", {"job_id": self.jid, "section": "summary"})["data"]
            self.assertIn(f"done {revision}", summary["items"][0]["text"])
        self.assertEqual((self.repo / "README.md").read_text(), "base readme\n")

    def test_mcp_and_viewer_cannot_decide(self):
        # Even a stale verified-channel setting cannot override the local boundary.
        self.config.approval_channel_verified = True
        self.waiting()
        for client in ("mcp_proxy", "viewer"):
            for method in ("pending", "decide", "renew"):
                env = self.raw({"client": client, "method": "local_admin." + method,
                                "arguments": self.args})
                self.assertEqual(env["error"]["code"], "FORBIDDEN")
        for tool, args in (("worker_status", {}), ("worker_wait", {"wait_ms": 0})):
            data = self.raw({"client": "mcp_proxy", "tool": tool,
                             "arguments": dict(args, job_id=self.jid)})["data"]
            job = data["jobs"][0] if tool == "worker_status" else data["job"]
            pa, = job["pending_approvals"]
            self.assertIsNone(pa["challenge"])
            self.assertEqual(pa["channel_status"], "unavailable")
            self.assertEqual(pa["scope_sha256"], self.row["scope_sha256"])
        mcp = dict(self.target, request_id=rid(), decision="approve", challenge="A" * 43)
        env = self.raw({"client": "mcp_proxy", "tool": "worker_approve", "arguments": mcp})
        self.assertEqual(env["error"]["code"], "APPROVAL_CHANNEL_UNAVAILABLE")
        self.assertEqual(self.api.replies, [])

    def test_reject_unmediated_verification_commands(self):
        args = self.start_args(profile="develop", verification_commands=[{"argv": ["synthetic"]}])
        self.assertEqual(self.call("worker_start", args)["error"]["code"], "FORBIDDEN")
        self.assertFalse(self.api.calls)

    def test_strict_arguments_disabled_and_stale(self):
        self.waiting()
        for method, args in (("pending", {"include_expired": 1}), ("pending", {"extra": True}),
                             ("renew", dict(self.target, user_decision_ref="x" * 257)),
                             ("decide", dict(self.args, challenge="A" * 43)),
                             ("decide", dict(self.args, expected_scope_sha256="A" * 64)),
                             ("decide", dict(self.args, decision="always"))):
            self.assertEqual(self.admin(method, **args)["error"]["code"], "INVALID_ARGUMENT")
        for method, args in (("renew", self.target), ("decide", self.args)):
            stale = self.admin(method, **dict(args, attempt_id=fake_att_id()))
            self.assertEqual(stale["error"]["code"], "STALE_ATTEMPT")
            with patch.object(self.config, "local_approval_enabled", False):
                self.assertEqual(self.admin(method, **args)["error"]["code"], "APPROVAL_CHANNEL_UNAVAILABLE")
        self.assertEqual(self.api.replies, [])

    def test_scope_drift_and_missing_permission(self):
        self.waiting()
        wrong = self.admin("decide", **dict(self.args, expected_scope_sha256="0" * 64))
        self.assertEqual(wrong["error"]["code"], "APPROVAL_INVALID")
        for pending in ([], [dict(self.api.pending[0], resources=["other"])]):
            with patch.object(self.api, "pending", pending):
                for method, args in (("decide", self.args), ("renew", self.target)):
                    self.assertEqual(self.admin(method, **args)["error"]["code"], "APPROVAL_INVALID")
        self.assertEqual(self.api.replies, [])

    def test_session_policy_drift_while_parked(self):
        self.waiting()
        self.api.readback = {"permissions": []}
        for method, args in (("renew", self.target), ("decide", self.args)):
            self.assertEqual(self.admin(method, **args)["error"]["code"], "APPROVAL_INVALID")
        self.assertFalse(self.api.replies)

    def test_lost_reply_exception_is_ambiguous(self):
        self.waiting()
        with patch.object(self.api.backend, "reply_permission", side_effect=ConnectionError) as reply:
            first = self.admin("decide", **self.args)
            self.assertEqual(first["error"]["code"], "DISPATCH_AMBIGUOUS")
            self.settle("needs_attention")
            fresh = self.admin("decide", **dict(self.args, request_id=rid()))
            self.assertEqual(fresh["error"]["code"], "APPROVAL_INVALID")
            reply.assert_called_once()

    def test_uncertain_send_parks_the_runner(self):
        self.api.prompt_rc = 1
        result = self.call("worker_start", self.start_args(profile="develop"))
        self.jid = result["data"]["job"]["job_id"]
        self.settle("needs_attention")
        self.assertIn("never resend", self.sup._job_row(self.jid)["attention_reason"])
        self.assertEqual(len(self.api.prompts), 1)
        self.assertFalse(self.api.replies)

    def test_unconfirmed_reply_parks_and_never_retries(self):
        self.waiting()
        with patch.object(self.api.backend, "reply_permission", return_value=False) as reply:
            for _ in range(2):
                self.assertEqual(self.admin("decide", **self.args)["error"]["code"], "DISPATCH_AMBIGUOUS")
            self.settle("needs_attention")
            self.assertEqual(self.admin("renew", **self.target)["error"]["code"], "APPROVAL_INVALID")
            reply.assert_called_once()
        with closing(self.sup._read()) as conn:
            self.assertEqual(conn.execute("SELECT status FROM approvals").fetchone()[0], "ambiguous")

    def test_expired_runner_cannot_be_renewed(self):
        self.waiting()
        self.clock.advance(APPROVAL_TTL_S + 1)
        self.settle("needs_attention")
        for method, args in (("decide", self.args), ("renew", self.target)):
            self.assertEqual(self.admin(method, **args)["error"]["code"], "APPROVAL_EXPIRED")
        self.assertFalse(self.api.replies)

    def cli(self, *args, success=True):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = local_approve.main(["--socket", self.sock_path, *args])
        self.assertEqual(rc == 0, success, err.getvalue())
        return out.getvalue()

    def test_cli_renew_watch_and_approve(self):
        self.waiting()
        old = self.row["approval_id"]
        scope = self.row["scope_sha256"]
        self.assertIn(f"hina-approve approve {old} --scope-sha256 {scope}", self.cli("watch", "--once"))
        self.cli("approve", old, "--yes", success=False)
        self.cli("approve", old, "--yes", "--scope-sha256", "0" * 64, success=False)
        self.assertFalse(self.api.replies)
        self.clock.advance(20)
        renewed = json.loads(self.cli("renew", old, "--json"))["data"]
        self.assertNotIn("challenge", renewed)
        self.assertEqual(renewed["previous_approval_id"], old)
        self.assertEqual(renewed["generation"], 2)
        self.assertGreater(renewed["expires_at"], self.row["expires_at"])
        new = renewed["new_approval_id"]
        rows = json.loads(self.cli("list", "--include-expired", "--json"))["data"]["approvals"]
        self.assertEqual([(r["approval_id"], r["status"]) for r in rows], [(old, "expired"), (new, "pending")])
        self.assertEqual(self.admin("decide", **self.args)["error"]["code"], "APPROVAL_EXPIRED")
        self.assertEqual(json.loads(self.cli("list", "--json"))["data"]["approvals"], rows[1:])
        self.cli("approve", new, "--scope-sha256", scope, "--yes", "--json")
        self.settle("completed")
        self.assertEqual(self.api.replies, [{"decision": "once"}])
        decided = self.admin("renew", **dict(self.target, approval_id=new))
        self.assertEqual(decided["error"]["code"], "APPROVAL_INVALID")

    def test_cli_deny_stops_exact_session(self):
        self.waiting()
        aid = self.row["approval_id"]
        with patch("sys.stdin", new=io.StringIO()):
            self.cli("deny", aid, "--scope-sha256", self.row["scope_sha256"], success=False)
        with patch("sys.stdin") as stdin, patch("builtins.input", return_value="approve"):
            stdin.isatty.return_value = True
            self.cli("deny", aid, success=False)
        self.assertFalse(self.api.replies)
        self.cli("deny", aid, "--scope-sha256", self.row["scope_sha256"], "--yes", "--json")
        self.settle("cancelled")
        self.assertEqual(self.api.replies, [{"decision": "reject"}])
        self.assertEqual(len(self.api.prompts), 1)
        self.assertIn(("POST", f"/api/session/{self.api.sid}/interrupt", None), self.api.calls)
        self.assertFalse(any(c[1].endswith("/message") for c in self.api.calls))
