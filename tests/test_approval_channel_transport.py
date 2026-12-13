"""Synthetic MCP stdio -> real Mac UDS -> supervisor -> FakeBackend.

The verified flag is ONLY a fixture assumption, never ChatGPT attestation.
Reuse F3 scenarios through the real proxy instead of direct handle() calls.
"""
import hashlib
import json
import sqlite3
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unittest.mock import patch

from _p4_support import FakeBackend, Supervisor, SupervisorConfig, assert_envelope, rid
import test_f3_approval_e2e as f3


class ThroughMCP:
    def setUp(self):
        super().setUp()
        self.client = self.proxy()
        self.assertIn("result", self.client.initialize())

    def call(self, tool, args, **kwargs):
        result = self.client.call_tool(tool, args)["result"]
        env = result["structuredContent"]
        self.assertEqual(json.loads(result["content"][0]["text"]), env)
        self.assertEqual(result["isError"], "error" in env)
        assert_envelope(self, env, tool)
        return env

    def tearDown(self):
        try:
            for jid in list(self.sup._runners):
                self.finish(jid)
            for thread in list(self.sup._runners.values()):
                thread.join(timeout=5)
                self.assertFalse(thread.is_alive(), "synthetic runner leaked")
            self.client.proc.stdin.close()
            self.assertEqual(self.client.proc.wait(timeout=5), 0)
            stderr = self.client.proc.stderr.read()
            self.assertNotIn(b'"challenge":', stderr)
            self.client.proc.stdout.close()
            self.client.proc.stderr.close()
        finally:
            super().tearDown()


class ScopeOverMCP(ThroughMCP, f3.F3ScopeDisplay):
    pass


class BindingOverMCP(ThroughMCP, f3.F3AttemptBinding):
    pass


class ExpiryOverMCP(ThroughMCP, f3.F3Expiry):
    pass


class ChallengeOverMCP(ThroughMCP, f3.F3ChallengeAndChannel):
    pass


class UnverifiedOverMCP(ThroughMCP, f3.F3UnverifiedChannelFailClosed):
    def test_client_cannot_attest_channel_or_supply_principal(self):
        jid, job = f3.start_waiting(self)
        pa = job["pending_approvals"][0]
        for extra in ({"approval_channel_verified": True},
                      {"principal": self.uid_principal()}, {"approved": True}):
            args = dict(f3.approve_args(job, pa, challenge="A" * 43), **extra)
            self.assertEqual(self.call("worker_approve", args)["error"]["code"],
                             "INVALID_ARGUMENT")
        cat = self.call("worker_catalog", {})
        self.assertIs(cat["data"]["capabilities"]["approval_channel"], False)
        self.assertEqual(self.backend.reply_log, [])
        self.finish(jid)


class DenyOverMCP(ThroughMCP, f3.F3DenySafeStop):
    pass


class ReplayOverMCP(ThroughMCP, f3.F3DecidedNeverReused):
    def test_verified_wait_disconnect_and_viewer_do_not_approve(self):
        jid, job = f3.start_waiting(self)
        wait = self.call("worker_wait", {"job_id": jid, "wait_ms": 100})
        self.assertTrue(wait["data"]["wait_expired"])
        viewer = self.raw({"client": "viewer", "method": "viewer.snapshot"})
        self.assertFalse(job["pending_approvals"][0]["challenge"] in json.dumps(viewer))
        self.client.proc.stdin.close()
        self.assertEqual(self.client.proc.wait(timeout=5), 0)
        self.client.proc.stdout.close()
        self.client.proc.stderr.close()
        self.client = self.proxy()
        self.client.initialize()
        after = self.call("worker_status", {"job_id": jid})["data"]["jobs"][0]
        self.assertEqual(after["state"], "waiting_approval")
        self.assertEqual(after["pending_approvals"], job["pending_approvals"])
        self.assertEqual(self.backend.reply_log, [])
        self.finish(jid)

    def test_once_replay_after_expiry_and_challenge_not_persisted(self):
        jid, job = f3.start_waiting(self)
        pa = job["pending_approvals"][0]
        args = f3.approve_args(job, pa)
        self.assertIn("data", self.call("worker_approve", args))
        row = self.sup._request_row(self.uid_principal(), args["request_id"])
        # Boolean assertion keeps the challenge out of failure logs.
        self.assertFalse(pa["challenge"] in row["normalized_json"],
                         "raw challenge persisted in request journal")
        saved = json.loads(row["normalized_json"])
        self.assertNotIn("challenge", saved)
        self.assertEqual(saved["challenge_sha256"], hashlib.sha256(
            pa["challenge"].encode()).hexdigest())
        self.wait_for(jid, ("completed",))
        self.clock.advance(901)
        self.assertTrue(self.call("worker_approve", args)["receipt"]["replayed"])
        conflict = self.call("worker_approve", dict(args, decision="deny"))
        self.assertEqual(conflict["error"]["code"], "IDEMPOTENCY_CONFLICT")
        self.assertEqual(self.backend.reply_log,
                         [(self.backend.started[0]["session_id"], f3.PERM["id"], "once")])

    def test_live_scope_drift_cannot_be_approved(self):
        jid, job = f3.start_waiting(self)
        pa = job["pending_approvals"][0]
        self.backend.pending[0] = dict(f3.PERM, resources=["different-synthetic-scope"])
        result = self.call("worker_approve", f3.approve_args(job, pa))
        self.assertEqual(result["error"]["code"], "APPROVAL_INVALID")
        self.assertEqual(self.backend.reply_log, [])
        self.finish(jid)

    def test_unconfirmed_backend_reply_never_records_approval_or_retries(self):
        jid, job = f3.start_waiting(self)
        pa = job["pending_approvals"][0]
        args = f3.approve_args(job, pa)
        with patch.object(self.backend, "reply_permission", return_value=False) as reply:
            result = self.call("worker_approve", args)
            self.assertEqual(result.get("error", {}).get("code"), "DISPATCH_AMBIGUOUS")
            self.wait_for(jid, ("needs_attention",))
            for request in (args, dict(args, request_id=rid())):
                self.assertIn("error", self.call("worker_approve", request))
            reply.assert_called_once()
        with closing(self.sup._read()) as conn:
            row = conn.execute("SELECT status, decided_at FROM approvals WHERE approval_id=?",
                               (pa["approval_id"],)).fetchone()
        self.assertEqual(row["status"], "ambiguous")
        self.assertIsNone(row["decided_at"])
        self.finish(jid)

    def _concurrent_replies(self, *, same_request):
        jid, job = f3.start_waiting(self)
        args = f3.approve_args(job, job["pending_approvals"][0])
        other = self.proxy()
        other.initialize()
        entered, release, second_started = (threading.Event() for _ in range(3))
        original = self.backend.reply_permission

        def slow_reply(*values):
            entered.set()
            self.assertTrue(release.wait(5), "synthetic release timed out")
            return original(*values)

        def second_call():
            second_started.set()
            competing = args if same_request else dict(args, request_id=rid(), decision="deny")
            return other.call_tool("worker_approve", competing)["result"]["structuredContent"]

        try:
            with patch.object(self.backend, "reply_permission", side_effect=slow_reply), \
                    ThreadPoolExecutor(max_workers=2) as pool:
                first = pool.submit(self.call, "worker_approve", args)
                try:
                    self.assertTrue(entered.wait(5))
                    second = pool.submit(second_call)
                    self.assertTrue(second_started.wait(5))
                finally:
                    release.set()
                self.assertIn("data", first.result(timeout=5))
                result = second.result(timeout=5)
            if same_request:
                self.assertTrue(result["receipt"]["replayed"])
            else:
                self.assertEqual(result["error"]["code"], "APPROVAL_INVALID")
            self.assertEqual(len(self.backend.reply_log), 1)
            self.assertEqual(self.backend.reply_log[0][2], "once")
            self.wait_for(jid, ("completed",))
        finally:
            other.proc.stdin.close()
            other.proc.wait(timeout=5)
            other.proc.stdout.close()
            other.proc.stderr.close()

    def test_concurrent_identical_request_replays_once(self):
        self._concurrent_replies(same_request=True)

    def test_concurrent_opposite_decision_cannot_override_once(self):
        self._concurrent_replies(same_request=False)

    def test_durable_pre_reply_snapshot_cannot_resend_after_restart(self):
        # Snapshot the actual committed DB at the reply boundary. This is
        # deterministic crash-window simulation, not an OS power-loss test.
        jid, job = f3.start_waiting(self)
        pa = job["pending_approvals"][0]
        args = f3.approve_args(job, pa)
        recovered_cfg = SupervisorConfig(root=str(self.tmp / "recovery"),
                                         approval_channel_verified=True)
        from pathlib import Path
        Path(recovered_cfg.db_path).parent.mkdir(parents=True)

        def lost_reply(*_):
            with closing(self.sup._read()) as source, \
                    closing(sqlite3.connect(recovered_cfg.db_path)) as dest:
                row = source.execute("SELECT status FROM approvals WHERE approval_id=?",
                                     (pa["approval_id"],)).fetchone()
                self.assertEqual(row["status"], "sent")
                request = source.execute("SELECT phase FROM requests WHERE request_id=?",
                                         (args["request_id"],)).fetchone()
                self.assertEqual(request["phase"], "accepted")
                source.backup(dest)
            raise ConnectionError("synthetic lost acknowledgement")

        with patch.object(self.backend, "reply_permission", side_effect=lost_reply) as reply:
            self.assertEqual(self.call("worker_approve", args)["error"]["code"],
                             "DISPATCH_AMBIGUOUS")
            reply.assert_called_once()
        ambiguous_cfg = SupervisorConfig(root=str(self.tmp / "ambiguous"),
                                         approval_channel_verified=True)
        Path(ambiguous_cfg.db_path).parent.mkdir(parents=True)
        with closing(self.sup._read()) as source, \
                closing(sqlite3.connect(ambiguous_cfg.db_path)) as dest:
            source.backup(dest)
        self.finish(jid)
        for config in (recovered_cfg, ambiguous_cfg):
            with self.subTest(snapshot=config.root):
                backend = FakeBackend()
                recovered = Supervisor(config, backend=backend, catalog=self.catalog)
                try:
                    self.assertEqual(recovered._job_row(jid)["state"], "needs_attention")
                    for request in (args, dict(args, request_id=rid())):
                        env = recovered.handle("worker_approve", request, principal=self.uid_principal())
                        self.assertIn("error", env)
                    self.assertEqual(backend.reply_log, [])
                    self.assertEqual(backend.started, [])
                finally:
                    recovered.close()


if __name__ == "__main__":
    unittest.main()
