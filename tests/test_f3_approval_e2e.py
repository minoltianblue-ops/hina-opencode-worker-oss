"""F3 — user-approval E2E, synthetic only (FakeBackend, temp dirs).

Proves the waiting_approval -> worker_approve round trip at the
supervisor boundary:
  - per-task approval scope display (approval/attempt IDs, action, scope
    summary + sha, challenge, expiry, channel status),
  - worker_approve binds request/attempt IDs exactly (cross-attempt and
    cross-job reuse refused),
  - expiry blocks reuse (and hides the approval from display),
  - wrong-challenge / fixture CODE / unverified channel rejected,
  - deny is a safe stop (backend got 'reject', run halted, rows and
    workspace preserved, no auto-escalation),
  - an unapproved permission is never auto-granted (fail-closed),
  - a decided approval is never reused (durable replay protection),
  - a validation failure is never replayed as a recorded decision.

No live stack: FakeBackend only, temp git repos, no ChatGPT, no model
changes, no tunnels/guards/launchctl.
"""
from __future__ import annotations

import re
import unittest

from _p4_support import (
    P4TestCase, assert_envelope, outcome_completed, rid)

from hina_opencode_worker import supervisor as sup_mod
from hina_opencode_worker.events import scope_sha256

PERM = {"id": "perm_f3", "sessionID": "ses_fake0001", "action": "shell",
        "resources": ["rm -rf /tmp/f3-synthetic"], "save": []}

CHAL_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
# A planted "fixture CODE" shaped like something a careless operator
# might paste as approval evidence: valid charset/length, wrong HMAC.
FIXTURE_CODE = "CODE" * 11  # 44 chars, matches the challenge charset


def start_waiting(tc: P4TestCase):
    tc.backend.steps = [("permission", PERM), outcome_completed()]
    env = tc.call("worker_start", tc.start_args(rid()))
    assert "data" in env, f"start failed: {env}"
    jid = env["data"]["job"]["job_id"]
    tc.wait_for(jid, ("waiting_approval",))
    st = tc.call("worker_status", {"job_id": jid})
    job = st["data"]["jobs"][0]
    assert job["pending_approvals"], "pending approval must surface"
    return jid, job


def approve_args(job, pa, *, decision="approve", challenge=None,
                 request_id=None):
    return {"request_id": request_id or rid(), "job_id": job["job_id"],
            "attempt_id": job["active_attempt_id"],
            "approval_id": pa["approval_id"],
            "challenge": pa["challenge"] if challenge is None else challenge,
            "decision": decision, "user_decision_ref": "ui/f3"}


class F3ScopeDisplay(P4TestCase):
    approval_channel_verified = True

    def test_pending_approval_shows_exact_scope_and_ids(self):
        jid, job = start_waiting(self)
        pa = job["pending_approvals"][0]
        self.assertEqual(pa["attempt_id"], job["active_attempt_id"])
        self.assertEqual(pa["action"], "shell")
        self.assertIn("rm -rf /tmp/f3-synthetic", pa["scope_summary"])
        self.assertEqual(pa["scope_sha256"], scope_sha256(PERM))
        self.assertTrue(CHAL_RE.match(pa["challenge"] or ""),
                        f"challenge must be 43-char base64url: {pa['challenge']!r}")
        self.assertEqual(pa.get("channel_status"), "verified")
        # The displayed challenge is the exact HMAC the approver must
        # echo: approving with it succeeds.
        ok = self.call("worker_approve", approve_args(job, pa))
        assert_envelope(self, ok, "worker_approve")
        self.assertTrue(ok["data"]["decision_recorded"])
        self.assertEqual(ok["data"]["approval_id"], pa["approval_id"])
        self.wait_for(jid, ("completed",))
        self.finish(jid)


class F3AttemptBinding(P4TestCase):
    approval_channel_verified = True

    def test_wrong_attempt_id_is_stale(self):
        _jid, job = start_waiting(self)
        pa = job["pending_approvals"][0]
        bad = dict(approve_args(job, pa), attempt_id="att_" +
                   "0" * 8 + "-0000-4000-8000-" + "0" * 12)
        env = self.call("worker_approve", bad)
        self.assertEqual(env["error"]["code"], "STALE_ATTEMPT")
        # The approval is still pending and unanswered: fail-closed.
        self.assertEqual(self.backend.reply_log, [])
        st = self.call("worker_status", {"job_id": job["job_id"]})
        self.assertTrue(st["data"]["jobs"][0]["pending_approvals"])
        self.finish(job["job_id"])

    def test_unknown_approval_id_is_not_found(self):
        _jid, job = start_waiting(self)
        pa = job["pending_approvals"][0]
        bad = dict(approve_args(job, pa),
                   approval_id="apr_" + "1" * 8 + "-1111-4111-8111-" + "1" * 12)
        env = self.call("worker_approve", bad)
        self.assertEqual(env["error"]["code"], "NOT_FOUND")
        self.assertEqual(self.backend.reply_log, [])
        self.finish(job["job_id"])

    def test_cross_job_reuse_is_not_found(self):
        jid_a, job_a = start_waiting(self)
        approval_a = job_a["pending_approvals"][0]["approval_id"]
        challenge_a = job_a["pending_approvals"][0]["challenge"]
        self.finish(jid_a)
        jid_b, job_b = start_waiting(self)
        # Approval row of job A presented against job B must not bind.
        env = self.call("worker_approve",
                        {"request_id": rid(), "job_id": jid_b,
                         "attempt_id": job_b["active_attempt_id"],
                         "approval_id": approval_a,
                         "challenge": challenge_a,
                         "decision": "approve",
                         "user_decision_ref": "ui/f3-xjob"})
        self.assertEqual(env["error"]["code"], "NOT_FOUND")
        self.assertEqual(self.backend.reply_log, [])
        self.finish(jid_b)


class F3Expiry(P4TestCase):
    approval_channel_verified = True

    def test_expired_challenge_blocks_reuse_and_hides_display(self):
        jid, job = start_waiting(self)
        pa = job["pending_approvals"][0]
        self.clock.advance(sup_mod.APPROVAL_TTL_S + 2)
        exp = self.call("worker_approve", approve_args(job, pa))
        self.assertEqual(exp["error"]["code"], "APPROVAL_EXPIRED")
        self.assertEqual(self.backend.reply_log, [],
                         "expired approval must never reach the backend")
        # Expired approvals leave the pending display ...
        st = self.call("worker_status", {"job_id": jid})
        self.assertEqual(st["data"]["jobs"][0]["pending_approvals"], [])
        # ... and the runner parks fail-closed instead of proceeding.
        self.wait_for(jid, ("needs_attention",))
        reason = self.sup._job_row(jid)["attention_reason"] or ""
        self.assertIn("APPROVAL_EXPIRED", reason)
        # A second attempt with the same (now-stale) challenge still
        # fails — expiry is durable, not a one-shot race.
        again = self.call("worker_approve",
                          dict(approve_args(job, pa), request_id=rid()))
        self.assertEqual(again["error"]["code"], "APPROVAL_EXPIRED")
        self.finish(jid)


class F3ChallengeAndChannel(P4TestCase):
    approval_channel_verified = True

    def test_wrong_challenge_and_fixture_code_rejected(self):
        _jid, job = start_waiting(self)
        pa = job["pending_approvals"][0]
        bad = self.call("worker_approve",
                        approve_args(job, pa, challenge="B" * 43))
        self.assertEqual(bad["error"]["code"], "APPROVAL_INVALID")
        planted = self.call("worker_approve",
                            approve_args(job, pa, challenge=FIXTURE_CODE))
        self.assertEqual(planted["error"]["code"], "APPROVAL_INVALID",
                         "a fixture CODE is not approval evidence")
        self.assertEqual(self.backend.reply_log, [])
        # Neither failure poisoned the real challenge: it still works.
        ok = self.call("worker_approve", approve_args(job, pa))
        self.assertIn("data", ok, f"real challenge must still pass: {ok}")
        self.wait_for(job["job_id"], ("completed",))
        self.finish(job["job_id"])

    def test_failed_validation_never_replays_as_success(self):
        _jid, job = start_waiting(self)
        pa = job["pending_approvals"][0]
        request_id = rid()
        bad = self.call("worker_approve",
                        approve_args(job, pa, challenge="C" * 43,
                                     request_id=request_id))
        self.assertEqual(bad["error"]["code"], "APPROVAL_INVALID")
        # Retrying the IDENTICAL failed payload must re-validate (and
        # fail again) — never come back as a recorded decision.
        twin = self.call("worker_approve",
                         approve_args(job, pa, challenge="C" * 43,
                                      request_id=request_id))
        self.assertIn("error", twin)
        self.assertEqual(twin["error"]["code"], "APPROVAL_INVALID")
        self.assertNotIn("data", twin)
        self.assertEqual(self.backend.reply_log, [])
        self.finish(job["job_id"])


class F3UnverifiedChannelFailClosed(P4TestCase):
    # approval_channel_verified = False (harness default)

    def test_unverified_channel_hides_challenge_and_blocks(self):
        jid, job = start_waiting(self)
        pa = job["pending_approvals"][0]
        self.assertIsNone(pa["challenge"],
                          "unverified channel must hide the challenge")
        self.assertEqual(pa.get("channel_status"), "unavailable")
        env = self.call("worker_approve",
                        approve_args(job, pa, challenge="A" * 43))
        self.assertEqual(env["error"]["code"],
                         "APPROVAL_CHANNEL_UNAVAILABLE")
        # Fail-closed: no backend reply, permission still pending, job
        # still waiting — nothing was auto-granted.
        self.assertEqual(self.backend.reply_log, [])
        self.assertEqual(self.job_state(jid), "waiting_approval")
        self.assertTrue(self.backend.pending,
                        "backend permission must stay pending")
        self.finish(jid)

    def test_unapproved_permission_never_auto_granted(self):
        jid, job = start_waiting(self)
        for _ in range(10):
            self.assertEqual(self.job_state(jid), "waiting_approval")
            self.clock.advance(0.05)
        self.assertEqual(self.backend.reply_log, [],
                         "no approval call, no backend reply, ever")
        self.assertTrue(self.backend.pending)
        self.finish(jid)


class F3DenySafeStop(P4TestCase):
    approval_channel_verified = True

    def test_deny_halts_run_and_preserves_state(self):
        jid, job = start_waiting(self)
        pa = job["pending_approvals"][0]
        attempt_id = job["active_attempt_id"]
        started_runs = len(self.backend.started)
        deny = self.call("worker_approve",
                         approve_args(job, pa, decision="deny"))
        assert_envelope(self, deny, "worker_approve")
        self.assertTrue(deny["data"]["decision_recorded"])
        # The backend received exactly one reply, and it was 'reject'.
        self.assertEqual(self.backend.reply_log,
                         [(self.backend.started[0]["session_id"],
                           PERM["id"], "reject")])
        self.assertFalse(self.backend.pending,
                         "rejected permission must leave no pending row")
        # Safe stop: the run halts through the cancel path ...
        self.wait_for(jid, ("cancelled", "needs_attention"))
        # ... with no re-dispatch and no auto-escalation ...
        self.assertEqual(len(self.backend.started), started_runs)
        # ... and the record is preserved: denial audit + rows intact.
        conn = self.sup._read()
        try:
            db_row = conn.execute(
                "SELECT status, user_decision_ref, decided_at,"
                " decision_origin FROM approvals WHERE approval_id = ?",
                (pa["approval_id"],)).fetchone()
            att = conn.execute(
                "SELECT state FROM attempts WHERE attempt_id = ?",
                (attempt_id,)).fetchone()
            n_attempts = conn.execute(
                "SELECT COUNT(*) FROM attempts WHERE job_id = ?",
                (jid,)).fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(db_row["status"], "denied")
        self.assertEqual(db_row["user_decision_ref"], "ui/f3")
        self.assertEqual(db_row["decision_origin"], "mcp")
        self.assertIsNotNone(db_row["decided_at"])
        self.assertIsNotNone(att)
        self.assertEqual(n_attempts, 1)
        # No result was fabricated for a denied run.
        env = self.call("worker_result", {"job_id": jid})
        self.assertEqual(env["error"]["code"], "RESULT_NOT_READY")
        self.finish(jid)


class F3DecidedNeverReused(P4TestCase):
    approval_channel_verified = True

    def test_approved_approval_rejects_second_decision(self):
        jid, job = start_waiting(self)
        pa = job["pending_approvals"][0]
        request_id = rid()
        ok = self.call("worker_approve",
                       approve_args(job, pa, request_id=request_id))
        self.assertIn("data", ok)
        replies = len(self.backend.reply_log)
        # Same request_id replays the recorded decision (no re-execute).
        replay = self.call("worker_approve",
                           approve_args(job, pa, request_id=request_id))
        self.assertTrue(replay.get("receipt", {}).get("replayed"),
                        f"identical retry must replay: {replay}")
        self.assertEqual(len(self.backend.reply_log), replies)
        # A NEW request_id against the decided approval is refused —
        # durable replay protection, even across the DB row.
        second = self.call("worker_approve",
                           dict(approve_args(job, pa), decision="deny"))
        self.assertEqual(second["error"]["code"], "APPROVAL_INVALID")
        self.assertEqual(len(self.backend.reply_log), replies,
                         "refused reuse must not touch the backend")
        self.wait_for(jid, ("completed",))
        self.finish(jid)


if __name__ == "__main__":
    unittest.main()
