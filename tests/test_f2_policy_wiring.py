"""F2 policy wiring — M3 N1/N2 authorities called at supervisor
decision points (reuse only, no reimplementation).

Proves through the supervisor (synthetic FakeBackend only):
- start records the per-task approval (user_request_ref is the
  user's explicit model decision); billing unknown stays unknown.
- replays never re-record (history stays length 1).
- requested != approved is a HARD refusal (disposition refused,
  auto_switch False, approval untouched).
- effective-model mismatch / unreported is a HARD refusal that parks
  for the user decision (never a silent continuation).
- unavailable / withdrawn approval parks in waiting_model_selection
  with auto_switch False and never falls back to another model.
- free->free and any Go switch refuse without a fresh user decision;
  an explicit select_model with a fresh ref succeeds.
- per-task MCP/skill allowlist: default-deny, grant->allow,
  skill/task intersection, revoke-then-block, withdrawal-then-block,
  per-task scoping, append-only audit (UPDATE/DELETE blocked).
- the backend permission hook denies capability-named requests
  without a grant (denied approval + backend deny, never parked)
  and leaves plain approval requests untouched.
"""
from __future__ import annotations

import sqlite3
import unittest

from _p4_support import (
    P4TestCase, assert_envelope, outcome_completed, outcome_failed, rid)
from hina_opencode_worker.supervisor import WorkerError


def _job_of(env):
    return env["data"]["job"]["job_id"]


class StartRecordsApproval(P4TestCase):
    def test_start_records_explicit_approval_with_request_ref(self):
        self.backend.steps = [outcome_completed()]
        env = self.call("worker_start", self.start_args(rid()))
        assert_envelope(self, env, "worker_start")
        jid = _job_of(env)
        self.wait_for(jid, ("completed",))
        rec = self.sup._model_policy().approval(jid)
        self.assertIsNotNone(rec)
        self.assertEqual(rec.model, "fake/free")
        self.assertEqual(rec.billing_class, "free")
        self.assertEqual(rec.user_decision_ref, "req/2026/0001")
        self.assertTrue(rec.record_id.startswith("rec_"))
        plan = self.sup.policy_plan(jid, requested_model="fake/free")
        self.assertEqual(plan.record_id, rec.record_id)

    def test_unknown_billing_preserved_in_approval_and_attempt(self):
        self.backend.steps = [outcome_completed()]
        env = self.call("worker_start",
                        self.start_args(rid(), model="fake/unknown"))
        assert_envelope(self, env, "worker_start")
        jid = _job_of(env)
        self.wait_for(jid, ("completed",))
        rec = self.sup._model_policy().approval(jid)
        self.assertEqual(rec.billing_class, "unknown")
        att = self.sup._latest_attempt_read(jid)
        self.assertEqual(att["billing_class"], "unknown")
        self.assertNotEqual(att["billing_class"], "free")

    def test_approval_is_per_task(self):
        self.backend.steps = [outcome_completed()]
        env = self.call("worker_start", self.start_args(rid()))
        jid = _job_of(env)
        self.wait_for(jid, ("completed",))
        with self.assertRaises(WorkerError) as cm:
            self.sup.policy_plan("job_00000000-0000-4000-8000-000000000000")
        self.assertEqual(cm.exception.code, "MODEL_NOT_ALLOWED")
        self.assertEqual(cm.exception.details["reason_code"],
                         "no_approved_model")

    def test_replayed_start_never_rerecords(self):
        self.backend.steps = [outcome_completed()]
        req = rid()
        env = self.call("worker_start", self.start_args(req))
        jid = _job_of(env)
        self.wait_for(jid, ("completed",))
        env2 = self.call("worker_start", self.start_args(req))
        self.assertTrue(env2["receipt"]["replayed"])
        hist = self.sup._model_policy().history(jid)
        self.assertEqual(len(hist), 1)


class HardRefusals(P4TestCase):
    def _approved(self, model="fake/free"):
        self.backend.steps = [outcome_completed()]
        env = self.call("worker_start",
                        self.start_args(rid(), model=model))
        jid = _job_of(env)
        self.wait_for(jid, ("completed",))
        return jid

    def test_requested_differs_from_approved_hard_refused(self):
        jid = self._approved()
        with self.assertRaises(WorkerError) as cm:
            self.sup.policy_plan(jid, requested_model="fake/free2")
        err = cm.exception
        self.assertEqual(err.code, "MODEL_NOT_ALLOWED")
        self.assertEqual(err.details["reason_code"], "unapproved_switch")
        self.assertEqual(err.details["disposition"], "refused")
        self.assertIs(err.details["auto_switch"], False)
        # refusal moved nothing: same approval, one record
        self.assertEqual(self.sup._model_policy().approval(jid).model,
                         "fake/free")
        self.assertEqual(len(self.sup._model_policy().history(jid)), 1)

    def test_free_to_free_and_go_switches_refused_without_decision(self):
        jid = self._approved()
        for other in ("fake/free2", "fake/go"):
            with self.assertRaises(WorkerError) as cm:
                self.sup.policy_plan(jid, requested_model=other)
            self.assertEqual(cm.exception.code, "MODEL_NOT_ALLOWED")
            self.assertIs(cm.exception.details["auto_switch"], False)

    def test_effective_mismatch_and_unreported_hard_refused(self):
        jid = self._approved()
        plan = self.sup.policy_plan(jid)
        for reported in ("fake/go", " fake/free2 ", "", None, "   "):
            with self.assertRaises(WorkerError) as cm:
                self.sup.policy_verify_effective(plan, reported)
            err = cm.exception
            self.assertEqual(err.code, "MODEL_NOT_ALLOWED")
            self.assertEqual(
                err.details["reason_code"], "effective_model_unreported"
                if reported is None or not str(reported).strip()
                else "effective_model_mismatch")
            self.assertIs(err.details["auto_switch"], False)
        self.assertEqual(
            self.sup.policy_verify_effective(plan, "fake/free"),
            "fake/free")

    def test_unavailable_parks_with_no_fallback(self):
        self.backend.unavailable.add("fake/free")
        env = self.call("worker_start", self.start_args(rid()))
        assert_envelope(self, env, "worker_start")
        jid = _job_of(env)
        self.wait_for(jid, ("waiting_model_selection",))
        job = self.sup._job_row(jid)
        self.assertEqual(job["state"], "waiting_model_selection")
        conn = self.sup._read()
        try:
            ev = conn.execute(
                "SELECT reason_code FROM state_events WHERE job_id = ?"
                " AND to_state = 'waiting_model_selection'",
                (jid,)).fetchone()
        finally:
            conn.close()
        self.assertEqual(ev["reason_code"], "model_unavailable")
        att = self.sup._latest_attempt_read(jid)
        self.assertEqual(att["state"], "failed")
        self.assertEqual(att["model"], "fake/free")
        started = {s["model"] for s in self.backend.started}
        self.assertTrue(started <= {"fake/free"}, started)
        # approval intact, still the user's model, one record
        self.assertEqual(self.sup._model_policy().approval(jid).model,
                         "fake/free")
        self.assertEqual(len(self.sup._model_policy().history(jid)), 1)
        self.assertEqual(self.job_state(jid), "waiting_model_selection")

    def test_withdrawal_after_approval_parks_at_dispatch(self):
        self.backend.steps = [outcome_failed()]
        env = self.call("worker_start", self.start_args(rid()))
        jid = _job_of(env)
        self.wait_for(jid, ("failed",))
        # catalog withdraws the approved model after the decision
        self.catalog.add("fake/free", "free", enabled=False)
        att = self.sup._job_row(jid)["active_attempt_id"]
        env = self.call("worker_followup",
                        {"request_id": rid(), "user_request_ref": "r/x",
                         "job_id": jid, "expected_attempt_id": att,
                         "mode": "retry", "message": "again"})
        self.assertEqual(env["error"]["code"], "MODEL_NOT_ALLOWED")
        # retry keeps the model; nothing re-pointed at another model
        started = {s["model"] for s in self.backend.started}
        self.assertTrue(started <= {"fake/free"}, started)

    def test_explicit_select_model_switch_succeeds_with_fresh_ref(self):
        self.backend.unavailable.add("fake/free")
        env = self.call("worker_start", self.start_args(rid()))
        jid = env["data"]["job"]["job_id"]
        self.wait_for(jid, ("waiting_model_selection",))
        att = self.sup._job_row(jid)["active_attempt_id"]
        self.catalog.add("fake/free2", "free",
                         probe_status="live_verified")
        self.backend.unavailable.discard("fake/free")
        self.backend.steps = [outcome_completed()]
        env = self.call("worker_followup",
                        {"request_id": rid(), "user_request_ref": "r/s",
                         "job_id": jid, "expected_attempt_id": att,
                         "mode": "select_model", "model": "fake/free2",
                         "message": "user picked it",
                         "user_decision_ref": "ui/f2-explicit"})
        assert_envelope(self, env, "worker_followup")
        self.wait_for(jid, ("completed", "failed"))
        hist = self.sup._model_policy().history(jid)
        self.assertEqual([r.model for r in hist],
                         ["fake/free", "fake/free2"])
        self.assertEqual(hist[-1].user_decision_ref, "ui/f2-explicit")


class PolicyTablesAppendOnly(P4TestCase):
    def test_model_approvals_reject_update_and_delete(self):
        self.backend.steps = [outcome_completed()]
        env = self.call("worker_start", self.start_args(rid()))
        jid = _job_of(env)
        self.wait_for(jid, ("completed",))
        db = self.sup._policy_dir + "/model_approvals.sqlite"
        conn = sqlite3.connect(db)
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE model_approvals SET model='fake/go'")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM model_approvals")
        finally:
            conn.close()
        self.assertEqual(len(self.sup._model_policy().records()), 1)


class CapabilityWiring(P4TestCase):
    def _grant(self, task, mcps=(), skills=()):
        return self.sup.capability_grant(
            task, mcps=mcps, skills=skills, granted_by="user:owner",
            user_decision_ref="ui/1")

    def test_default_deny_without_grant(self):
        with self.assertRaises(WorkerError) as cm:
            self.sup.capability_check("t1", "mcp", "srv.alpha")
        err = cm.exception
        self.assertEqual(err.code, "FORBIDDEN")
        self.assertEqual(err.details["reason_code"], "no_active_grant")
        self.assertIs(err.details["auto_grant"], False)
        self.assertIs(err.details["requires_user_decision"], True)
        with self.assertRaises(WorkerError) as cm:
            self.sup.capability_check("t1", "skill", "sk.narrow")
        self.assertEqual(cm.exception.code, "FORBIDDEN")

    def test_grant_allow_offlist_refuse_per_task(self):
        reg = self.sup.capability_registry()
        reg.add_mcp("srv.alpha")
        reg.add_mcp("srv.beta")
        g = self._grant("t1", mcps=["srv.alpha"])
        rec = self.sup.capability_check("t1", "mcp", "srv.alpha")
        self.assertEqual(rec.event, "allow")
        self.assertEqual(rec.grant_id, g.grant_id)
        with self.assertRaises(WorkerError) as cm:
            self.sup.capability_check("t1", "mcp", "srv.beta")
        self.assertEqual(cm.exception.details["reason_code"],
                         "mcp_not_allowed")
        # per-task: another task is still default-deny
        with self.assertRaises(WorkerError) as cm:
            self.sup.capability_check("t2", "mcp", "srv.alpha")
        self.assertEqual(cm.exception.details["reason_code"],
                         "no_active_grant")

    def test_skill_task_intersection(self):
        reg = self.sup.capability_registry()
        reg.add_mcp("srv.alpha")
        reg.add_mcp("srv.beta")
        reg.add_skill("sk.narrow", needs=("srv.alpha",))
        self._grant("t1", mcps=["srv.alpha", "srv.beta"],
                    skills=["sk.narrow"])
        self.sup.capability_check("t1", "mcp", "srv.alpha",
                                  via="sk.narrow")
        self.sup.capability_check("t1", "mcp", "srv.beta")
        with self.assertRaises(WorkerError) as cm:
            self.sup.capability_check("t1", "mcp", "srv.beta",
                                      via="sk.narrow")
        self.assertEqual(cm.exception.details["reason_code"],
                         "skill_out_of_scope")

    def test_revoke_then_block(self):
        reg = self.sup.capability_registry()
        reg.add_mcp("srv.alpha")
        reg.add_skill("sk.narrow", needs=("srv.alpha",))
        self._grant("t1", mcps=["srv.alpha"], skills=["sk.narrow"])
        self.sup.capability_check("t1", "mcp", "srv.alpha")
        self._grant("t1")  # revocation is itself a user decision
        with self.assertRaises(WorkerError) as cm:
            self.sup.capability_check("t1", "mcp", "srv.alpha")
        self.assertEqual(cm.exception.details["reason_code"],
                         "mcp_not_allowed")
        with self.assertRaises(WorkerError):
            self.sup.capability_check("t1", "skill", "sk.narrow")

    def test_withdrawal_then_block(self):
        reg = self.sup.capability_registry()
        reg.add_mcp("srv.alpha")
        self._grant("t1", mcps=["srv.alpha"])
        self.sup.capability_check("t1", "mcp", "srv.alpha")
        reg.set_enabled("mcp", "srv.alpha", False)
        with self.assertRaises(WorkerError) as cm:
            self.sup.capability_check("t1", "mcp", "srv.alpha")
        self.assertEqual(cm.exception.details["reason_code"],
                         "registry_withdrawn")

    def test_audit_append_only_with_all_outcomes(self):
        reg = self.sup.capability_registry()
        reg.add_mcp("srv.alpha")
        g = self._grant("t1", mcps=["srv.alpha"])
        self.sup.capability_check("t1", "mcp", "srv.alpha")
        with self.assertRaises(WorkerError):
            self.sup.capability_check("t1", "mcp", "srv.beta")
        audit = self.sup._cap_policy().audit("t1")
        self.assertEqual([d.event for d in audit],
                         ["grant", "allow", "deny"])
        self.assertEqual(audit[0].grant_id, g.grant_id)
        db = self.sup._policy_dir + "/capability_audit.sqlite"
        conn = sqlite3.connect(db)
        try:
            for stmt in ("UPDATE capability_audit SET reason_code='x'",
                         "DELETE FROM capability_audit",
                         "UPDATE capability_grants SET mcps='[]'",
                         "DELETE FROM capability_grants"):
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute(stmt)
        finally:
            conn.close()


class PermissionHookGate(P4TestCase):
    def _perm(self, **over):
        req = {"id": "perm_f2", "sessionID": "ses_fake0001",
               "action": "mcp-call", "resources": ["x"], "save": []}
        req.update(over)
        return req

    def test_capability_named_request_denied_without_grant(self):
        self.sup.capability_registry().add_mcp("srv.alpha")
        self.backend.steps = [
            ("permission", self._perm(mcp_servers=["srv.alpha"])),
            outcome_completed()]
        env = self.call("worker_start", self.start_args(rid()))
        jid = _job_of(env)
        self.wait_for(jid, ("completed",))
        conn = self.sup._read()
        try:
            rows = conn.execute(
                "SELECT status FROM approvals WHERE job_id = ?",
                (jid,)).fetchall()
            evs = conn.execute(
                "SELECT to_state FROM state_events WHERE job_id = ?",
                (jid,)).fetchall()
        finally:
            conn.close()
        # the refused permission never became an approval request —
        # the refusal lives in the capability audit, not the §7 ledger
        self.assertEqual(rows, [])
        self.assertNotIn("waiting_approval",
                         [e["to_state"] for e in evs])
        self.assertTrue(
            any(d == "deny" for _, _, d in self.backend.reply_log),
            self.backend.reply_log)
        audit = self.sup._cap_policy().audit(jid)
        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0].event, "deny")
        self.assertEqual(audit[0].reason_code, "no_active_grant")

    def test_denial_never_decides_later_permissions(self):
        # deny first, then a plain permission on the SAME attempt must
        # still park and wait — the refusal must not make
        # _await_approval report 'decided' for the later request.
        self.sup.capability_registry().add_mcp("srv.alpha")
        self.backend.steps = [
            ("permission", self._perm(id="perm_1",
                                      mcp_servers=["srv.alpha"])),
            ("permission", self._perm(id="perm_2")),
            outcome_completed()]
        env = self.call("worker_start", self.start_args(rid()))
        jid = _job_of(env)
        self.wait_for(jid, ("waiting_approval",))
        conn = self.sup._read()
        try:
            rows = conn.execute(
                "SELECT backend_request_id, status FROM approvals"
                " WHERE job_id = ?", (jid,)).fetchall()
        finally:
            conn.close()
        self.assertEqual(
            [(r["backend_request_id"], r["status"]) for r in rows],
            [("perm_2", "pending")])
        audit = self.sup._cap_policy().audit(jid)
        self.assertEqual(
            [(d.event, d.reason_code) for d in audit],
            [("deny", "no_active_grant")])
        self.finish(jid)

    def test_plain_requests_keep_existing_approval_path(self):
        self.backend.steps = [
            ("permission", self._perm()),
            outcome_completed()]
        env = self.call("worker_start", self.start_args(rid()))
        jid = _job_of(env)
        self.wait_for(jid, ("waiting_approval",))
        conn = self.sup._read()
        try:
            rows = conn.execute(
                "SELECT status FROM approvals WHERE job_id = ?",
                (jid,)).fetchall()
        finally:
            conn.close()
        self.assertEqual([r["status"] for r in rows], ["pending"])
        self.assertEqual(self.sup._cap_policy().audit(jid), ())
        self.finish(jid)

    def test_granted_request_passes_permission_hook(self):
        self.sup.capability_registry().add_mcp("srv.alpha")
        self.backend.steps = ([None] * 20 + [
            ("permission", self._perm(mcp_servers=["srv.alpha"])),
            outcome_completed()])
        env = self.call("worker_start", self.start_args(rid()))
        jid = _job_of(env)
        self.sup.capability_grant(
            jid, mcps=["srv.alpha"], granted_by="user:owner",
            user_decision_ref="ui/f2-grant")
        self.wait_for(jid, ("waiting_approval",))
        conn = self.sup._read()
        try:
            rows = conn.execute(
                "SELECT status FROM approvals WHERE job_id = ?",
                (jid,)).fetchall()
        finally:
            conn.close()
        self.assertEqual([r["status"] for r in rows], ["pending"])
        audit = self.sup._cap_policy().audit(jid)
        self.assertEqual([d.event for d in audit], ["grant", "allow"])
        self.finish(jid)


if __name__ == "__main__":
    unittest.main()
