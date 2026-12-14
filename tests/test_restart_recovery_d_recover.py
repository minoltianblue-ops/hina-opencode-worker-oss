"""D-RECOVER: stale dispatch journals must not block supervisor startup."""
import sqlite3

from _p4_support import rid
from _ur_support import PRINCIPAL, URTestCase


class RestartRecovery(URTestCase):
    def setUp(self):
        super().setUp()
        self.sup, _ = self.make_sup()
        self.store = self.sup.store

    def seed(self, state, phase, attempt_state=None):
        """Simulate committed rows left by an earlier supervisor."""
        request_id = rid()
        receipt, _ = self.sup.journal.intake(
            PRINCIPAL, request_id, "worker_start", self.start_args(request_id))
        job, attempt = receipt["job_id"], receipt["attempt_id"]
        with self.store.tx() as conn:
            conn.execute("UPDATE jobs SET state=?, attention_reason=? WHERE job_id=?",
                         (state, "expired" if state == "needs_attention" else None, job))
            conn.execute("UPDATE attempts SET state=? WHERE attempt_id=?",
                         (attempt_state or state, attempt))
            conn.execute("UPDATE requests SET phase=? WHERE job_id=?", (phase, job))
        return job, attempt, request_id

    def extra_request(self, job, attempt, phase, tool="worker_followup"):
        request_id = rid()
        # Sort after the start even when both rows were created in the same second.
        later = "9999-01-01T00:00:00Z"
        with self.store.tx() as conn:
            self.store.insert_request(
                conn, principal_id=PRINCIPAL, request_id=request_id, tool=tool,
                payload_sha256="0" * 64, normalized_json="{}", job_id=job,
                attempt_id=attempt, phase=phase, receipt=None,
                created_at=later, updated_at=later)
        return request_id

    def phase(self, request_id):
        return self.store.get_request(PRINCIPAL, request_id)["phase"]

    def restart(self, job, expected):
        self.sup.close()
        self.sup, backend = self.make_sup()
        self.store = self.sup.store
        status = self.sup.handle("worker_status", {"job_id": job}, principal=PRINCIPAL)
        self.assertEqual(status["data"]["jobs"][0]["state"], expected)
        self.assertEqual(backend.started, [])
        self.assertEqual(self.store.reconcile_after_restart(), [])

    def test_cancelled_with_acknowledged_start_and_accepted_cancel(self):
        job, attempt, start = self.seed("cancelled", "acknowledged")
        cancel = self.extra_request(job, attempt, "accepted", "worker_cancel")
        before = self.store.get_job(job)
        self.assertEqual(self.store.reconcile_after_restart(), [])
        self.assertEqual(self.store.get_job(job), before)
        self.assertEqual(self.sup._attempt_state(attempt), "cancelled")
        self.assertEqual(self.phase(start), "completed")
        self.assertEqual(self.phase(cancel), "accepted")
        self.assertEqual(self.store.reconcile_after_restart(), [])

        # Exercise startup itself against the original stale phase.
        self.store.conn.execute("UPDATE requests SET phase='acknowledged' WHERE request_id=?",
                                (start,))
        self.restart(job, "cancelled")
        self.assertEqual(self.phase(start), "completed")
        self.assertEqual(self.sup._attempt_state(attempt), "cancelled")

    def test_terminal_jobs_only_settle_requests(self):
        now = "2030-01-01T00:00:00Z"
        for state in ("completed", "cancelled", "failed"):
            for phase in ("prepared", "sending", "acknowledged"):
                with self.subTest(state=state, phase=phase):
                    job, attempt, start = self.seed(state, phase)
                    before = self.store.get_job(job)
                    self.assertEqual(self.store.reconcile_after_restart(now), [])
                    self.assertEqual(self.store.get_job(job), before)
                    self.assertEqual(self.sup._attempt_state(attempt), state)
                    expected = "failed" if state == "failed" else "completed"
                    self.assertEqual(self.phase(start), expected)
                    self.assertEqual(self.store.get_request(PRINCIPAL, start)["updated_at"], now)
                    self.assertEqual(self.store.reconcile_after_restart(), [])

    def test_already_parked_preserves_reason_version_and_terminal_attempts(self):
        for state in ("running", "needs_attention", "completed", "cancelled", "failed"):
            for phase in ("prepared", "sending", "acknowledged"):
                with self.subTest(attempt=state, phase=phase):
                    job, attempt, start = self.seed("needs_attention", phase, state)
                    before = self.store.get_job(job)
                    plans = [] if phase == "prepared" else [(start, "needs_attention")]
                    self.assertEqual(self.store.reconcile_after_restart(), plans)
                    self.assertEqual(self.store.get_job(job), before)
                    self.assertEqual(self.phase(start), "ambiguous")
                    expected = "needs_attention" if plans and state == "running" else state
                    self.assertEqual(self.sup._attempt_state(attempt), expected)
                    self.assertEqual(self.store.reconcile_after_restart(), [])

    def test_multiple_requests_park_once_in_either_order(self):
        for first, second in (("acknowledged", "acknowledged"),
                              ("acknowledged", "prepared"), ("prepared", "sending")):
            with self.subTest(first=first, second=second):
                job, attempt, start = self.seed("running", first)
                other = self.extra_request(job, attempt, second)
                version = self.store.get_job(job)["version"]
                plans = [(req, "needs_attention") for req, phase in
                         ((start, first), (other, second)) if phase != "prepared"]
                self.assertEqual(self.store.reconcile_after_restart(), plans)
                self.assertEqual(self.store.get_job(job)["version"], version + 1)
                self.assertEqual(self.store.get_job(job)["state"], "needs_attention")
                self.assertEqual(self.phase(start), "ambiguous")
                self.assertEqual(self.phase(other), "ambiguous")
                self.assertEqual(self.store.reconcile_after_restart(), [])

    def test_active_crash_windows(self):
        for state in ("accepted", "starting", "running", "waiting_approval"):
            for phase in ("sending", "acknowledged"):
                with self.subTest(state=state, phase=phase):
                    job, attempt, start = self.seed(state, phase)
                    self.assertEqual(self.store.reconcile_after_restart(),
                                     [(start, "needs_attention")])
                    self.assertEqual(self.phase(start), "ambiguous")
                    self.assertEqual(self.store.get_job(job)["state"], "needs_attention")
                    self.assertEqual(self.sup._attempt_state(attempt), "needs_attention")
                    self.assertEqual(self.store.reconcile_after_restart(), [])
        _, _, start = self.seed("accepted", "prepared")
        self.assertEqual(self.store.reconcile_after_restart(), [(start, "resume")])
        self.assertEqual(self.phase(start), "prepared")

    def test_attention_parks_dispatch_before_restart(self):
        job, attempt, start = self.seed("waiting_approval", "acknowledged")
        unbound = self.extra_request(job, None, "sending")
        self.sup._needs_attention(job, self.sup._job_version(job), "expired", attempt)
        self.assertEqual(self.phase(start), "ambiguous")
        self.assertEqual(self.phase(unbound), "ambiguous")
        self.restart(job, "needs_attention")
        self.assertEqual(self.store.get_job(job)["attention_reason"], "expired")

    def test_attention_and_request_update_roll_back_together(self):
        job, attempt, start = self.seed("waiting_approval", "acknowledged")
        self.store.conn.execute(
            "CREATE TEMP TRIGGER reject_parking BEFORE UPDATE OF phase ON requests "
            "BEGIN SELECT RAISE(ABORT, 'parking failed'); END")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "parking failed"):
            self.sup._needs_attention(job, self.sup._job_version(job), "expired", attempt)
        self.assertEqual(self.store.get_job(job)["state"], "waiting_approval")
        self.assertEqual(self.sup._attempt_state(attempt), "waiting_approval")
        self.assertEqual(self.phase(start), "acknowledged")

    def test_cas_scopes_requests_to_job_and_optional_attempt(self):
        job, attempt, start = self.seed("running", "acknowledged")
        _, _, unrelated = self.seed("running", "sending")
        with self.store.tx() as conn:
            self.store.insert_attempt(
                conn, attempt_id="att_other", job_id=job, ordinal=2, executor_id="local",
                model="fake/free", billing_class="free", state="failed",
                contract_revision="0.3", binary_sha256="0" * 64)
        other = self.extra_request(job, "att_other", "sending")
        self.sup._needs_attention(job, self.sup._job_version(job), "expired", attempt)
        self.assertEqual(self.phase(start), "ambiguous")
        self.assertEqual(self.phase(other), "sending")
        self.sup._cas(job, self.sup._job_version(job), "cancelled", "confirmed",
                      reconcile_proof="no backend session")
        self.assertEqual(self.phase(start), "ambiguous")
        self.assertEqual(self.phase(other), "completed")
        self.assertEqual(self.phase(unrelated), "sending")

    def test_cancel_parked_job_completes_both_requests_before_restart(self):
        job, attempt, start = self.seed("needs_attention", "acknowledged")
        cancel = rid()
        result = self.sup.handle("worker_cancel", {
            "job_id": job, "expected_attempt_id": attempt, "request_id": cancel,
        }, principal=PRINCIPAL)
        self.assertEqual(result["data"]["job"]["state"], "cancelled")
        self.assertEqual(self.sup._attempt_state(attempt), "cancelled")
        self.assertEqual(self.phase(cancel), "completed")
        self.assertEqual(self.phase(start), "completed")
        self.restart(job, "cancelled")
