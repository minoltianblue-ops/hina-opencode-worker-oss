"""Committed worker_result snapshots across followups and legacy revisions."""
import base64
import hashlib
import json
from unittest.mock import patch

from _p4_support import (
    P4TestCase, assert_envelope, outcome_completed, outcome_failed, rid,
)
from hina_opencode_worker import automatic_policy
from hina_opencode_worker.artifacts import ArtifactError


def completed(answer):
    outcome = outcome_completed()
    outcome.answer_text = answer
    return outcome


class FollowupResultRevision(P4TestCase):
    def _settle(self, response, state):
        self.assertNotIn("error", response)
        self.job_id = response["data"]["job"]["job_id"]
        # A terminal state can precede lease release and runner removal.
        runner = self.sup._runners.get(self.job_id)
        if runner is not None:
            runner.join(timeout=10)
            self.assertFalse(runner.is_alive())
        job = self.sup._job_row(self.job_id)
        self.assertEqual(job["state"], state, dict(job))
        return job

    def _start(self, outcome, state="completed", **options):
        self.backend.steps = [outcome]
        response = self.call("worker_start", self.start_args(**options))
        return self._settle(response, state)

    def _follow(self, outcome, state="completed", mode="continue"):
        self.backend.steps = [outcome]
        job = self.sup._job_row(self.job_id)
        args = {"request_id": rid(), "job_id": self.job_id,
                "expected_attempt_id": job["active_attempt_id"],
                "user_request_ref": "synthetic-followup", "mode": mode,
                "message": "next turn"}
        return self._settle(self.call("worker_followup", args), state)

    def _result(self, section, revision=None, *, error=None, **options):
        env = self.call("worker_result", {"job_id": self.job_id,
                                          "section": section, **options})
        assert_envelope(self, env, "worker_result")
        if error:
            self.assertEqual(env["error"]["code"], error)
            return
        self.assertNotIn("error", env)
        data = env["data"]
        self.assertEqual(data["result_revision"], revision)
        self.assertEqual(data["job"]["result_revision"], revision)
        return data

    def _snapshot(self, revision):
        return {section: self._result(section, revision)["items"]
                for section in ("summary", "changes", "artifacts")}

    def _exports(self, attempt_id, revision):
        rows = self.sup.store.conn.execute(
            "SELECT relative_path, artifact_id FROM artifacts WHERE attempt_id = ?"
            " AND result_revision = ? AND visibility = 'export'",
            (attempt_id, revision))
        return dict(rows)

    def _assert_snapshot(self, job, revision, answer):
        snapshot = self._snapshot(revision)
        summary = snapshot["summary"][0]["text"]
        self.assertTrue(summary.endswith("\nanswer:\n" + answer), summary)
        exports = self._exports(job["active_attempt_id"], revision)
        self.assertEqual([item["artifact_id"] for item in snapshot["artifacts"]],
                         sorted(exports.values()))
        summary_id = exports["export/summary/summary.txt"]
        chunk = self._result("content", revision, artifact_id=summary_id)["items"][0]
        self.assertEqual(base64.b64decode(chunk["data_base64"]), summary.encode())
        return snapshot["changes"], exports

    def test_continue_increments_revision_and_replaces_exports(self):
        first = self._start(completed("first"), profile="develop")
        changes, old = self._assert_snapshot(first, 1, "first")
        self.assertIn("README.md", {item["path"] for item in changes})
        second = self._follow(completed("second"))
        changes, new = self._assert_snapshot(second, 2, "second")
        self.assertEqual(changes, [])
        self.assertTrue(set(old.values()).isdisjoint(new.values()))
        self._result("content", artifact_id=old["export/summary/summary.txt"],
                     error="NOT_FOUND")
        third = self._follow(completed("third"))
        self._assert_snapshot(third, 3, "third")

    def _proposal_turns(self, second_revision):
        self.config.automatic_policy = automatic_policy.REVISION
        self.backend.start_proposal = self.backend.start
        before = None
        turns = (("create", 42, 1), ("replace", 99, second_revision))
        for op, value, revision in turns:
            content = f"value = {value}\n"
            answer = f"{op.title()} hello.py with value = {value}"
            outcome = completed(json.dumps({
                "policy": automatic_policy.REVISION, "summary": answer,
                "edits": [{"op": op, "path": "hello.py", "content": content,
                           "before_sha256": before}],
            }))
            if op == "create":
                job = self._start(outcome, profile="develop")
            else:
                job = self._follow(outcome)
            changes, exports = self._assert_snapshot(job, revision, answer)
            change, = [c for c in changes if c["path"] == "hello.py"]
            after = hashlib.sha256(content.encode()).hexdigest()
            self.assertEqual(change["before_sha256"], before)
            self.assertEqual(change["after_sha256"], after)
            if op == "create":
                first_id = exports["export/summary/summary.txt"]
            before = after
        self._result("content", artifact_id=first_id, error="NOT_FOUND")

    def test_bounded_proposal_create_then_replace(self):
        self._proposal_turns(second_revision=2)

    def test_legacy_duplicate_revision_uses_newest_summary_attempt(self):
        with patch.object(self.sup, "_next_result_revision", return_value=1):
            self._proposal_turns(second_revision=1)

    def test_artifact_cursor_expires_on_new_revision(self):
        self._start(completed("first"))
        page = self._result("artifacts", 1, limit=1)
        self.assertTrue(page["next_cursor"])
        self._follow(completed("second"))
        self._result("summary", 2)
        self._result("artifacts", limit=1, cursor=page["next_cursor"],
                     error="STALE_RESULT")

    def _interrupt_after_stdout(self, revision):
        with patch.object(self.sup, "_export_text",
                          side_effect=ArtifactError("ARTIFACT_IO", "disk full")):
            job = self._follow(completed("interrupted"), state="needs_attention")
        self.assertTrue(job["attention_reason"].startswith("EVIDENCE_INCOMPLETE"))
        self.assertEqual(job["result_revision"], 1)
        partial = self._exports(job["active_attempt_id"], revision)
        self.assertEqual(set(partial), {"export/content/stdout.raw"})
        self._result("content", artifact_id=partial["export/content/stdout.raw"],
                     error="NOT_FOUND")
        return job

    def test_partial_write_preserves_verification_and_reserves_revision(self):
        with patch.object(self.sup, "_run_checks",
                          return_value=[{"verdict": "failed"}]):
            self._start(completed("first"))
        original = self._snapshot(1)
        job = self._interrupt_after_stdout(2)
        self.assertEqual(job["verification_status"], "failed")
        self.assertEqual(self._snapshot(1), original)
        self.assertEqual(self.sup._next_result_revision(self.job_id), 3)
        # Without any summary at revision 2, the only export is stdout.
        self.assertEqual(self.sup._result_attempt_id(
            self.sup.store.conn, self.job_id, 2), job["active_attempt_id"])

    def test_revision_is_invisible_until_completion_commits(self):
        self._start(completed("first"))
        transition = self.sup.store._transition_job_conn
        observed = []

        def observe(conn, job_id, version, state, reason, **kwargs):
            if state == "completed":
                reader = self.sup._job_row(job_id)
                observed.append((reader["state"], reader["result_revision"],
                                 reader["verification_status"]))
            return transition(conn, job_id, version, state, reason, **kwargs)

        failed = [{"verdict": "failed"}]
        with patch.object(self.sup.store, "_transition_job_conn", observe), \
                patch.object(self.sup, "_run_checks", return_value=failed):
            job = self._follow(completed("second"))
        self.assertEqual(observed, [("collecting", 1, "passed")])
        self.assertEqual((job["result_revision"], job["verification_status"]),
                         (2, "failed"))

    def test_legacy_stdout_only_does_not_supersede_summary(self):
        self._start(completed("first"))
        original = self._snapshot(1)
        with patch.object(self.sup, "_next_result_revision", return_value=1):
            self._interrupt_after_stdout(1)
        self.assertEqual(self._snapshot(1), original)

    def test_failed_followup_preserves_committed_snapshot(self):
        self._start(completed("first"))
        original = self._snapshot(1)
        self._follow(outcome_failed(), state="failed")
        self.assertEqual(self._snapshot(1), original)

    def test_retry_after_failure_commits_first_revision(self):
        job = self._start(outcome_failed(), state="failed")
        self.assertIsNone(job["result_revision"])
        self._result("summary", error="RESULT_NOT_READY")
        retry = self._follow(completed("retry"), mode="retry")
        self._assert_snapshot(retry, 1, "retry")
        followup = self._follow(completed("continue"))
        self._assert_snapshot(followup, 2, "continue")
