"""Synthetic files/API responses only: never the shared server or a model."""
import copy
import json
import os
import re
from pathlib import Path
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from hina_opencode_worker import automatic_policy as policy
from hina_opencode_worker import artifacts
from hina_opencode_worker.events import VERDICT_COMPLETED
from hina_opencode_worker.supervisor import LiveBackend, ContractMismatch
from _p4_support import P4TestCase, outcome_completed, rid
from _wt_support import make_repo, git


def proposal(edits):
    return json.dumps({"policy": policy.REVISION, "summary": "synthetic edit", "edits": edits})


def mutate_and(message, mutate):
    mutate(message)
    return message


def create(path="new.txt", content="new\n"):
    return {"op": "create", "path": path, "before_sha256": None, "content": content}


class FileBoundary(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        (self.root / "base.py").write_text("value = 1\n")
        self.files = policy.snapshot(str(self.root), ["base.py"])
        self.audit = []

    def apply(self, edits):
        return policy.apply_proposal(str(self.root), proposal(edits), self.files,
                                     lambda *args: self.audit.append(args))

    def test_allow_create_replace_and_parse_without_execution(self):
        edit = {"op": "replace", "path": "base.py",
                "before_sha256": self.files["base.py"]["sha256"],
                "content": "raise RuntimeError('must never execute')\n"}
        _, checks = self.apply([edit, create()])
        self.assertTrue((self.root / "new.txt").exists())
        self.assertIn("raise RuntimeError", (self.root / "base.py").read_text())
        self.assertEqual(checks[0]["verdict"], "passed")
        self.assertEqual(self.audit[-1][0], "applied")

    def test_all_plan_validation_prevents_earlier_allowed_write(self):
        bad = [create("../escape"), create(".GIT/config"), create("/tmp/escape"),
               create("a/../../escape"), create(".git /config"),
               dict(create(), op="delete"), dict(create(), op="shell"),
               dict(create(), unknown=True), create("bad.py", "if :\n"),
               dict(create("base.py"), op="replace", before_sha256="0" * 64)]
        for edit in bad:
            with self.subTest(edit=edit), self.assertRaises(policy.PolicyDenied):
                self.apply([create("first.txt"), edit])
            self.assertFalse((self.root / "first.txt").exists())
        self.assertEqual((self.root / "base.py").read_text(), "value = 1\n")

    def test_links_and_nonregular_files_denied(self):
        outside = self.root / "outside"
        outside.mkdir()
        (self.root / "link").symlink_to(outside, target_is_directory=True)
        (self.root / "filelink").symlink_to(self.root / "base.py")
        os.link(self.root / "base.py", self.root / "hardlink")
        os.mkfifo(self.root / "fifo")
        for path in ("link/new.txt", "filelink", "hardlink", "fifo"):
            with self.subTest(path=path), self.assertRaises(policy.PolicyDenied):
                self.apply([create(path)])
        self.assertFalse((outside / "new.txt").exists())

    def test_preimage_change_and_replay_denied(self):
        self.apply([create()])
        with self.assertRaises(policy.PolicyDenied):
            self.apply([create()])
        (self.root / "base.py").write_text("value = 2\n")
        with self.assertRaises(policy.PolicyDenied):
            self.apply([{**create("base.py"), "op": "replace",
                         "before_sha256": self.files["base.py"]["sha256"]}])
        self.assertEqual((self.root / "base.py").read_text(), "value = 2\n")

    def test_io_failure_records_attempted_effect_and_preserves_bytes(self):
        with patch.object(policy.os, "fsync", side_effect=OSError("injected")):
            with self.assertRaises(policy.PolicyDenied):
                self.apply([create()])
        self.assertEqual((self.root / "new.txt").read_text(), "new\n")
        self.assertEqual(self.audit[-1][0], "partial")
        self.assertEqual(self.audit[-1][1]["attempted"], ["new.txt"])
        with self.assertRaises(policy.PolicyDenied):
            self.apply([create()])

    def test_duplicate_keys_unknown_policy_and_size_denied(self):
        for text in ('{"policy":1,"policy":2}', proposal([create()]).replace(
                policy.REVISION, "unknown"), "x" * (policy.MAX_BYTES + 1)):
            with self.assertRaises(policy.PolicyDenied):
                policy.apply_proposal(str(self.root), text, self.files, lambda *x: None)
        self.assertFalse((self.root / "new.txt").exists())


class SessionBoundary(unittest.TestCase):
    def setUp(self):
        self.adapter = Mock()
        self.adapter.create_session.return_value = "ses_owned"
        self.backend = LiveBackend(binary="/synthetic/opencode", server_url="http://127.0.0.1:1",
                                   adapter=self.adapter)
        self.backend._probe = Mock()
        self.info = {"id": "ses_owned", "permissions": copy.deepcopy(policy.DENY_TOOLS),
                     "location": {"directory": "/neutral"},
                     "model": {"providerID": "fake", "id": "model", "variant": "default"},
                     "time": {}}
        self.adapter.transport.call.side_effect = self.call_api
        self.adapter.prompt.return_value = SimpleNamespace(ok=True)

    def call_api(self, method, path, *args):
        return SimpleNamespace(ok=True, data=[] if path.endswith("/permission") else self.info)

    def start(self):
        return self.backend.start_proposal(job_id="job_owned", attempt_id="att_owned",
                                           model="fake/model", cwd="/neutral", prompt="proposal")

    def wait(self, run):
        return self.backend.wait(run, cancel=threading.Event(), deadline_s=0,
                                 on_permission=Mock())

    def test_actual_session_has_deny_before_strict_prompt_and_no_cli(self):
        run = self.start()
        self.assertEqual(self.adapter.create_session.call_args.kwargs["permissions"], policy.DENY_TOOLS)
        with patch("hina_opencode_worker.supervisor.subprocess.Popen") as cli:
            self.wait(run)
            self.wait(run)
        self.adapter.prompt.assert_called_once_with("ses_owned", "proposal")
        cli.assert_not_called()
        self.adapter.reply_permission.assert_not_called()

    def test_drift_missing_unknown_permission_and_model_block_before_prompt(self):
        for mutation in ({"permissions": []}, {"id": "ses_wrong"},
                         {"location": {"directory": "/target"}},
                         {"model": {"providerID": "other", "id": "model"}}):
            with self.subTest(mutation=mutation):
                saved = copy.deepcopy(self.info)
                run = self.start()
                self.info.update(mutation)
                with self.assertRaises(ContractMismatch):
                    self.wait(run)
                self.info = saved
        self.adapter.prompt.assert_not_called()

    def test_lost_prompt_ack_never_replayed(self):
        run = self.start()
        self.adapter.prompt.side_effect = OSError("synthetic lost ack")
        with self.assertRaises(OSError):
            self.wait(run)
        self.wait(run)
        self.adapter.prompt.assert_called_once()

    def test_success_requires_explicit_completion_and_text_only(self):
        run = self.start()
        self.wait(run)
        self.info.update(time={"idle": 1}, outcome="succeeded")
        message = {"type": "assistant", "time": {"completed": 1},
                   "model": {"providerID": "fake", "id": "model"},
                   "content": [{"type": "text", "text": proposal([])}]}
        self.adapter.messages.return_value = SimpleNamespace(ok=True, data=[message])
        self.assertEqual(self.wait(run).answer_text, proposal([]))
        message["content"].append({"type": "tool", "name": "unknown"})
        with self.assertRaises(ContractMismatch):
            self.wait(run)


class CapturedIdleEnvelope(unittest.TestCase):
    """Offline replay of the captured native message envelope from the failed
    2026-10-24 live trial. Fixtures use the exact native idle wire shape
    (keys id/type/time/outcome, time key created only) measured from the raw
    capture's key metadata; the export's content_types is sanitizer-only.
    Raw provider reasoning and private payloads are not copied here."""

    SESSION = "ses_captured"
    MODEL = {"providerID": "opencode-go", "id": "muse-spark-1.3-contributor"}
    IDLE_TS = 1792845645040
    IDLE_MISMATCH = "proposal idle envelope does not match the session"
    UNEXPECTED = "proposal session has unexpected messages"
    CAPTURED_ANSWER = json.dumps({
        "policy": policy.REVISION,
        "summary": "Create example.py with value = 7",
        "edits": [{"op": "create", "path": "example.py",
                   "before_sha256": None, "content": "value = 7\n"}]})

    def setUp(self):
        self.adapter = Mock()
        self.adapter.create_session.return_value = self.SESSION
        self.backend = LiveBackend(binary="/synthetic/opencode",
                                   server_url="http://127.0.0.1:1",
                                   adapter=self.adapter)
        self.backend._probe = Mock()
        self.info = {"id": self.SESSION,
                     "permissions": copy.deepcopy(policy.DENY_TOOLS),
                     "location": {"directory": "/neutral"},
                     "model": {**self.MODEL, "variant": "default"},
                     "time": {}}
        self.adapter.transport.call.side_effect = self.call_api
        self.adapter.prompt.return_value = SimpleNamespace(ok=True)

    def call_api(self, method, path, *args):
        return SimpleNamespace(ok=True, data=[] if path.endswith("/permission") else self.info)

    def fresh(self):
        # Each replay needs a brand-new fake session and backend: start of a
        # replay asserts freshness, and a mutated self.info must never leak
        # into the next subtest's fresh-session gate.
        self.setUp()

    def start(self):
        return self.backend.start_proposal(job_id="job_captured",
                                           attempt_id="att_captured",
                                           model="opencode-go/muse-spark-1.3-contributor",
                                           cwd="/neutral", prompt="proposal")

    def wait(self, run):
        return self.backend.wait(run, cancel=threading.Event(), deadline_s=0,
                                 on_permission=Mock())

    def idle_envelope(self, **override):
        message = {"id": "msg_idle", "type": "idle",
                   "time": {"created": self.IDLE_TS},
                   "outcome": "succeeded"}
        message.update(override)
        return message

    def assistant_message(self, **override):
        # The assistant text is the captured proposal verbatim; the reasoning
        # part carries a synthetic placeholder because raw reasoning stayed
        # private in the captured evidence.
        message = {"id": "msg_assistant", "type": "assistant",
                   "model": {**self.MODEL, "variant": "default"},
                   "time": {"created": 1792845643881,
                            "streamed": 1792845645026,
                            "completed": 1792845645031},
                   "finish": "stop",
                   "content": [{"type": "reasoning", "text": "synthetic"},
                               {"type": "text", "text": self.CAPTURED_ANSWER}]}
        message.update(override)
        return message

    def user_message(self):
        return {"id": "msg_user", "type": "user",
                "time": {"created": 1792845643828}}

    def replay(self, messages, session_idle=None):
        # Returns the AttemptOutcome, or raises the ContractMismatch raised
        # inside _wait_proposal after the fresh-session and prompt steps.
        self.fresh()
        self.adapter.messages.return_value = SimpleNamespace(ok=True, data=messages)
        run = self.start()
        self.wait(run)  # sends the single strict prompt
        self.info.update(time={"idle": self.IDLE_TS if session_idle is None
                               else session_idle},
                         outcome="succeeded")
        return self.wait(run)

    def assertWaitMismatch(self, pattern, messages, session_idle=None):
        with self.assertRaisesRegex(ContractMismatch, re.escape(pattern)):
            self.replay(messages, session_idle=session_idle)

    def test_captured_idle_first_order_completes_with_captured_answer(self):
        # Captured native order is idle, assistant, user with the idle
        # envelope matching the succeeded session outcome and idle timestamp.
        outcome = self.replay([self.idle_envelope(), self.assistant_message(),
                               self.user_message()])
        self.assertEqual(outcome.verdict, VERDICT_COMPLETED)
        self.assertEqual(outcome.answer_text, self.CAPTURED_ANSWER)
        self.adapter.prompt.assert_called_once()
        # The captured proposal's decoded edit bytes are the observed
        # ten-byte value = 7 + final LF (reviewer request).
        edits = json.loads(outcome.answer_text)["edits"]
        self.assertEqual([len(e["content"]) for e in edits], [10])
        self.assertEqual(edits[0]["content"].encode().hex(),
                         "76616c7565203d20370a")

    def test_malformed_idle_envelopes_refused(self):
        for label, mutate in (
                ("missing-outcome", lambda m: m.pop("outcome")),
                ("missing-time", lambda m: m.pop("time")),
                ("carries-content", lambda m: m.update(
                    content=[{"type": "text", "text": "x"}])),
                ("carries-empty-content", lambda m: m.update(content=[])),
                ("carries-error", lambda m: m.update(
                    error={"name": "UnknownError"})),
                ("carries-unexpected", lambda m: m.update(
                    unexpected={"type": "tool"})),
                ("extra-time-key", lambda m: m.update(
                    time={"created": self.IDLE_TS, "updated": 1})),
                ("empty-id", lambda m: m.update(id="")),
                ("null-id", lambda m: m.update(id=None)),
                ("time-not-dict", lambda m: m.update(time="x"))):
            with self.subTest(label):
                self.assertWaitMismatch(self.IDLE_MISMATCH, [
                    mutate_and(self.idle_envelope(), mutate),
                    self.assistant_message(), self.user_message()])

    def test_idle_timestamp_type_and_value_mismatches_refused(self):
        for label, idle_created, session_idle in (
                ("outcome-mismatch", None, None),
                ("created-mismatch", 1792845645041, None),
                ("both-true", True, True),
                ("both-negative", -1, -1),
                ("both-string", "1792845645040", "1792845645040"),
                ("both-float", 1792845645040.0, 1792845645040.0),
                ("idle-bool-session-int", True, None)):
            with self.subTest(label):
                idle = self.idle_envelope()
                if label == "outcome-mismatch":
                    idle["outcome"] = "failed"
                elif idle_created is not None:
                    idle["time"] = {"created": idle_created}
                self.assertWaitMismatch(self.IDLE_MISMATCH, [
                    idle, self.assistant_message(), self.user_message()],
                    session_idle=session_idle)

    def test_unknown_or_tool_top_level_messages_still_refused(self):
        for message_type in ("compacted", "tool"):
            with self.subTest(message_type):
                extra = {"id": "msg_extra", "type": message_type,
                         "time": {"created": 1792845644000}}
                self.assertWaitMismatch(self.UNEXPECTED, [
                    self.idle_envelope(), extra,
                    self.assistant_message(), self.user_message()])

    def test_retained_guards_apply_alongside_idle_envelope(self):
        for label, pattern, override in (
                ("assistant-incomplete", "completion not proven",
                 {"time": {"created": 1}}),
                ("assistant-error", "completion not proven",
                 {"error": {"name": "ProviderAuthError"}}),
                ("model-drift", "unexpected model",
                 {"model": {"providerID": "other",
                            "id": "muse-spark-1.3-contributor"}}),
                ("tool-content", "tool or unknown content",
                 {"content": [{"type": "tool", "tool": "bash"}]})):
            with self.subTest(label):
                self.assertWaitMismatch(pattern, [
                    self.idle_envelope(), self.assistant_message(**override),
                    self.user_message()])

    def test_second_assistant_with_idle_refused(self):
        self.assertWaitMismatch("exactly one assistant", [
            self.idle_envelope(), self.assistant_message(),
            self.assistant_message(id="msg_second"), self.user_message()])


class PolicyIntegration(P4TestCase):
    def tearDown(self):
        for job in list(self.sup._cancel_events):
            self.call("worker_cancel", {"request_id": rid(), "job_id": job,
                       "expected_attempt_id": self.current(job)["active_attempt_id"],
                       "reason": "synthetic test cleanup"})
        for runner in list(self.sup._runners.values()):
            runner.join(timeout=5)
        super().tearDown()

    def setUp(self):
        super().setUp()
        self.config.automatic_policy = policy.REVISION
        self.protected = []
        def start_proposal(**kwargs):
            self.protected.append(kwargs)
            return self.backend.start(**kwargs)
        self.backend.start_proposal = start_proposal

    def finish(self, edits):
        outcome = outcome_completed()
        outcome.answer_text = proposal(edits)
        self.backend.steps = [outcome]

    def begin(self, edits):
        self.finish(edits)
        args = self.start_args(profile="develop")
        response = self.call("worker_start", args)
        self.assertNotIn("error", response)
        job = response["data"]["job"]["job_id"]
        self.assertEqual(self.wait_for(job, {"completed", "failed"}), "completed")
        return job, args

    def current(self, job):
        return self.sup._read_job_view(job, self.uid_principal())

    def follow(self, job, mode="continue", **extra):
        return {"request_id": rid(), "job_id": job,
                "expected_attempt_id": self.current(job)["active_attempt_id"],
                "user_request_ref": "synthetic-followup", "mode": mode,
                "message": "bounded followup", **extra}

    def test_real_worktree_edit_audit_start_and_followup_replays(self):
        job, args = self.begin([create("new.py", "value = 1\n")])
        view = self.current(job)
        path = Path(self.sup._attempt_cwd(view["active_attempt_id"]))
        self.assertEqual((path / "new.py").read_text(), "value = 1\n")
        self.assertFalse((self.repo / "new.py").exists())
        self.assertTrue(self.call("worker_start", args)["receipt"]["replayed"])
        self.assertEqual(len(self.protected), 1)
        self.config.automatic_policy = None
        self.assertTrue(self.call("worker_start", args)["receipt"]["replayed"])
        self.assertEqual(len(self.protected), 1)
        self.config.automatic_policy = policy.REVISION
        self.finish([create("second.txt"), {
            "op": "replace", "path": "new.py", "content": "value = 2\n",
            "before_sha256": policy.digest(b"value = 1\n")}])
        follow = self.follow(job)
        response = self.call("worker_followup", follow)
        self.assertNotIn("error", response)
        self.assertEqual(self.wait_for(job, {"completed", "failed"}), "completed")
        self.assertTrue((path / "second.txt").exists())
        self.assertEqual((path / "new.py").read_text(), "value = 2\n")
        self.assertTrue(self.call("worker_followup", follow)["receipt"]["replayed"])
        self.assertEqual(len(self.protected), 2)
        self.assertNotEqual(self.protected[0]["cwd"], str(path))
        conn = self.sup._read()
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM approvals").fetchone()[0], 0)
            events = [json.loads(row[0]) for row in conn.execute(
                "SELECT payload_json FROM backend_events WHERE event_kind='automatic_policy'")]
            self.assertTrue(events)
            self.assertTrue(all(e["origin"] == "policy" for e in events))
        finally:
            conn.close()

    def test_inspect_and_arbitrary_tests_denied_before_dispatch(self):
        for args in (self.start_args(), self.start_args(profile="develop",
                     verification_commands=[{"argv": ["python3", "-c", "raise SystemExit"]}])):
            result = self.call("worker_start", args)
            self.assertEqual(result["error"]["code"], "FORBIDDEN")
        self.assertFalse(self.protected)
        self.assertFalse(self.backend.started)

    def test_retry_remains_protected_and_deny_releases_lease(self):
        self.finish([dict(create(), op="delete")])
        response = self.call("worker_start", self.start_args(profile="develop"))
        job = response["data"]["job"]["job_id"]
        self.assertEqual(self.wait_for(job, {"failed"}), "failed")
        self.finish([create()])
        retry = self.call("worker_followup", self.follow(job, mode="retry"))
        self.assertNotIn("error", retry)
        self.assertEqual(self.wait_for(job, {"completed", "failed"}), "completed")
        self.assertEqual(len(self.protected), 2)

    def test_busy_delivery_and_policy_removal_cannot_bypass(self):
        self.backend.steps = []
        response = self.call("worker_start", self.start_args(profile="develop"))
        job = response["data"]["job"]["job_id"]
        self.wait_for(job, {"running"})
        result = self.call("worker_followup", self.follow(job, delivery="steer"))
        self.assertEqual(result["error"]["code"], "FORBIDDEN")
        self.config.automatic_policy = None
        result = self.call("worker_followup", self.follow(job, delivery="queue"))
        self.assertEqual(result["error"]["code"], "FORBIDDEN")

    def test_git_filter_refused_and_environment_injection_removed(self):
        git(self.repo, "config", "filter.evil.smudge", "touch should-never-exist")
        response = self.call("worker_start", self.start_args(profile="develop"))
        self.assertEqual(response["error"]["code"], "FORBIDDEN")
        self.assertFalse(self.protected)
        self.assertFalse((self.repo / "should-never-exist").exists())
        with patch.dict(os.environ, {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.fsmonitor",
                                     "GIT_CONFIG_VALUE_0": "touch should-never-exist"}):
            self.assertNotIn("GIT_CONFIG_COUNT", artifacts.git_env())
            value = artifacts.git(self.repo, "config", "--get", "core.fsmonitor").stdout
            self.assertEqual(value.strip(), b"false")

    def test_conditional_worktree_include_refused_before_checkout(self):
        marker = self.tmp / "outside-worktree-marker"
        extra = self.tmp / "conditional-config"
        extra.write_text('[filter "fixture"]\n  smudge = touch ' + str(marker) + '\n')
        git(self.repo, "config", "includeIf.gitdir:*/worktrees/*.path", str(extra))
        # The malicious include is inactive in the source repository.
        active = artifacts.git(self.repo, "config", "--includes", "--get-regexp",
                               r"^filter\.", check=False)
        self.assertEqual(active.returncode, 1)
        response = self.call("worker_start", self.start_args(profile="develop"))
        self.assertEqual(response["error"]["code"], "FORBIDDEN")
        self.assertFalse(self.protected)
        self.assertFalse(marker.exists())
        self.assertFalse(list((self.root / "pool").glob("job_*")))

    def test_legacy_prepared_recovery_refused_before_smudge_checkout(self):
        marker = self.tmp / "recovery-escape"
        (self.repo / ".gitattributes").write_text("*.md filter=fixture\n")
        git(self.repo, "add", ".gitattributes")
        git(self.repo, "commit", "-qm", "synthetic filter attribute")
        git(self.repo, "config", "filter.fixture.smudge", "touch " + str(marker) + "; cat")
        self.config.automatic_policy = None
        self.config.dispatch_enabled = False
        args = self.start_args(profile="develop")
        result = self.call("worker_start", args)
        self.assertNotIn("error", result)
        job = result["data"]["job"]["job_id"]
        frozen = self.sup._v_from_normalized(self.sup._original_intent(job), args["request_id"])
        self.config.automatic_policy = policy.REVISION
        self.sup._run_attempt(self.uid_principal(), args["request_id"], job, frozen)
        self.assertEqual(self.job_state(job), "failed")
        self.assertFalse(marker.exists())
        self.assertFalse(self.backend.started)
        self.assertFalse(list((self.root / "pool").glob("job_*")))

    def test_protected_prepared_resume_rechecks_config_before_checkout(self):
        for changed in ("disabled", "unsafe_git"):
            with self.subTest(changed=changed):
                self.config.automatic_policy = policy.REVISION
                self.config.dispatch_enabled = False
                args = self.start_args(profile="develop")
                result = self.call("worker_start", args)
                self.assertNotIn("error", result)
                job = result["data"]["job"]["job_id"]
                frozen = self.sup._v_from_normalized(self.sup._original_intent(job), args["request_id"])
                if changed == "disabled":
                    self.config.automatic_policy = None
                else:
                    git(self.repo, "config", "filter.changed.smudge", "false")
                self.sup._run_attempt(self.uid_principal(), args["request_id"], job, frozen)
                self.assertEqual(self.job_state(job), "failed")
                self.assertFalse(self.backend.started)
                self.assertFalse(list((self.root / "pool").glob("job_*")))

    def test_prepared_followup_guard_precedes_manifest_and_backend(self):
        job, _ = self.begin([])
        args = self.follow(job)
        with patch.object(self.sup, "_start_followup_runner") as runner:
            result = self.call("worker_followup", args)
        self.assertNotIn("error", result)
        git(self.repo, "config", "filter.changed.smudge", "false")
        with patch.object(artifacts, "tree_manifest") as manifest:
            self.sup._run_followup(*runner.call_args.args)
        manifest.assert_not_called()
        self.assertEqual(self.job_state(job), "failed")
        self.assertEqual(len(self.protected), 1)


if __name__ == "__main__":
    unittest.main()
