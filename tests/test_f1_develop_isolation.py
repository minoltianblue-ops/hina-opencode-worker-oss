"""F1 — develop worktree 격리 실증 (합성 repo + fake backend only).

FINAL F1 (base 1d43b04). Covers the two F0 must-fix inputs owned by F1:
  F0-1 followup replay identity: identical worker_followup re-invocation
       through the TOOL layer must return replayed=True (the journal layer
       was already correct); a different payload under the same
       request_id must stay IDEMPOTENCY_CONFLICT.
  F0-5 workspace persistence: attempts.workspace_path is written at
       develop worktree dispatch (job view transitions null -> path) and
       a followup reuses the prior worktree instead of the repo root.

Also: develop start -> worktree OUTSIDE the repo root -> worker file
create/modify/delete -> verification_commands run in the worktree ->
diff/artifacts collected -> original repo untouched -> dirty repo refused
-> inspect path unchanged (workspace stays null, no checks, no worktree)
-> zero residuals (no held leases, no live runners, clean status).

SYNTHETIC ONLY: temp git fixtures under the test tmp root; the FakeBackend
performs the "worker" file edits inside start(cwd=worktree). No live
models, no real projects, no tunnels/process control.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
import unittest
from pathlib import Path

from _p4_support import (FakeBackend, P4TestCase, assert_envelope,
                         outcome_completed, rid)
from _wt_support import git, write

VC_MARKER = "vc-marker.txt"

VC_PASS = {"argv": ["python3", "-c",
                    "import pathlib;"
                    f" pathlib.Path({VC_MARKER!r}).write_text('vc-ok\\n');"
                    " print('vc-stdout')"],
           "cwd_relative": ".",
           "timeout_ms": 60000}


def worker_edits(cwd: str) -> None:
    """Synthetic worker: modify a tracked file, add a file, delete one."""
    wt = Path(cwd)
    (wt / "src" / "main.py").write_text("print('worker edit')\n")
    (wt / "out").mkdir(exist_ok=True)
    (wt / "out" / "report.txt").write_text("worker report\n")
    os.remove(wt / "notes" / "README.md")


class DevelopFake(FakeBackend):
    """FakeBackend whose start() runs the synthetic worker edits in cwd."""

    def __init__(self):
        super().__init__()
        self.edit_hook = None

    def start(self, *, job_id, attempt_id, model, cwd, prompt):
        run = super().start(job_id=job_id, attempt_id=attempt_id,
                            model=model, cwd=cwd, prompt=prompt)
        if self.edit_hook is not None:
            self.edit_hook(cwd)
        return run


class DevelopIsolationBase(P4TestCase):
    def setUp(self):
        super().setUp()
        dev = DevelopFake()
        self.sup.backend = dev
        self.backend = dev
        self._jobs: list[str] = []
        self._head_before = git(self.repo, "rev-parse",
                                "HEAD").stdout.decode().strip()

    def tearDown(self):
        for jid in self._jobs:
            try:
                self.finish(jid)
            except Exception:
                pass
        for t in list(self.sup._runners.values()):
            t.join(timeout=15)
        super().tearDown()

    # ------------------------------------------------------------- helpers

    def develop_start(self, *, verification_commands=None,
                      edit_hook=worker_edits, steps=None):
        self.backend.edit_hook = edit_hook
        self.backend.steps = list(steps if steps is not None
                                  else [outcome_completed()])
        args = self.start_args(rid(), profile="develop",
                               model="fake/free",
                               goal="synthetic develop task",
                               verification_commands=(
                                   verification_commands
                                   if verification_commands is not None
                                   else []))
        env = self.call("worker_start", args)
        self.assertIn("data", env, f"develop start failed: {env}")
        assert_envelope(self, env, "worker_start")
        jid = env["data"]["job"]["job_id"]
        self._jobs.append(jid)
        return jid

    def drain_runners(self, timeout=15.0):
        for t in list(self.sup._runners.values()):
            t.join(timeout=timeout)
        alive = [t for t in list(self.sup._runners.values())
                 if t.is_alive()]
        self.assertEqual(alive, [], "runner thread leaked")

    def db_one(self, sql, params=()):
        conn = self.sup._read()
        try:
            return conn.execute(sql, params).fetchone()
        finally:
            conn.close()

    def db_all(self, sql, params=()):
        conn = self.sup._read()
        try:
            return conn.execute(sql, params).fetchall()
        finally:
            conn.close()

    def export_path(self, attempt_id, *rel):
        # ArtifactStore layout: <root>/export/<attempt>/export/<rel>
        # (export_masked namespaces the registry path with export/).
        return os.path.join(self.sup.config.artifacts_dir, "export",
                            attempt_id, "export", *rel)

    def assert_zero_residuals(self, jid):
        # original repo untouched: clean status, same HEAD
        st = git(self.repo, "status", "--porcelain=v1", "-z",
                 "--untracked-files=all").stdout
        self.assertEqual(st, b"",
                         f"original repo touched: {st!r}")
        head = git(self.repo, "rev-parse", "HEAD").stdout.decode().strip()
        self.assertEqual(head, self._head_before)
        # no held leases left for finished jobs
        held = self.db_all(
            "SELECT canonical_path FROM workspaces WHERE job_id = ?"
            " AND lease_state = 'held'", (jid,))
        self.assertEqual(list(held), [])
        # no live runner owns the job
        self.assertNotIn(jid, self.sup._runners)

    def maybe_write_evidence(self, jid, tag):
        dest = os.environ.get("F1_EVIDENCE_DIR")
        if not dest:
            return
        out = Path(dest)
        out.mkdir(parents=True, exist_ok=True)
        view = self.call("worker_status",
                         {"job_id": jid})["data"]["jobs"][0]
        att = view["active_attempt_id"]
        copied = {}
        for rel in ("summary/summary.txt", "changes/changes.json",
                    "changes/tracked.patch", "content/stdout.raw"):
            src = self.export_path(att, *rel.split("/"))
            if os.path.exists(src):
                name = f"{tag}-{rel.replace('/', '__')}"
                shutil.copyfile(src, out / name)
                h = hashlib.sha256(open(out / name, "rb").read())
                copied[name] = h.hexdigest()
        checks = self.db_all(
            "SELECT check_id, command_json, cwd, exit_code, verdict"
            " FROM checks WHERE job_id = ? ORDER BY rowid", (jid,))
        for c in checks:
            src = self.export_path(
                att, "checks", f"check-{c['check_id']}.txt")
            if os.path.exists(src):
                name = f"{tag}-check-{c['check_id']}.txt"
                shutil.copyfile(src, out / name)
                copied[name] = hashlib.sha256(
                    open(out / name, "rb").read()).hexdigest()
        meta = {"tag": tag, "job_id": jid,
                "workspace": view["workspace"],
                "verification_status": view["verification_status"],
                "checks": [dict(c) for c in checks],
                "files": copied}
        with open(out / f"{tag}-meta.json", "w",
                   encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=2,
                      sort_keys=True)


class TestDevelopWorktreeE2E(DevelopIsolationBase):
    def test_develop_e2e_worktree_checks_artifacts_workspace(self):
        jid = self.develop_start(verification_commands=[VC_PASS])
        self.wait_for(jid, ("completed",))
        self.drain_runners()

        view = self.call("worker_status",
                         {"job_id": jid})["data"]["jobs"][0]
        assert_envelope(self, self.call("worker_status", {"job_id": jid}),
                        "worker_status")
        ws_path = view["workspace"]
        # F0-5: post-worktree the view is non-null (was always null)
        self.assertIsNotNone(ws_path, "workspace_path never persisted")
        wt = os.path.realpath(ws_path)
        repo = os.path.realpath(str(self.repo))
        pool = os.path.realpath(os.path.join(self.sup.config.pool_root))
        # worktree lives under the pool, OUTSIDE the repo root
        self.assertTrue(wt.startswith(pool + os.sep),
                        f"worktree {wt} not under pool {pool}")
        self.assertFalse(wt == repo or wt.startswith(repo + os.sep),
                         "worktree escaped into the original repo")
        self.assertTrue(os.path.isdir(wt))

        # DB row agrees with the view (same source, not a second path)
        att = view["active_attempt_id"]
        row = self.db_one(
            "SELECT workspace_path FROM attempts WHERE attempt_id = ?",
            (att,))
        self.assertIsNotNone(row)
        self.assertEqual(os.path.realpath(row["workspace_path"]), wt)

        # worker file ops landed in the worktree: modify/add/delete
        self.assertEqual(
            open(os.path.join(wt, "src", "main.py")).read(),
            "print('worker edit')\n")
        self.assertEqual(
            open(os.path.join(wt, "out", "report.txt")).read(),
            "worker report\n")
        self.assertFalse(os.path.exists(
            os.path.join(wt, "notes", "README.md")))
        # verification_commands ran IN the worktree (marker file proves
        # cwd) BEFORE collect (marker is part of the collected diff)
        self.assertEqual(
            open(os.path.join(wt, VC_MARKER)).read(), "vc-ok\n")

        # verification recorded: passed, exit 0, output exported
        self.assertEqual(view["verification_status"], "passed")
        checks = self.db_all(
            "SELECT check_id, exit_code, verdict FROM checks"
            " WHERE job_id = ? ORDER BY rowid", (jid,))
        self.assertEqual(len(checks), 1)
        self.assertEqual(checks[0]["exit_code"], 0)
        self.assertEqual(checks[0]["verdict"], "passed")
        chk_out = open(self.export_path(
            att, "checks",
            f"check-{checks[0]['check_id']}.txt"), "rb").read()
        self.assertIn(b"vc-stdout", chk_out)
        summary = open(self.export_path(
            att, "summary", "summary.txt"), encoding="utf-8").read()
        self.assertIn("synthetic develop task", summary)

        # diff collected: added + modified + deleted + VC marker.
        # The export matches the worker_result changes reader shape
        # ({"changes": [...], "snapshot_sha256": ...}).
        changes = json.loads(open(self.export_path(
            att, "changes", "changes.json"), encoding="utf-8").read())
        self.assertIn("changes", changes)
        self.assertIn("snapshot_sha256", changes)
        by_path = {e["relative_path"]: e for e in changes["changes"]}
        # NOTE (pre-existing, artifacts.py scope): the collect()
        # completeness loop also emits content-identical files as
        # "modified" with before_sha256 == after_sha256 (verified
        # supervisor-free: untouched README.md/notes show up the same
        # way). The contract reader is sha-based, so no content is
        # misreported; F1 does not touch artifacts.py.
        self.assertEqual(by_path["out/report.txt"]["change_kind"],
                         "added")
        self.assertEqual(by_path["src/main.py"]["change_kind"],
                         "modified")
        self.assertEqual(by_path["notes/README.md"]["change_kind"],
                         "deleted")
        self.assertEqual(by_path[VC_MARKER]["change_kind"], "added")
        # the tracked patch bytes are preserved as their own artifact
        # and apply cleanly against the untouched original (base == orig)
        patch = open(self.export_path(
            att, "changes", "tracked.patch"), "rb").read()
        self.assertTrue(patch)
        self.assertIn(b"worker edit", patch)
        git(self.repo, "apply", "--check", "--", input=patch)
        # the changes section is served through the contract surface too
        res = self.call("worker_result",
                        {"job_id": jid, "section": "changes"})
        self.assertIn("data", res, f"worker_result failed: {res}")
        served = {i["path"] for i in res["data"]["items"]
                  if i.get("kind") == "change"}
        self.assertTrue({"out/report.txt", "src/main.py",
                         "notes/README.md", VC_MARKER} <= served, served)

        self.assert_zero_residuals(jid)
        self.maybe_write_evidence(jid, "e2e")


class TestFollowupReplayConflictCwd(DevelopIsolationBase):
    def _completed_develop(self):
        jid = self.develop_start(edit_hook=None)
        self.wait_for(jid, ("completed",))
        self.drain_runners()
        view = self.call("worker_status",
                         {"job_id": jid})["data"]["jobs"][0]
        return jid, view

    def test_followup_replay_ok_conflict_and_cwd_inheritance(self):
        jid, view = self._completed_develop()
        wt = os.path.realpath(view["workspace"])
        att1 = view["active_attempt_id"]
        self.assertTrue(os.path.isdir(wt))

        self.backend.steps = [outcome_completed()]
        fu = {"request_id": rid(), "user_request_ref": "req/2026/f1-fu",
              "job_id": jid, "expected_attempt_id": att1,
              "mode": "continue", "message": "second pass"}
        fenv = self.call("worker_followup", dict(fu))
        self.assertIn("data", fenv, f"followup failed: {fenv}")
        self.assertFalse(fenv["receipt"]["replayed"])
        self.wait_for(jid, ("completed",))
        self.drain_runners()

        # F0-5: followup reuses the prior worktree, not the repo root
        self.assertEqual(len(self.backend.started), 2)
        fu_cwd = os.path.realpath(self.backend.started[1]["cwd"])
        self.assertEqual(fu_cwd, wt)
        self.assertNotEqual(
            fu_cwd, os.path.realpath(str(self.repo)))
        att2 = self.sup._job_row(jid)["active_attempt_id"]
        self.assertNotEqual(att2, att1)
        row2 = self.db_one(
            "SELECT workspace_path FROM attempts WHERE attempt_id = ?",
            (att2,))
        self.assertEqual(os.path.realpath(row2["workspace_path"]), wt)
        # lease discipline: re-held during the followup, released after
        lease = self.db_one(
            "SELECT lease_state, fencing_token FROM workspaces"
            " WHERE canonical_path = ?",
            (os.path.realpath(str(self.repo)),))
        # lease row is keyed by the ORIGINAL repo path; it must exist
        # and be released (never stuck held) after the followup
        self.assertIsNotNone(lease)
        self.assertEqual(lease["lease_state"], "released")

        # F0-1: identical re-invocation through the TOOL layer replays
        n_attempts = self.db_one(
            "SELECT COUNT(*) c FROM attempts WHERE job_id = ?",
            (jid,))["c"]
        renv = self.call("worker_followup", dict(fu))
        self.assertIn("data", renv, f"replay failed: {renv}")
        self.assertTrue(renv["receipt"]["replayed"])
        self.assertEqual(self.db_one(
            "SELECT COUNT(*) c FROM attempts WHERE job_id = ?",
            (jid,))["c"], n_attempts)
        self.assertEqual(len(self.backend.started), 2,
                         "replay must never re-dispatch")

        # different payload under the same request_id still conflicts
        bad = dict(fu)
        bad["message"] = "a different message"
        cerr = self.call("worker_followup", bad)
        self.assertIn("error", cerr, f"expected conflict: {cerr}")
        self.assertEqual(cerr["error"]["code"], "IDEMPOTENCY_CONFLICT")

        self.assert_zero_residuals(jid)
        self.maybe_write_evidence(jid, "followup")


class TestSelectModelReplay(DevelopIsolationBase):
    def test_select_model_replay_ok_and_conflict(self):
        # Park a develop job in waiting_model_selection without dispatch,
        # then drive the select_model followup (small payload carries
        # model + user_decision_ref — the F0-1 branch for this mode).
        self.sup.config.dispatch_enabled = False
        try:
            env = self.call("worker_start",
                            self.start_args(rid(), profile="develop",
                                            model="fake/free",
                                            goal="needs a model decision"))
            self.assertIn("data", env, f"start failed: {env}")
            jid = env["data"]["job"]["job_id"]
            self._jobs.append(jid)
            job = self.sup._job_row(jid)
            att = job["active_attempt_id"]
            v = self.sup._cas(jid, job["version"], "starting",
                              "dispatch", attempt_id=att)
            self.sup._enter_model_selection(jid, v, att, "fake/free")
        finally:
            self.sup.config.dispatch_enabled = True
        self.assertEqual(self.job_state(jid), "waiting_model_selection")
        att = self.sup._job_row(jid)["active_attempt_id"]

        self.backend.edit_hook = None
        self.backend.steps = [outcome_completed()]
        sel = {"request_id": rid(),
               "user_request_ref": "req/2026/f1-sel",
               "job_id": jid, "expected_attempt_id": att,
               "mode": "select_model", "message": "use free",
               "model": "fake/free", "user_decision_ref": "dec/1"}
        fenv = self.call("worker_followup", dict(sel))
        self.assertIn("data", fenv, f"select_model failed: {fenv}")
        self.assertFalse(fenv["receipt"]["replayed"])
        self.wait_for(jid, ("completed", "failed"))
        self.drain_runners()

        n_attempts = self.db_one(
            "SELECT COUNT(*) c FROM attempts WHERE job_id = ?",
            (jid,))["c"]
        n_started = len(self.backend.started)
        renv = self.call("worker_followup", dict(sel))
        self.assertIn("data", renv, f"select_model replay failed: {renv}")
        self.assertTrue(renv["receipt"]["replayed"])
        self.assertEqual(self.db_one(
            "SELECT COUNT(*) c FROM attempts WHERE job_id = ?",
            (jid,))["c"], n_attempts)
        self.assertEqual(len(self.backend.started), n_started)

        bad = dict(sel)
        bad["user_decision_ref"] = "dec/2"
        cerr = self.call("worker_followup", bad)
        self.assertIn("error", cerr, f"expected conflict: {cerr}")
        self.assertEqual(cerr["error"]["code"], "IDEMPOTENCY_CONFLICT")
        self.assert_zero_residuals(jid)


class TestDirtyRefused(DevelopIsolationBase):
    def test_dirty_repo_refused_develop(self):
        write(self.repo / "dirty.txt", "untracked\n")
        env = self.call("worker_start",
                        self.start_args(rid(), profile="develop",
                                        model="fake/free",
                                        goal="must not dispatch"))
        self.assertIn("error", env, f"dirty repo accepted: {env}")
        self.assertEqual(env["error"]["code"], "WORKSPACE_DIRTY")
        # refused before dispatch: no runner, no worktree, no held lease
        self.assertEqual(self.sup._runners, {})
        pool = Path(self.sup.config.pool_root)
        left = [p for p in pool.rglob("*")] if pool.exists() else []
        self.assertEqual(left, [], f"worktree residue: {left}")
        held = self.db_all(
            "SELECT canonical_path FROM workspaces"
            " WHERE lease_state = 'held'")
        self.assertEqual(list(held), [])
        os.remove(self.repo / "dirty.txt")
        st = git(self.repo, "status", "--porcelain=v1", "-z",
                 "--untracked-files=all").stdout
        self.assertEqual(st, b"")


class TestInspectUnchanged(DevelopIsolationBase):
    def test_inspect_path_stays_null_no_checks_no_worktree(self):
        self.backend.edit_hook = None
        self.backend.steps = [outcome_completed()]
        env = self.call("worker_start",
                        self.start_args(rid(), profile="inspect",
                                        model="fake/free",
                                        goal="inspect the readme"))
        self.assertIn("data", env, f"inspect start failed: {env}")
        jid = env["data"]["job"]["job_id"]
        self._jobs.append(jid)
        self.wait_for(jid, ("completed",))
        self.drain_runners()
        view = self.call("worker_status",
                         {"job_id": jid})["data"]["jobs"][0]
        # inspect byte-identical: workspace stays null, no checks run
        self.assertIsNone(view["workspace"])
        att = view["active_attempt_id"]
        row = self.db_one(
            "SELECT workspace_path FROM attempts WHERE attempt_id = ?",
            (att,))
        self.assertIsNone(row["workspace_path"])
        self.assertEqual(self.db_all(
            "SELECT check_id FROM checks WHERE job_id = ?", (jid,)), [])
        pool_job = os.path.join(self.sup.config.pool_root, jid)
        self.assertFalse(os.path.exists(pool_job),
                         "inspect must never create a worktree")
        self.assert_zero_residuals(jid)


if __name__ == "__main__":
    unittest.main()
