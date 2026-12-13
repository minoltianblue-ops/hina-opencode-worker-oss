"""F5D live entry configuration with synthetic repos and injected runners.

Capture the actual main() config and build_live_backend() catalog, then use
the unchanged Supervisor in-process. Startup's socket, signals, PID, binary
probe, password recovery and LiveBackend are injected; no live stack exists.
"""
from contextlib import closing, redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from _p4_support import Clock, P4TestCase, Supervisor, assert_envelope, outcome_completed, rid
from _wt_support import git, make_repo
from test_f1_develop_isolation import DevelopFake

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'experiments/m4/a3'))
import a3_stack
import live_entry

BINARY = '/synthetic/not-executed/opencode'
URL = 'http://127.0.0.1:49374'
PIN = SimpleNamespace(version='v2.0.30', sha256='d' * 64)


class LiveDevelopTests(P4TestCase):
    def setUp(self):
        # Reuse P4 tool/wait/cleanup helpers, but obtain config + catalog
        # from the actual entry instead of P4's independent test defaults.
        scratch = tempfile.TemporaryDirectory(prefix='f5d-', dir='/tmp')
        self.addCleanup(scratch.cleanup)
        self.tmp = Path(scratch.name)
        self.repo = make_repo(self.tmp / 'repo')
        self.root = self.tmp / 'sup'
        (self.root / 'run').mkdir(parents=True)
        self.backend = DevelopFake()
        stopped = threading.Event()
        stopped.set()
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {'M4_A3_LIVE': '1',
                                    'OPENCODE_PASSWORD': 'DUMMY-PW-FOR-TESTS'}), \
                patch.object(a3_stack, 'ensure_opencode_password_env',
                             return_value=True) as recover, \
                patch('hina_opencode_worker.opencode_v2.probe', return_value=PIN) as probe, \
                patch('hina_opencode_worker.supervisor.LiveBackend',
                      return_value=self.backend) as backend, \
                patch.object(live_entry, 'Supervisor') as supervisor, \
                patch.object(live_entry, 'threading',
                             SimpleNamespace(Event=lambda: stopped)), \
                patch.object(live_entry.signal, 'signal'), \
                patch.object(live_entry.os, 'getpid', return_value=424242), \
                redirect_stdout(out), redirect_stderr(err):
            supervisor.return_value.start_uds.return_value = str(
                self.root / 'run/synthetic.sock')
            self.assertEqual(live_entry.main(self.entry_args()), 0, err.getvalue())
        recover.assert_called_once_with()
        probe.assert_called_once_with(BINARY)
        backend.assert_called_once_with(binary=BINARY, server_url=URL, adapter=None,
                                        session_api_permissions=False)
        supervisor.return_value.start_uds.assert_called_once_with()
        supervisor.return_value.close.assert_called_once_with()
        self.assertNotIn('DUMMY-PW-FOR-TESTS', out.getvalue() + err.getvalue())
        self.assertFalse((self.root / 'run/supervisor.pid').exists())
        self.config = supervisor.call_args.args[0]
        self.catalog = supervisor.call_args.kwargs['catalog']
        self.assertIs(supervisor.call_args.kwargs['backend'], self.backend)
        self.config.wait_poll_s = 0.02
        self.clock = Clock()
        self.sup = Supervisor(self.config, backend=self.backend, catalog=self.catalog,
                              clock=self.clock.monotonic, time_fn=self.clock.time)
        self.addCleanup(self.sup.close)
        self._proxies = []

    def entry_args(self):
        # Omit --model to check that the existing SUT default is preserved.
        return ['--root', str(self.root), '--binary', BINARY, '--server-url', URL]

    def start_args(self, request_id=None, *, profile='develop', **over):
        return super().start_args(request_id, profile=profile,
                                  model=a3_stack.SUT_MODEL, **over)

    def drain_runners(self):
        for thread in list(self.sup._runners.values()):
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive(), 'synthetic runner leaked')
        self.assertEqual(self.sup._runners, {})

    def tearDown(self):
        try:
            for jid in list(self.sup._runners):
                self.finish(jid)
            self.drain_runners()
        finally:
            super().tearDown()

    def assert_not_dispatched(self):
        self.assertEqual(self.backend.started, [])
        self.assertEqual(self.sup._runners, {})
        self.assertEqual(list(Path(self.config.pool_root).iterdir()), [])
        with closing(self.sup._read()) as conn:
            for table in ('jobs', 'attempts', 'workspaces', 'requests'):
                self.assertEqual(conn.execute('SELECT COUNT(*) FROM ' + table).fetchone()[0], 0)

    def test_entry_catalog_and_config_advertise_develop_with_enforcement(self):
        self.assertEqual(self.config.profiles, ['inspect', 'develop'])
        self.assertIs(self.config.develop_enforcement_verified, True)
        self.assertIs(self.config.approval_channel_verified, False)
        self.assertIs(self.config.local_approval_enabled, False)
        env = self.call('worker_catalog', {'refresh': False})
        assert_envelope(self, env, 'worker_catalog')
        data = env['data']
        self.assertEqual(data['profiles'], ['inspect', 'develop'])
        self.assertIs(data['capabilities']['develop_enforcement'], True)
        self.assertIs(data['capabilities']['approval_channel'], False)
        self.assertEqual(data['engine']['binary_sha256'], PIN.sha256)
        self.assertEqual([m['id'] for m in data['models']], [a3_stack.SUT_MODEL])
        self.assertEqual(data['models'][0]['billing_class'], 'unknown')
        self.assertEqual(data['models'][0]['probe_status'], 'unverified')

    def test_mixed_permissions_refused_before_backend_setup(self):
        with patch.dict(os.environ, {'M4_A3_LIVE': '1'}), \
                patch.object(live_entry, 'build_live_backend') as build, redirect_stderr(io.StringIO()):
            self.assertEqual(live_entry.main(self.entry_args() + [
                '--automatic-policy', 'bounded-proposal-v1', '--session-api-permissions']), 3)
            build.assert_not_called()

    def test_develop_intake_dispatches_in_isolated_persisted_worktree(self):
        head = git(self.repo, 'rev-parse', 'HEAD').stdout
        self.backend.steps = [outcome_completed()]
        self.backend.edit_hook = lambda cwd: (Path(cwd) / 'f5d.txt').write_text('synthetic\n')
        env = self.call('worker_start', self.start_args())
        assert_envelope(self, env, 'worker_start')
        jid = env['data']['job']['job_id']
        self.wait_for(jid, ('completed',))
        self.drain_runners()
        view = self.call('worker_status', {'job_id': jid})['data']['jobs'][0]
        worktree = Path(view['workspace']).resolve()
        self.assertTrue(worktree.is_relative_to(Path(self.config.pool_root).resolve()))
        self.assertFalse(worktree.is_relative_to(self.repo.resolve()))
        self.assertEqual((worktree / 'f5d.txt').read_text(), 'synthetic\n')
        self.assertEqual(len(self.backend.started), 1)
        self.assertEqual(Path(self.backend.started[0]['cwd']).resolve(), worktree)
        self.assertEqual(self.backend.started[0]['model'], a3_stack.SUT_MODEL)
        with closing(self.sup._read()) as conn:
            attempt = conn.execute('SELECT workspace_path FROM attempts WHERE attempt_id = ?',
                                   (view['active_attempt_id'],)).fetchone()
            self.assertEqual(Path(attempt['workspace_path']).resolve(), worktree)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM workspaces WHERE lease_state = 'held'").fetchone()[0], 0)
        changes = self.call('worker_result', {'job_id': jid, 'section': 'changes'})
        assert_envelope(self, changes, 'worker_result')
        self.assertIn('f5d.txt', [item.get('path') for item in changes['data']['items']])
        self.assertFalse((self.repo / 'f5d.txt').exists())
        self.assertEqual(git(self.repo, 'status', '--porcelain=v1').stdout, b'')
        self.assertEqual(git(self.repo, 'rev-parse', 'HEAD').stdout, head)

    def test_develop_refused_with_exact_code_when_enforcement_off(self):
        self.config.develop_enforcement_verified = False
        env = self.call('worker_start', self.start_args())
        self.assertEqual(env['error']['code'], 'CAPABILITY_UNVERIFIED')
        self.assert_not_dispatched()

    def test_dirty_source_refused_and_changes_preserved(self):
        for name in ('README.md', 'untracked.txt'):
            with self.subTest(path=name):
                path = self.repo / name
                original = path.read_bytes() if path.exists() else None
                path.write_text('synthetic pending edit\n')
                before = git(self.repo, 'status', '--porcelain=v1', '-z').stdout
                env = self.call('worker_start', self.start_args())
                self.assertEqual(env['error']['code'], 'WORKSPACE_DIRTY')
                self.assertEqual(path.read_text(), 'synthetic pending edit\n')
                self.assertEqual(git(self.repo, 'status', '--porcelain=v1', '-z').stdout, before)
                self.assert_not_dispatched()
                if original is None:
                    path.unlink()
                else:
                    path.write_bytes(original)

    def assert_password_refusal(self, **recovery):
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {'M4_A3_LIVE': '1', 'OPENCODE_PASSWORD': ''}), \
                patch.object(a3_stack, 'ensure_opencode_password_env', **recovery), \
                patch('hina_opencode_worker.opencode_v2.probe') as probe, \
                patch('hina_opencode_worker.supervisor.LiveBackend') as backend, \
                patch.object(live_entry, 'SupervisorConfig') as config, \
                patch.object(live_entry, 'Supervisor') as supervisor, \
                redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(live_entry.main(self.entry_args()), 3)
        probe.assert_not_called()
        backend.assert_not_called()
        config.assert_not_called()
        supervisor.assert_not_called()
        self.assertEqual(out.getvalue(), '')
        self.assertIn('live startup refused', err.getvalue())
        self.assertNotIn('DUMMY-PW-FOR-TESTS', err.getvalue())
        self.assertFalse(Path(self.config.sock_path).exists())
        self.assert_not_dispatched()
        return err.getvalue()

    def test_h1_unresolved_password_refuses_before_config_or_socket(self):
        self.assertIn('OPENCODE_PASSWORD unresolved',
                      self.assert_password_refusal(return_value=False))

    def test_h1_recovery_exception_is_private_and_fail_closed(self):
        self.assertIn('recovery failed', self.assert_password_refusal(
            side_effect=RuntimeError('DUMMY-PW-FOR-TESTS')))

    def test_permission_request_stays_waiting_and_approval_is_unavailable(self):
        permission = {'id': 'perm_f5d', 'sessionID': 'ses_fake0001',
                      'action': 'write', 'resources': ['f5d.txt'], 'save': []}
        self.backend.steps = [('permission', permission), outcome_completed()]
        env = self.call('worker_start', self.start_args())
        self.assertIn('data', env, env)
        jid = env['data']['job']['job_id']
        self.wait_for(jid, ('waiting_approval',))
        view = self.call('worker_status', {'job_id': jid})['data']['jobs'][0]
        pending = view['pending_approvals'][0]
        self.assertIsNone(pending['challenge'])
        self.assertEqual(pending['channel_status'], 'unavailable')
        self.assertEqual(self.backend.reply_log, [])
        answer = self.call('worker_approve', {
            'request_id': rid(), 'job_id': jid,
            'attempt_id': view['active_attempt_id'], 'approval_id': pending['approval_id'],
            'challenge': 'A' * 43, 'decision': 'approve', 'user_decision_ref': 'synthetic/f5d'})
        self.assertEqual(answer['error']['code'], 'APPROVAL_CHANNEL_UNAVAILABLE')
        self.assertEqual(self.backend.reply_log, [])
        self.assertEqual(self.backend.pending, [permission])
        self.assertEqual(self.job_state(jid), 'waiting_approval')
        self.assertEqual(self.finish(jid), 'cancelled')

    def test_inspect_remains_accepted_without_worktree(self):
        self.backend.steps = [outcome_completed()]
        env = self.call('worker_start', self.start_args(profile='inspect'))
        assert_envelope(self, env, 'worker_start')
        jid = env['data']['job']['job_id']
        self.wait_for(jid, ('completed',))
        self.drain_runners()
        view = self.call('worker_status', {'job_id': jid})['data']['jobs'][0]
        self.assertIsNone(view['workspace'])
        self.assertEqual(Path(self.backend.started[0]['cwd']).resolve(), self.repo.resolve())
        self.assertEqual(list(Path(self.config.pool_root).iterdir()), [])


if __name__ == '__main__':
    unittest.main()
