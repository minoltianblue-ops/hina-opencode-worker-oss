"""F5C auth gates: synthetic files and injected runners, no live services."""
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tests._support import StoreTestCase
from hina_opencode_worker.store import CasConflictError
from hina_opencode_worker.supervisor import Supervisor

ROOT = Path(__file__).resolve().parents[1]
A3 = ROOT / 'experiments/m4/a3'
sys.path.insert(0, str(A3))
import a3_stack
import live_entry
import run_stack
import transport_probe

SESSION_API_PROBE = transport_probe.session_api_probe

SPEC = importlib.util.spec_from_file_location(
    'f5c_supervise_run', ROOT / 'experiments/m4/a2/supervise_run.py')
wrapper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wrapper)

DUMMY = 'DUMMY-PW-FOR-TESTS-0123456789abcdef-0123'
URL = 'http://127.0.0.1:49374'
BINARY = '/synthetic/not-executed/opencode'
PIN = SimpleNamespace(version='v2.0.30', sha256='d' * 64)


class AuthGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='f5c-', dir='/tmp')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'keys').mkdir()
        self.password_file = self.root / 'keys/opencode-server-password'
        self.enter = self.enterContext
        self.enter(patch.dict(os.environ, {'OPENCODE_PASSWORD': '',
                                           'M4_A3_LIVE': '1'}))
        self.enter(patch.object(a3_stack, 'DEFAULT_ROOT', str(self.root)))
        # launchctl and the shared service.json must never be consulted.
        self.launch = self.enter(patch.object(
            a3_stack, '_run', return_value=subprocess.CompletedProcess(
                ['injected'], 0, stdout=b'', stderr=b'')))
        expand = os.path.expanduser
        self.expand = self.enter(patch.object(
            a3_stack.os.path, 'expanduser', side_effect=expand))
        self.fingerprint = self.enter(patch(
            'hina_opencode_worker.opencode_v2.probe', return_value=PIN))

    def write_password(self, value: str, mode: int = 0o600):
        self.password_file.write_text(value)
        self.password_file.chmod(mode)

    def build(self):
        return live_entry.build_live_backend(
            BINARY, URL, a3_stack.SUT_MODEL, 'unverified')

    def probe(self, runner):
        return transport_probe.session_api_probe(
            BINARY, URL, process_runner=runner)

    def runner(self, code=0, body=None):
        def run(argv, env):
            self.assertEqual(argv, [BINARY, 'api', '--server', URL,
                                    'GET', '/api/session'])
            self.assertTrue(bool(env.get('OPENCODE_PASSWORD')))
            self.assertFalse(any(DUMMY in arg for arg in argv))
            return code, json.dumps(body if body is not None else {'data': []}), DUMMY
        return Mock(side_effect=run)

    def assert_private(self, value):
        text = json.dumps(value) if not isinstance(value, str) else value
        self.assertFalse(DUMMY in text)
        self.assertFalse('ses_synthetic_private' in text)

    def test_recovery_shell_wins_without_reading_file(self):
        os.environ['OPENCODE_PASSWORD'] = DUMMY
        with patch.object(a3_stack, '_read_server_password') as read:
            self.assertTrue(a3_stack.ensure_opencode_password_env())
        read.assert_not_called()
        self.launch.assert_not_called()
        self.expand.assert_not_called()

    def test_recovery_file_used_when_env_empty(self):
        self.write_password(DUMMY)
        self.assertTrue(a3_stack.ensure_opencode_password_env())
        self.assertEqual(os.environ['OPENCODE_PASSWORD'], DUMMY)
        self.launch.assert_not_called()
        self.expand.assert_not_called()

    def test_recovery_reads_the_given_root(self):
        other = self.root / 'other-root'
        (other / 'keys').mkdir(parents=True)
        target = other / 'keys/opencode-server-password'
        target.write_text(DUMMY)
        target.chmod(0o600)
        self.assertTrue(a3_stack.ensure_opencode_password_env(str(other)))
        self.assertEqual(os.environ['OPENCODE_PASSWORD'], DUMMY)

    def test_recovery_unsafe_files_refused(self):
        target = self.password_file
        original = DUMMY
        def reset():
            os.environ['OPENCODE_PASSWORD'] = ''
            if target.is_symlink() or target.exists():
                if target.is_dir():
                    target.rmdir()
                else:
                    target.unlink()
        cases = {
            'missing': lambda: None,
            'mode 0644': lambda: self.write_password(original, 0o644),
            'empty': lambda: self.write_password(''),
            'too short': lambda: self.write_password('a' * 31),
            'whitespace': lambda: self.write_password('a' * 40 + ' b'),
            'two newlines': lambda: self.write_password(original + '\n\n'),
            'non ascii': lambda: self.write_password('a' * 40 + '\u00e9'),
            '10 MB': lambda: self.write_password('A' * 10485760),
            '4096 then extra': lambda: self.write_password('A' * 4096 + ' bad'),
            '4097 bytes': lambda: self.write_password('A' * 4096 + '\n'),
            'directory': lambda: target.mkdir(),
            'fifo': lambda: os.mkfifo(target, 0o600),
        }
        for name, action in cases.items():
            with self.subTest(case=name):
                reset()
                action()
                self.assertFalse(a3_stack.ensure_opencode_password_env())
                self.assertFalse(bool(os.environ.get('OPENCODE_PASSWORD')))
                self.launch.assert_not_called()
        # Symlink and hardlink need a separate owned target.
        reset()
        copy = self.root / 'password-copy'
        copy.write_text(original)
        copy.chmod(0o600)
        target.symlink_to(copy)
        self.assertFalse(a3_stack.ensure_opencode_password_env())
        self.assertFalse(bool(os.environ.get('OPENCODE_PASSWORD')))
        reset()
        os.link(copy, target)
        self.assertFalse(a3_stack.ensure_opencode_password_env())
        self.assertFalse(bool(os.environ.get('OPENCODE_PASSWORD')))
        # Wrong owner with an otherwise valid file.
        reset()
        self.write_password(original)
        with patch.object(a3_stack.os, 'getuid', return_value=os.getuid() + 1):
            self.assertFalse(a3_stack.ensure_opencode_password_env())
        self.assertFalse(bool(os.environ.get('OPENCODE_PASSWORD')))

    def test_recovery_never_reads_service_json_or_launchctl(self):
        (self.root / 'service.json').write_text(json.dumps({'password': DUMMY}))
        self.assertFalse(a3_stack.ensure_opencode_password_env())
        self.assertFalse(bool(os.environ.get('OPENCODE_PASSWORD')))
        self.launch.assert_not_called()
        self.expand.assert_not_called()

    def test_build_refuses_unresolved_before_backend_or_probe(self):
        with patch('hina_opencode_worker.supervisor.LiveBackend') as backend:
            with self.assertRaisesRegex(RuntimeError, 'OPENCODE_PASSWORD unresolved'):
                self.build()
            backend.assert_not_called()
        self.fingerprint.assert_not_called()

    def test_entry_refuses_before_supervisor_or_socket(self):
        err = io.StringIO()
        with patch.object(live_entry, 'Supervisor') as supervisor, redirect_stderr(err):
            code = live_entry.main(['--root', str(self.root), '--binary', BINARY,
                                    '--server-url', URL])
        self.assertEqual(code, 3)
        self.assertIn('before accepting jobs', err.getvalue())
        supervisor.assert_not_called()
        self.assertFalse((self.root / 'run/supervisor.sock').exists())
        self.assert_private(err.getvalue())

    def test_recovery_exception_is_fail_closed_without_secret_in_error(self):
        with patch.object(a3_stack, '_read_server_password',
                          side_effect=OSError(DUMMY)) as read:
            with self.assertRaises(RuntimeError) as caught:
                self.build()
        read.assert_called_once()
        self.assertIn('recovery failed', str(caught.exception))
        self.assert_private(str(caught.exception))
        self.fingerprint.assert_not_called()

    def test_build_recovers_before_backend_and_preserves_catalog(self):
        self.write_password(DUMMY)
        def construct(**kwargs):
            self.assertTrue(bool(os.environ.get('OPENCODE_PASSWORD')))
            self.assertEqual(kwargs['server_url'], URL)
            return object()
        with patch('hina_opencode_worker.supervisor.LiveBackend', side_effect=construct):
            _, catalog = self.build()
        self.assertEqual([row['id'] for row in catalog.rows()], [a3_stack.SUT_MODEL])
        self.assertEqual(catalog.rows()[0]['probe_status'], 'unverified')

    def test_wrapper_child_path_also_refuses_without_run_stack_up(self):
        # Exercise the real wrapper's --child-cmd parsing/env inheritance.
        # The injected process runner dispatches main in-process; no PID exists.
        args = ['--root', str(self.root), '--binary', BINARY, '--server-url', URL]
        ns = SimpleNamespace(root=str(self.root), logs=None, log_max_bytes=4096,
                             log_keep=2, child_cmd=shlex.join(
                                 [sys.executable, run_stack.LIVE_ENTRY] + args),
                             min_up_s=1, max_fast=1, backoff_base=0,
                             backoff_cap=0, kill_grace=1)
        managed = wrapper.ManagedRun(ns)
        err = io.StringIO()
        def spawn(argv, **kwargs):
            self.assertEqual(argv[:2], [sys.executable, run_stack.LIVE_ENTRY])
            with patch.dict(os.environ, kwargs['env'], clear=True), redirect_stderr(err):
                code = live_entry.main(argv[2:])
            return SimpleNamespace(returncode=code, stdout=io.StringIO())
        with patch.object(wrapper.subprocess, 'Popen', side_effect=spawn), \
                patch.object(wrapper.threading, 'Thread'), \
                patch.object(live_entry, 'Supervisor') as supervisor:
            child = managed._spawn()
        self.assertEqual(child.returncode, 3)
        self.assertIn('OPENCODE_PASSWORD unresolved', err.getvalue())
        supervisor.assert_not_called()
        self.assert_private(err.getvalue())

    def test_api_200_passes_after_recovery_and_discards_sessions(self):
        self.write_password(DUMMY)
        runner = self.runner(body={'data': [{'id': 'ses_synthetic_private', 'title': DUMMY}]})
        result = self.probe(runner)
        self.assertEqual(result['status'], 'PASS')
        runner.assert_called_once()
        self.assert_private(result)

    def test_api_401_fails_and_discards_error_output(self):
        os.environ['OPENCODE_PASSWORD'] = DUMMY
        runner = self.runner(1, {'error': {'status': 401, 'message': DUMMY}})
        result = self.probe(runner)
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['reason'], 'session_api_rejected')
        self.assert_private(result)

    def test_api_unresolved_never_runs_transport_or_discovery(self):
        runner = self.runner()
        with patch.object(a3_stack, 'discover_server_url') as discover:
            result = transport_probe.session_api_probe(process_runner=runner)
        self.assertEqual(result['reason'], 'password_unresolved')
        runner.assert_not_called()
        discover.assert_not_called()

    def test_api_rejects_success_exit_with_invalid_body(self):
        os.environ['OPENCODE_PASSWORD'] = DUMMY
        for body in ({'error': {'status': 401}}, {'data': {}}, {},
                     {'data': [], 'error': {'status': 401}}):
            with self.subTest(body=body):
                self.assertEqual(self.probe(self.runner(0, body))['status'], 'FAIL')

    def test_api_exceptions_are_private_failures(self):
        os.environ['OPENCODE_PASSWORD'] = DUMMY
        for error in (OSError(DUMMY), subprocess.TimeoutExpired([BINARY], 5, output=DUMMY)):
            result = self.probe(Mock(side_effect=error))
            self.assertEqual(result['reason'], 'session_api_unavailable')
            self.assert_private(result)

    def test_api_default_runner_is_bounded_and_read_only(self):
        os.environ['OPENCODE_PASSWORD'] = DUMMY
        with patch.object(transport_probe.subprocess, 'run', return_value=
                          SimpleNamespace(returncode=0, stdout='{"data":[]}', stderr=DUMMY)) as run:
            result = transport_probe.session_api_probe(BINARY, URL)
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(run.call_args.args[0][-2:], ['GET', '/api/session'])
        self.assertEqual(run.call_args.kwargs['timeout'], 5)
        self.assertFalse(run.call_args.kwargs['shell'])
        self.assertTrue(bool(run.call_args.kwargs['env'].get('OPENCODE_PASSWORD')))
        self.assert_private(result)

    def test_api_discovery_failure_is_private_failure(self):
        os.environ['OPENCODE_PASSWORD'] = DUMMY
        runner = self.runner()
        with patch.object(a3_stack, 'discover_server_url', side_effect=RuntimeError(DUMMY)):
            result = transport_probe.session_api_probe(BINARY, process_runner=runner)
        self.assertEqual(result['status'], 'FAIL')
        runner.assert_not_called()
        self.assert_private(result)

    def test_api_recovery_exception_never_runs_transport(self):
        with patch.object(a3_stack, '_read_server_password',
                          side_effect=OSError(DUMMY)):
            runner = self.runner()
            result = self.probe(runner)
        self.assertEqual(result['status'], 'FAIL')
        runner.assert_not_called()
        self.assert_private(result)

    def test_transport_main_gate_exposes_401_despite_local_pass(self):
        os.environ['OPENCODE_PASSWORD'] = DUMMY
        for code in (0, 1):
            runner = self.runner(code, {'data': []} if code == 0 else {'error': {'status': 401}})
            with patch.object(transport_probe, 'local_probe', return_value={'status': 'PASS'}), \
                    patch.object(transport_probe, 'health', return_value={'status': 200}), \
                    patch.object(transport_probe, 'session_api_probe', side_effect=
                                 lambda: SESSION_API_PROBE(BINARY, URL, process_runner=runner)):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = transport_probe.main([])
            self.assertEqual(rc, code)
            report = json.loads(out.getvalue())
            self.assertEqual(report['session_api']['status'], 'PASS' if code == 0 else 'FAIL')
            self.assert_private(out.getvalue())

    def test_api_pass_does_not_override_bridge_or_tunnel_failure(self):
        for local, ready in (('FAIL', 200), ('PASS', 503)):
            with patch.object(transport_probe, 'local_probe', return_value={'status': local}), \
                    patch.object(transport_probe, 'health', return_value={'status': ready}), \
                    patch.object(transport_probe, 'session_api_probe', return_value={'status': 'PASS'}), \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(transport_probe.main([]), 1)

    def test_stack_status_gate_200_401_and_unresolved(self):
        paths = a3_stack.root_paths(str(self.root))
        info = Path(paths['endpoint_info'])
        info.parent.mkdir()
        info.write_text(json.dumps({'bound_host': '127.0.0.1', 'port': a3_stack.FIXED_PORT, 'pid': 123}))
        for password, api_code, expected in ((DUMMY, 0, 0), (DUMMY, 1, 1), ('', 0, 1)):
            os.environ['OPENCODE_PASSWORD'] = password
            runner = self.runner(api_code, {'data': []} if api_code == 0 else {'error': {'status': 401}})
            with patch.object(run_stack.subprocess, 'run', return_value=SimpleNamespace(
                    returncode=0, stdout=b'{"ready":true}')), \
                    patch.object(a3_stack, 'read_pid', return_value=123), \
                    patch.object(a3_stack, 'pid_alive', return_value=True), \
                    patch.object(run_stack.transport_probe, 'session_api_probe',
                                 side_effect=lambda: SESSION_API_PROBE(BINARY, URL, process_runner=runner)):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = run_stack.cmd_status(SimpleNamespace(root=str(self.root)))
            self.assertEqual(rc, expected)
            self.assertEqual(json.loads(out.getvalue())['ready'], expected == 0)
            self.assert_private(out.getvalue())
            if not password:
                runner.assert_not_called()


class TerminalTimestampTests(StoreTestCase):
    def test_existing_cas_updates_terminal_timestamp_and_rejects_stale_replay(self):
        receipt = self.start_job(self.journal())
        job_id = receipt['job_id']
        owner = SimpleNamespace(store=self.store, _db_write=threading.Lock())
        Supervisor._cas(owner, job_id, 1, 'starting', 'dispatch',
                        now='2026-10-23T00:00:01Z')
        Supervisor._cas(owner, job_id, 2, 'failed', 'CONTRACT_MISMATCH',
                        now='2026-10-23T00:00:02Z')
        row = dict(self.store.get_job(job_id))
        self.assertEqual(row['updated_at'], '2026-10-23T00:00:02Z')
        self.assertEqual(self.store.journal(job_id)[-1]['observed_at'], row['updated_at'])
        with self.assertRaises(CasConflictError):
            Supervisor._cas(owner, job_id, 2, 'failed', 'CONTRACT_MISMATCH',
                            now='2026-10-23T00:00:03Z')
        self.assertEqual(dict(self.store.get_job(job_id)), row)
        self.assertEqual(len(self.store.journal(job_id)), 3)

if __name__ == '__main__':
    unittest.main()
