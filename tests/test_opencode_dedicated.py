"""Offline launcher tests: no OpenCode binary, no model, no real port probing.

subprocess.run and os.execve are patched; the pinned binary is a synthetic file.
The password is synthetic. Nothing here starts a server or signals a process.
"""
import contextlib
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'docs/deploy/launchd/opencode-dedicated.py'
PASSWORD = 'test-only-fake-password-for-unit-tests-00000'
REFUSAL = ('OpenCode dedicated start refused or failed; '
           'operator review required [reason=%s]')
CODES = {'arguments', 'runtime-dir', 'binary', 'password-file', 'port-busy',
         'port-check', 'lock-held', 'exec', 'unexpected'}


class Dedicated(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='opencode-dedicated-test-')
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name).resolve()
        self.root = self.home / 'runtime'
        self.root.mkdir(mode=0o700)
        for name in ('launchd', 'keys'):
            (self.root / name).mkdir(mode=0o700)
        self.binary = self.home / 'opencode'
        self.binary.write_text('#!/bin/sh\nexit 0\n')
        self.binary.chmod(0o755)
        self.password_file = self.root / 'keys/opencode-server-password'
        self.password_file.write_text(PASSWORD + '\n')
        self.password_file.chmod(0o600)
        spec = importlib.util.spec_from_file_location('dedicated', SOURCE)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.module.HOME, self.module.ROOT = self.home, self.root
        self.module.BINARY = self.binary
        self.module.PASSWORD_FILE = self.password_file
        self.module.DIGEST = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self.probes = patch.object(self.module.subprocess, 'run', return_value=
                                   subprocess.CompletedProcess([], 1, b'', b''))
        self.mock_run = self.probes.start()
        self.addCleanup(self.probes.stop)

    def run_main(self, argv=('launcher',), execute=None):
        """Run main() with a patched cwd and execve; return (status, stderr, call)."""
        if execute is None:
            execute = lambda *args: None
        stderr = io.StringIO()
        with patch.object(sys, 'argv', list(argv)), \
                patch.object(self.module.os, 'chdir'), \
                patch.object(self.module.os, 'execve', side_effect=execute) as call, \
                contextlib.redirect_stderr(stderr):
            status = self.module.main()
        return status, stderr.getvalue(), call

    def refuse(self, code, argv=('launcher',)):
        status, stderr, call = self.run_main(argv)
        self.assertEqual(status, 78)
        self.assertEqual(stderr, REFUSAL % code + '\n')
        self.assertNotIn(PASSWORD, stderr)
        self.assertEqual(call.call_args_list, [])
        return stderr

    def test_exec_argv_and_exact_sanitized_environment(self):
        executed = []
        with patch.dict(os.environ, {
                'OPENCODE_SERVER_PASSWORD': 'inherited-value',
                'OPENCODE_PASSWORD': 'inherited-value',
                'XDG_CONFIG_HOME': '/tmp/xdg',
                'AWS_SECRET_ACCESS_KEY': 'inherited-value'}):
            status, stderr, call = self.run_main(execute=lambda *args: executed.append(args))
        self.assertEqual(status, None)
        self.assertEqual(stderr, '')
        self.assertEqual(len(executed), 1)
        path, argv, env = executed[0]
        self.assertEqual(path, self.binary)
        self.assertEqual(argv, [str(self.binary), 'serve', '--hostname',
                                '127.0.0.1', '--port', '48374'])
        self.assertEqual(set(env), {'HOME', 'PATH', 'LANG', 'OPENCODE_SERVER_PASSWORD'})
        self.assertEqual(env['OPENCODE_SERVER_PASSWORD'], PASSWORD)
        self.assertEqual(env['HOME'], str(self.home))
        self.assertNotIn(PASSWORD, ' '.join(argv))
        self.assertNotIn(PASSWORD, str(path))

    def test_exec_failure_prints_one_fixed_line_without_secret(self):
        def fail(*args):
            raise OSError('synthetic-secret ' + PASSWORD)
        status, stderr, call = self.run_main(execute=fail)
        self.assertEqual(status, 78)
        self.assertEqual(stderr, REFUSAL % 'exec' + '\n')
        self.assertNotIn(PASSWORD, stderr)
        self.assertNotIn('synthetic-secret', stderr)
        # The lock was released by the failed attempt.
        os.close(self.module.preflight()[0])

    def test_preflight_returns_inheritable_lock_and_keeps_password_private(self):
        lock, password = self.module.preflight()
        try:
            self.assertTrue(os.get_inheritable(lock))
            self.assertEqual(password, PASSWORD)
            with self.assertRaises(BlockingIOError):
                self.module.preflight()
        finally:
            os.close(lock)
        os.close(self.module.preflight()[0])

    def test_unsafe_runtime_directories_refused(self):
        for path in (self.root, self.root / 'launchd', self.root / 'keys'):
            with self.subTest(path=path.name):
                path.chmod(0o755)
                self.refuse('runtime-dir')
                path.chmod(0o700)

    def test_binary_hash_mismatch_refused(self):
        self.binary.write_text('changed')
        self.refuse('binary')

    def test_password_file_conditions_refused(self):
        original = self.password_file.read_bytes()
        cases = {
            'missing': None,
            'mode 0644': (original, 0o644),
            'empty': (b'', 0o600),
            'too short': (b'a' * (self.module.PASSWORD_MIN_LENGTH - 1), 0o600),
            'whitespace': (b'a' * 40 + b' b', 0o600),
            'tab': (b'a' * 40 + b'\t', 0o600),
            'control': (b'a' * 40 + b'\x01', 0o600),
            'double newline': (original + b'\n', 0o600),
            'non ascii': (b'a' * 40 + b'\xc3\xa9', 0o600),
            '10 MB': (b'A' * 10485760, 0o600),
            '4096 then extra': (b'A' * 4096 + b' bad', 0o600),
            '4097 bytes': (b'A' * 4096 + b'\n', 0o600),
        }
        for name, value in cases.items():
            with self.subTest(case=name):
                if value is None:
                    self.password_file.unlink()
                else:
                    content, mode = value
                    self.password_file.write_bytes(content)
                    self.password_file.chmod(mode)
                self.refuse('password-file')
                self.password_file.write_bytes(original)
                self.password_file.chmod(0o600)

    def test_password_file_accepts_limit_and_missing_newline(self):
        original = self.password_file.read_bytes()
        try:
            for name, content in (
                    ('no trailing newline', PASSWORD.encode()),
                    ('exactly 4096', b'A' * 4096)):
                with self.subTest(case=name):
                    self.password_file.write_bytes(content)
                    self.password_file.chmod(0o600)
                    self.assertEqual(self.module.read_password(), content.decode())
        finally:
            self.password_file.write_bytes(original)
            self.password_file.chmod(0o600)

    def test_password_file_symlink_and_hardlink_refused(self):
        original = self.password_file.read_bytes()
        target = self.home / 'password-copy'
        target.write_bytes(original)
        target.chmod(0o600)
        # Symlinked password file.
        self.password_file.unlink()
        self.password_file.symlink_to(target)
        self.refuse('password-file')
        # Hardlinked password file.
        self.password_file.unlink()
        os.link(target, self.password_file)
        self.refuse('password-file')
        # Restore the owned single-link file.
        self.password_file.unlink()
        self.password_file.write_bytes(original)
        self.password_file.chmod(0o600)
        os.close(self.module.preflight()[0])

    def test_port_listener_tool_error_and_timeout_refused(self):
        for result, code in (
                (subprocess.CompletedProcess([], 0, b'p123\n', b''), 'port-busy'),
                (subprocess.CompletedProcess([], 2, b'', b'failed'), 'port-check'),
                (subprocess.CompletedProcess([], 1, b'p123\n', b''), 'port-check'),
                (subprocess.CompletedProcess([], 1, b'', b'warning'), 'port-check')):
            with self.subTest(code=result.returncode, out=result.stdout):
                self.mock_run.return_value = result
                self.refuse(code)
        self.mock_run.side_effect = subprocess.TimeoutExpired('synthetic', 5)
        self.refuse('port-check')
        self.mock_run.side_effect = None
        self.mock_run.return_value = subprocess.CompletedProcess([], 1, b'', b'')

    def test_second_launcher_lock_refused(self):
        lock, _ = self.module.preflight()
        try:
            self.refuse('lock-held')
        finally:
            os.close(lock)
        os.close(self.module.preflight()[0])

    def test_unsupported_argument_refused(self):
        for argv in (('launcher', '--now'), ('launcher', '--check', 'x')):
            with self.subTest(argv=argv):
                self.refuse('arguments', argv)

    def test_unexpected_failure_uses_unexpected_code(self):
        with patch.object(self.module, 'preflight', side_effect=RuntimeError(PASSWORD)):
            self.refuse('unexpected')

    def test_reason_codes_in_source_match_documented_set(self):
        source = SOURCE.read_text()
        found = set(re.findall(r"Refusal\('([a-z-]+)'\)", source))
        found.update(re.findall(r"return refuse\('([a-z-]+)'\)", source))
        self.assertEqual(found, CODES)
        self.assertEqual(set(self.module.REASON_CODES), CODES)
        self.assertIn('operator review required [reason=%s]', source)

    def test_owned_file_rejects_unsafe_candidates(self):
        candidate = self.root / 'candidate'
        candidate.symlink_to(self.binary)
        with self.assertRaises(ValueError):
            self.module.owned_file(candidate, mode=0o755)
        candidate.unlink()
        os.link(self.binary, candidate)
        with self.assertRaises(ValueError):
            self.module.owned_file(candidate, mode=0o755)
        candidate.unlink()
        os.mkfifo(candidate, 0o600)
        with self.assertRaises(ValueError):
            self.module.owned_file(candidate)
        candidate.unlink()
        self.binary.chmod(0o700)
        with self.assertRaises(ValueError):
            self.module.owned_file(self.binary, mode=0o755)
        self.binary.chmod(0o755)

    def test_owned_file_uid_mismatch_refused(self):
        # Independent of the runtime-directory UID check.
        with patch.object(self.module.os, 'getuid', return_value=os.getuid() + 1):
            with self.assertRaises(ValueError):
                self.module.owned_file(self.binary, mode=0o755)

    def test_owned_file_single_link_check(self):
        candidate = self.home / 'second-link'
        os.link(self.binary, candidate)
        with self.assertRaises(ValueError):
            self.module.owned_file(candidate, mode=0o755)

    def test_owned_file_regular_file_check(self):
        candidate = self.root / 'fifo'
        os.mkfifo(candidate, 0o600)
        with self.assertRaises(ValueError):
            self.module.owned_file(candidate)

    def test_foreign_owner_refused(self):
        with patch.object(self.module.os, 'getuid', return_value=os.getuid() + 1):
            self.refuse('runtime-dir')

    def test_probe_is_port_scoped_and_never_foreign(self):
        os.close(self.module.preflight()[0])
        calls = [call.args[0] for call in self.mock_run.call_args_list]
        self.assertEqual(calls, [[
            '/usr/sbin/lsof', '-nP', '-iTCP:48374', '-sTCP:LISTEN', '-Fp']])
        self.assertFalse(any('pgrep' in str(call) for call in calls))

    def test_source_has_no_foreign_process_discovery(self):
        source = SOURCE.read_text()
        for token in ('pgrep', 'pkill', 'killall', '49374', 'service.json',
                      'SERVICE_PROCESS_PATTERN'):
            self.assertNotIn(token, source)
        for token in ('DIGEST', 'HOST', 'PORT', 'PASSWORD_FILE', 'owned_file',
                      'os.execve', 'OPENCODE_SERVER_PASSWORD'):
            self.assertIn(token, source)
        self.assertEqual(self.module.HOST, '127.0.0.1')
        self.assertEqual(self.module.PORT, 48374)
        self.assertIn(
            "DIGEST = '4f257ba99f62159f66a449b3142b094789a65b24cdfc6954aecb4d707dd3bd05'",
            source)
        self.assertEqual(
            self.module.PASSWORD_FILE,
            self.module.ROOT / 'keys/opencode-server-password')


if __name__ == '__main__':
    unittest.main()
