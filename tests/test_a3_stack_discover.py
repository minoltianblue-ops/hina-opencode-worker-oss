"""Offline unit tests for a3_stack.discover_serve_pid/discover_server_url.

No subprocess is spawned and no network is touched: a3_stack._run is
replaced with a fake that returns canned lsof output, and restored after
every test. Run with:

    PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python3 -m unittest discover -s tests -p 'test_a3_stack_discover.py' -v
"""
import importlib.util
import types
from pathlib import Path
import unittest

FILE = Path(__file__).resolve().parents[1] / 'experiments/m4/a3/a3_stack.py'
spec = importlib.util.spec_from_file_location('a3_stack_tests', FILE)
a3_stack = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a3_stack)


def fake_run_factory(stdout: str, returncode: int = 0):
    def fake(argv, timeout=10.0):
        return types.SimpleNamespace(stdout=stdout.encode(),
                                     returncode=returncode)
    return fake


class DiscoverServePid(unittest.TestCase):
    def setUp(self):
        self._original_run = a3_stack._run

    def tearDown(self):
        a3_stack._run = self._original_run

    def test_port_constant_is_the_dedicated_port(self):
        self.assertEqual(a3_stack.OPENCODE_SERVICE_PORT, 48374)

    def test_listener_owner(self):
        a3_stack._run = fake_run_factory('p64083\nn127.0.0.1:48374\n')
        self.assertEqual(a3_stack.discover_serve_pid(), 64083)

    def test_lsof_argv_uses_valid_field_flags(self):
        seen = []

        def fake(argv, timeout=10.0):
            seen.append(list(argv))
            return types.SimpleNamespace(
                stdout=b'p64083\nn127.0.0.1:48374\n', returncode=0)
        a3_stack._run = fake
        a3_stack.discover_serve_pid()
        self.assertEqual(seen, [['lsof', '-nP', '-iTCP:48374',
                                 '-sTCP:LISTEN', '-Fpn']])

    def test_no_listener_returns_none(self):
        # lsof exits 1 with empty output when nothing listens on the port.
        a3_stack._run = fake_run_factory('', returncode=1)
        self.assertIsNone(a3_stack.discover_serve_pid())

    def test_lsof_error_with_partial_output_returns_none(self):
        a3_stack._run = fake_run_factory('p64083\nn127.0.0.1:48374\n',
                                         returncode=1)
        self.assertIsNone(a3_stack.discover_serve_pid())

    def test_lsof_missing_returns_none(self):
        def fake(argv, timeout=10.0):
            raise FileNotFoundError('lsof')
        a3_stack._run = fake
        self.assertIsNone(a3_stack.discover_serve_pid())

    def test_two_owners_refused(self):
        a3_stack._run = fake_run_factory(
            'p111\np222\nn127.0.0.1:48374\n')
        self.assertIsNone(a3_stack.discover_serve_pid())

    def test_non_loopback_refused(self):
        a3_stack._run = fake_run_factory('p64083\nn192.168.1.2:48374\n')
        self.assertIsNone(a3_stack.discover_serve_pid())

    def test_wildcard_listener_refused(self):
        a3_stack._run = fake_run_factory('p64083\nn*:48374\n')
        self.assertIsNone(a3_stack.discover_serve_pid())

    def test_ipv6_listener_refused(self):
        a3_stack._run = fake_run_factory('p64083\nn[::1]:48374\n')
        self.assertIsNone(a3_stack.discover_serve_pid())

    def test_server_url_uses_listener_owner(self):
        def fake(argv, timeout=10.0):
            if '-iTCP:48374' in argv:
                return types.SimpleNamespace(
                    stdout=b'p64083\nn127.0.0.1:48374\n', returncode=0)
            return types.SimpleNamespace(
                stdout=b'COMMAND  PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n'
                       b'opencode 64083 user  10u  IPv4 0x123 0t0 TCP 127.0.0.1:48374 (LISTEN)\n',
                returncode=0)
        a3_stack._run = fake
        self.assertEqual(a3_stack.discover_server_url(),
                         'http://127.0.0.1:48374')


if __name__ == '__main__':
    unittest.main()
