"""Materialized draft shim + fake children/commands, never live runtime paths.

Only synthetic listeners on ephemeral loopback ports are bound. lsof/ps for the
dedicated server identity are fake; ps for owned-child PPID is the real read-only
command. No launchctl, OpenCode binary or production port is touched. Every
fixture also keeps a "foreign" stand-in process (another agent's server) whose
liveness and silence are asserted after each scenario.
"""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
DRAFT = ROOT / 'docs/deploy/launchd/stack-order.sh.draft'
PLIST = ROOT / 'docs/deploy/launchd/com.hina.opencode.worker.supervisor.plist.draft'
PASSWORD = 'test-only-fake-password-for-unit-tests-00000'

FAKE = r'''
import http.server, json, os, pathlib, signal, socket, sys, threading, time

root = pathlib.Path(os.environ['FIXTURE_ROOT'])
def scenario():
    return json.loads((root/'scenario.json').read_text())
def ports():
    return json.loads((root/'ports.json').read_text())
def read(path):
    return path.read_text().strip() if path.exists() else None
def event(kind):
    fd = os.open(root/'events.jsonl', os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    os.write(fd, (json.dumps({'role': role, 'kind': kind, 'pid': os.getpid()})+'\n').encode())
    os.close(fd)

def make_gateway(port):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if scenario().get('health_error'):
                code, body = 503, b'{"status": "not_ready"}'
            elif scenario().get('bad_health'):
                code, body = 200, b'{"status": "nope"}'
            else:
                code, body = 200, b'{"status": "ok"}'
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *args):
            pass
    class Server(http.server.ThreadingHTTPServer):
        def server_bind(self):
            # Avoid HTTPServer's getfqdn() reverse-DNS stall (see gateway).
            import socketserver
            socketserver.TCPServer.server_bind(self)
            self.server_name = self.server_address[0]
            self.server_port = self.server_address[1]
    server = Server(('127.0.0.1', port), Handler)
    server.daemon_threads = True
    return server

def main():
    global role
    role = {'opencode-dedicated.py': 'opencode', 'supervise_run.py': 'wrapper',
            'mcp_http_gateway.py': 'gateway'}.get(pathlib.Path(sys.argv[0]).name, 'dependency')
    if role == 'wrapper' and sys.argv[1:2] == ['status']:
        return 0 if (root/'wrapper-ready').exists() and not scenario().get('no_ready') else 1
    stopped = False
    def term(*_):
        nonlocal stopped
        event('term')
        if scenario().get('ignore_term') != role:
            stopped = True
    signal.signal(signal.SIGTERM, term)
    signal.signal(signal.SIGINT, term)
    event('start')
    if role == 'wrapper':
        if os.environ.get('M4_A3_LIVE') != '1':
            return 78
        (root/'activation.txt').write_text(os.environ['M4_A3_LIVE'])
        (root/'child-command.txt').write_text(sys.argv[sys.argv.index('--child-cmd')+1])
        (root/'wrapper-env.txt').write_text(os.environ.get('OPENCODE_PASSWORD', ''))
        if scenario().get('fail_start') == role:
            return 78
        (root/'wrapper-ready').write_text('ready')
    if role == 'opencode':
        (root/'opencode-env.txt').write_text(os.environ.get('OPENCODE_PASSWORD', ''))
    if role == 'gateway':
        (root/'gateway-env.txt').write_text(os.environ.get('OPENCODE_PASSWORD', ''))
    if scenario().get('fail_start') == role:
        return 78
    listener = None
    gateway = None
    if role == 'opencode' and not scenario().get('no_listener'):
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('127.0.0.1', ports()['server']))
        listener.listen()
        listener.settimeout(0.05)
        (root/'server-owner.pid').write_text(str(os.getpid()))
    if role == 'gateway' and not scenario().get('gateway_no_listener'):
        gateway = make_gateway(ports()['gateway'])
        threading.Thread(target=gateway.serve_forever,
                         kwargs={'poll_interval': 0.05}, daemon=True).start()
        (root/'gateway-owner.pid').write_text(str(os.getpid()))
    event('ready')
    try:
        while not stopped:
            if scenario().get('die') == role:
                return 70
            if listener is not None:
                try:
                    connection, _ = listener.accept()
                except socket.timeout:
                    pass
                else:
                    connection.close()
            time.sleep(0.02)
    finally:
        if listener is not None:
            listener.close()
        if gateway is not None:
            gateway.shutdown()
            gateway.server_close()
        for name in ('server-owner.pid', 'gateway-owner.pid'):
            try:
                (root/name).unlink()
            except FileNotFoundError:
                pass
        event('exit')
    return 0

if __name__ == '__main__':
    sys.exit(main())
'''

COMMAND = r'''
import json, os, pathlib, sys

root = pathlib.Path(os.environ['FIXTURE_ROOT'])
scenario = json.loads((root/'scenario.json').read_text())
ports = json.loads((root/'ports.json').read_text())
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
def read(path):
    return path.read_text().strip() if path.exists() else None
target = args[args.index('-p')+1] if '-p' in args else None

if name == 'date':
    # A shim subshell must never inherit the wrapper's password.
    (root/'date-env.txt').write_text(os.environ.get('OPENCODE_PASSWORD', ''))
    os.execv('/bin/date', ['date']+args)
elif name == 'lsof':
    port = None
    for value in args:
        if value.startswith('-iTCP:'):
            port = int(value.split(':')[1])
    if '-Fpn' in args and port is not None:
        # The shim must request valid fields, name-and-port output and a
        # LISTEN-only query; anything else is a hard tool error.
        if not ('-nP' in args and '-sTCP:LISTEN' in args):
            sys.exit(2)
        if port == ports['server']:
            pid = read(root/'server-owner.pid')
            if scenario.get('foreign_listener'):
                pid = read(root/'dependency.pid')
            host = '*' if scenario.get('wildcard') else '127.0.0.1'
        elif port == ports['gateway']:
            pid = read(root/'gateway-owner.pid')
            if scenario.get('gateway_foreign_owner'):
                pid = read(root/'dependency.pid')
            host = '*' if scenario.get('gateway_wildcard') else '127.0.0.1'
        else:
            pid = None
        if pid is None:
            sys.exit(1)
        print('p'+pid+'\nn'+host+':'+str(port))
        if scenario.get('ambiguous_listener') and port == ports['server']:
            print('p999999\nn127.0.0.1:'+str(port))
    elif '-Fn' in args and '-d' in args and 'txt' in args:
        # Mapped-executable query: -a -p <pid> is mandatory.
        if not ('-a' in args and target):
            sys.exit(2)
        mapped = str(root/'other-binary') if scenario.get('wrong_mapped') else str(root/'opencode')
        print('n'+mapped)
    else:
        sys.exit(1)
elif name == 'ps' and target is not None:
    overrides = {}
    override_path = root/'ps-overrides.json'
    if override_path.exists():
        overrides = json.loads(override_path.read_text())
    server = read(root/'server-owner.pid')
    dependency = read(root/'dependency.pid')
    gateway = read(root/'gateway-owner.pid')
    if target in overrides:
        record = overrides[target]
        if 'uid=' in args:
            print(record.get('uid', os.getuid()))
        elif 'command=' in args:
            print(record['command'])
        else:
            os.execv('/bin/ps', ['ps']+args)
    elif target == server or (scenario.get('foreign_listener') and target == dependency):
        if 'uid=' in args:
            print(os.getuid() + (1 if scenario.get('wrong_uid') else 0))
        elif 'command=' in args:
            command = str(root/'opencode')+' serve --hostname 127.0.0.1 --port '+str(ports['server'])
            print('wrong' if scenario.get('wrong_command') else command)
        else:
            os.execv('/bin/ps', ['ps']+args)
    elif target == gateway and scenario.get('wrong_parent') and 'ppid=' in args:
        print('1')
    else:
        os.execv('/bin/ps', ['ps']+args)
else:
    os.execv('/bin/ps', ['ps']+args)
'''


class LaunchPrep(unittest.TestCase):
    def setUp(self):
        # The shim refuses any value containing "__" (an unresolved
        # placeholder); tempfile suffixes may contain a double underscore.
        while True:
            self.root = Path(tempfile.mkdtemp(prefix='launch-prep-')).resolve()
            if '__' not in str(self.root):
                break
            shutil.rmtree(self.root, ignore_errors=True)
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        for name in ('run', 'logs', 'bin', 'keys'):
            (self.root/name).mkdir(mode=0o700)
        self.scenario = {}
        self.write_scenario()
        self.env = {'PATH': str(self.root/'bin')+':/usr/bin:/bin:/usr/sbin:/sbin',
                    'HOME': str(self.root), 'FIXTURE_ROOT': str(self.root)}
        self.children = []
        self.shim = None
        self.addCleanup(self.clean_processes)
        for name in ('lsof', 'ps', 'date'):
            path = self.root/'bin'/name
            path.write_text('#!'+sys.executable+'\n'+COMMAND)
            path.chmod(0o700)
        self.password_file = self.root/'keys/opencode-server-password'
        self.password_file.write_text(PASSWORD+'\n')
        self.password_file.chmod(0o600)
        self.binary = self.root/'opencode'
        self.binary.write_text('synthetic binary, never executed\n')
        release = self.root/'release'
        for relative in ('experiments/m4/a2/supervise_run.py',
                         'experiments/m4/a3/live_entry.py',
                         'src/hina_opencode_worker/mcp_http_gateway.py'):
            path = release/relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(FAKE)
        (release/'src/hina_opencode_worker/__init__.py').write_text('')
        self.release = release
        self.launcher = self.root/'opencode-dedicated.py'
        self.launcher.write_text(FAKE)
        self.launcher.chmod(0o700)
        gateway_config = self.root/'run/mcp-http-gateway.json'
        gateway_config.write_text('{}')
        self.gateway_config = gateway_config
        release_record = self.root/'run/active-release.json'
        release_record.write_text(json.dumps({'release_dir': str(release)}))
        release_record.chmod(0o600)
        self.server_port, self.gateway_port = self.free_ports()
        (self.root/'ports.json').write_text(json.dumps(
            {'server': self.server_port, 'gateway': self.gateway_port}))
        dependency = self.root/'dependency.py'
        dependency.write_text(FAKE)
        self.dependency = self.spawn([sys.executable, str(dependency)])
        (self.root/'dependency.pid').write_text(str(self.dependency.pid))
        self.wait_event('dependency', 'ready')
        values = {'SUPERVISOR_ROOT': str(self.root), 'PYTHON3': sys.executable,
                  'MODEL': 'synthetic/only', 'MODEL_PROBE_STATUS': 'unverified',
                  'AUTOMATIC_POLICY': 'bounded-proposal-v1',
                  'CATALOG_GATE': 'BLOCKED',
                  'LOCAL_APPROVAL': 'false',
                  'OPENCODE_BINARY': str(self.binary),
                  'OPENCODE_SHA256': hashlib.sha256(self.binary.read_bytes()).hexdigest(),
                  'OPENCODE_LAUNCHER': str(self.launcher),
                  'SERVER_PORT': str(self.server_port),
                  'GATEWAY_PORT': str(self.gateway_port),
                  'GATEWAY_CONFIG': str(gateway_config)}
        self.values = values
        self.materialized = self.root/'stack-order.sh'
        self.materialize(values)

    def materialize(self, values, text=None, timeouts=None):
        if text is None:
            text = DRAFT.read_text()
        for key, value in values.items():
            text = text.replace('"__'+key+'__"', shlex.quote(value))
        # Test-only render substitutions: NEVER probe/bind production ports and
        # shorten deterministic refusal waits without changing draft defaults.
        # Generous waits: readiness probes spawn Python subprocesses, and
        # on slow CI runners a healthy fake child needs well over 2s to be
        # observed ready. Refusal scenarios just take longer to refuse.
        # Poll ten times faster than the draft (sleep 0.1 below); timeout
        # counters therefore count tenths of a second in tests.
        overrides = {'OPENCODE_TIMEOUT': '60', 'READY_TIMEOUT': '60',
                     'GATEWAY_TIMEOUT': '60', 'TERM_GRACE': '30'}
        overrides.update({key: str(int(value) * 10)
                          for key, value in (timeouts or {}).items()})
        text = text.replace('sleep 1', 'sleep 0.1')
        for key, value in overrides.items():
            text = re.sub(key+r'="[0-9]+"', key+'="'+value+'"', text)
        self.materialized.write_text(text)

    def free_ports(self):
        sockets = []
        try:
            for _ in range(2):
                sock = socket.socket()
                sock.bind(('127.0.0.1', 0))
                sockets.append(sock)
            return tuple(sock.getsockname()[1] for sock in sockets)
        finally:
            for sock in sockets:
                sock.close()

    def spawn(self, argv):
        proc = subprocess.Popen(argv, env=self.env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.children.append(proc)
        return proc

    def live_unrelated(self):
        # A live process of this user that is not part of the chain.
        return self.spawn(['/bin/sleep', '300'])

    def write_pidfile(self, name, pid):
        path = self.root/'run'/name
        path.write_text(str(pid))
        path.chmod(0o600)
        return path

    def set_ps_overrides(self, mapping):
        path = self.root/'ps-overrides.json'
        if mapping:
            path.write_text(json.dumps(mapping))
        else:
            try:
                path.unlink()
            except FileNotFoundError:
                pass

    def clean_processes(self):
        # Only handles/PIDs created by this synthetic fixture are ever signalled.
        if self.shim is not None and self.shim.poll() is None:
            self.shim.terminate()
            try: self.shim.wait(12)
            except subprocess.TimeoutExpired: self.shim.kill(); self.shim.wait(3)
        for event in self.events():
            if event['kind'] == 'start' and event['role'] != 'dependency':
                command = subprocess.run(['/bin/ps', '-p', str(event['pid']), '-o', 'command='],
                                         capture_output=True, text=True).stdout
                if str(self.root) in command:
                    try: os.kill(event['pid'], signal.SIGKILL)
                    except ProcessLookupError: pass
        for proc in self.children:
            if proc.poll() is None: proc.terminate()
            try: proc.wait(3)
            except subprocess.TimeoutExpired: proc.kill(); proc.wait(3)
        if hasattr(self, 'stderr'): self.stderr.close()

    def write_scenario(self, **changes):
        self.scenario.update(changes)
        target = self.root/'scenario.json'
        fd, temporary = tempfile.mkstemp(dir=self.root, prefix='.scenario-')
        try:
            with os.fdopen(fd, 'w') as stream:
                json.dump(self.scenario, stream)
            os.replace(temporary, target)
        except BaseException:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            raise

    def events(self):
        path = self.root/'events.jsonl'
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def reset_events(self):
        try:
            (self.root/'events.jsonl').unlink()
        except FileNotFoundError:
            pass
        for name in ('wrapper-ready',):
            try:
                (self.root/name).unlink()
            except FileNotFoundError:
                pass

    def roles(self, kind):
        return [event['role'] for event in self.events() if event['kind'] == kind]

    def owned_starts(self):
        return [role for role in self.roles('start') if role != 'dependency']

    def owned_terms(self):
        return [role for role in self.roles('term') if role != 'dependency']

    def wait_event(self, role, kind, timeout=30):
        deadline = time.monotonic()+timeout
        while time.monotonic() < deadline:
            found = [event for event in self.events()
                     if event['role'] == role and event['kind'] == kind]
            if found: return found[-1]
            time.sleep(0.02)
        self.fail('missing synthetic event '+role+'/'+kind+'; '+self.log())

    def log(self):
        path = self.root/'shim.log'
        text = path.read_text() if path.exists() else ''
        for extra in sorted((self.root/'logs').glob('*.log')):
            if not extra.is_file():
                continue  # never open a FIFO fixture
            body = extra.read_text(errors='replace')
            if body:
                text += '\n[%s] %s' % (extra.name, body[-2000:])
        events = self.root/'events.jsonl'
        if events.exists():
            text += '\n[events] ' + events.read_text()
        return text

    def wait_log(self, text, timeout=30):
        deadline = time.monotonic()+timeout
        while time.monotonic() < deadline:
            if text in self.log(): return
            time.sleep(0.02)
        self.fail('missing shim log %r; %s' % (text, self.log()))

    def start(self, flags=()):
        if hasattr(self, 'stderr') and not self.stderr.closed:
            self.stderr.close()
        self.stderr = (self.root/'shim.log').open('w')
        self.shim = subprocess.Popen(['/bin/sh', *flags, str(self.materialized)], env=self.env,
                                     stdout=subprocess.DEVNULL, stderr=self.stderr)
        return self.shim

    def finish(self, expected, timeout=60):
        self.assertEqual(self.shim.wait(timeout), expected, self.log())
        # The foreign stand-in is untouched and never signalled in any scenario.
        self.assertIsNone(self.dependency.poll(), 'foreign process was touched')
        self.assertNotIn('dependency', self.roles('term'), 'foreign process was signalled')
        owned = [event for event in self.events()
                 if event['kind'] == 'start' and event['role'] != 'dependency']
        for event in owned:
            with self.assertRaises(ProcessLookupError, msg=event):
                os.kill(event['pid'], 0)

    def test_clean_start_order_and_reverse_stop_order(self):
        self.start()
        self.wait_event('gateway', 'ready')
        self.assertEqual((self.root/'activation.txt').read_text(), '1')
        cmd = shlex.split((self.root/'child-command.txt').read_text())
        self.assertEqual(cmd[cmd.index('--binary')+1], str(self.binary))
        self.assertEqual(cmd[cmd.index('--model')+1], 'synthetic/only')
        self.assertEqual(cmd[-4:], ['--automatic-policy', 'bounded-proposal-v1', '--gate', 'BLOCKED'])
        self.assertEqual(self.owned_starts(), ['opencode', 'wrapper', 'gateway'])
        for path in (self.root/'run').glob('*.pid'):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600, path.name)
        self.shim.terminate()
        self.finish(0)
        self.assertEqual(self.owned_terms(), ['gateway', 'wrapper', 'opencode'])
        self.assertIn('owned chain stopped cleanly', self.log())
        self.assertEqual(sorted(path.name for path in (self.root/'run').glob('*.pid')), [])

    def test_pass_gate_and_model_list_reach_child_command(self):
        models = ('opencode-go/muse-spark-1.3-contributor,opencode-go/deepseek-v4.1-flash,'
                  'basalt/basalt-qwen-dq8')
        self.materialize(dict(self.values, CATALOG_GATE='PASS', MODEL=models))
        self.start(); self.wait_log('chain started')
        cmd = shlex.split((self.root/'child-command.txt').read_text())
        self.assertEqual(cmd[-2:], ['--gate', 'PASS'])
        self.assertEqual(cmd[cmd.index('--model')+1], models)
        self.shim.terminate(); self.finish(0)

    def test_session_permissions_and_local_approval_reach_child(self):
        self.materialize(dict(self.values, CATALOG_GATE='PASS', AUTOMATIC_POLICY='none',
                              LOCAL_APPROVAL='true'))
        self.start()
        self.wait_log('chain started')
        cmd = shlex.split((self.root/'child-command.txt').read_text())
        self.assertEqual(cmd[-6:], ['--automatic-policy', 'none', '--session-api-permissions',
                                    '--local-approval', '--gate', 'PASS'])
        self.shim.terminate()
        self.finish(0)

    def test_invalid_approval_options_refused(self):
        for key, value, message in (
                ('LOCAL_APPROVAL', 'yes', 'invalid local approval setting'),
                ('LOCAL_APPROVAL', 'true', 'local approval requires automatic policy none'),
                ('AUTOMATIC_POLICY', 'automatic', 'invalid automatic policy')):
            with self.subTest(key=key, value=value):
                self.materialize({**self.values, key: value})
                self.start()
                self.finish(78)
                self.assertIn(message, self.log())
                self.assertEqual(self.owned_starts(), [])

    def test_invalid_catalog_gate_refused(self):
        self.materialize(dict(self.values, CATALOG_GATE='OPEN'))
        self.start(); self.finish(78)
        self.assertIn('invalid catalog gate', self.log())
        self.assertEqual(self.owned_starts(), [])

    def test_wrapper_environment_has_password_and_no_argv_or_log_leak(self):
        self.start()
        self.wait_event('gateway', 'ready')
        wrapper_pid = [event['pid'] for event in self.events()
                       if event['role'] == 'wrapper' and event['kind'] == 'start'][0]
        self.assertEqual((self.root/'wrapper-env.txt').read_text(), PASSWORD)
        self.assertEqual((self.root/'opencode-env.txt').read_text(), '')
        self.assertEqual((self.root/'gateway-env.txt').read_text(), '')
        # The log() date subshell must not inherit the wrapper's password.
        self.assertEqual((self.root/'date-env.txt').read_text(), '')
        command = subprocess.run(['/bin/ps', '-p', str(wrapper_pid), '-o', 'command='],
                                 capture_output=True, text=True).stdout
        self.assertNotIn(PASSWORD, command)
        for path in (self.root/'logs').iterdir():
            self.assertNotIn(PASSWORD, path.read_text(errors='replace'), path.name)
        for path in (self.root/'run').glob('*.pid'):
            self.assertNotIn(PASSWORD, path.read_text(), path.name)
        self.shim.terminate()
        self.finish(0)

    def test_traced_run_never_prints_the_password(self):
        # `sh -x` writes to stderr, which launchd captures as a log. The shim
        # disables tracing before it reads the password.
        self.start(('-x',))
        self.wait_event('gateway', 'ready')
        self.shim.terminate()
        self.finish(0)
        log = self.log()
        self.assertIn('+ ', log)
        self.assertNotIn(PASSWORD, log)

    def password_cases(self):
        valid = PASSWORD.encode()
        # Same accepted/refused table as tests/test_opencode_dedicated.py.
        return (
            ('valid newline', valid + b'\n', True),
            ('valid no trailing newline', valid, True),
            ('10 MB', b'A' * 10485760, False),
            ('4096 then extra', b'A' * 4096 + b' bad', False),
            ('4097 bytes', b'A' * 4096 + b'\n', False),
            ('non ascii', b'A' * 40 + b'\xc3\xa9', False),
            ('empty', b'', False),
            ('two trailing newlines', valid + b'\n\n', False),
        )

    def test_password_file_limit_matches_launcher(self):
        original = self.password_file.read_bytes()
        try:
            for name, raw, accepted in self.password_cases():
                with self.subTest(case=name):
                    self.reset_events()
                    self.password_file.write_bytes(raw)
                    self.password_file.chmod(0o600)
                    self.write_scenario(no_ready=True)
                    self.materialize(self.values, timeouts={'READY_TIMEOUT': '0'})
                    self.start(); self.finish(78)
                    if accepted:
                        self.assertNotIn('server password unavailable', self.log())
                        self.assertIn('wrapper READY timeout', self.log())
                    else:
                        self.assertIn('server password unavailable', self.log())
                        self.assertEqual(self.owned_starts(), ['opencode'])
        finally:
            self.password_file.write_bytes(original)
            self.password_file.chmod(0o600)

    def test_shim_password_file_mode_and_missing_refused(self):
        original = self.password_file.read_bytes()
        try:
            for name, action in (
                    ('mode 0644', lambda: self.password_file.chmod(0o644)),
                    ('missing', lambda: self.password_file.unlink())):
                with self.subTest(case=name):
                    action()
                    self.reset_events()
                    self.start(); self.finish(78)
                    self.assertIn('server password unavailable', self.log())
                    self.assertEqual(self.owned_starts(), ['opencode'])
                    self.assertNotIn('wrapper', self.roles('start'))
                    self.password_file.write_bytes(original)
                    self.password_file.chmod(0o600)
        finally:
            self.password_file.write_bytes(original)
            self.password_file.chmod(0o600)

    def test_keys_directory_mode_refused(self):
        (self.root/'keys').chmod(0o755)
        self.addCleanup((self.root/'keys').chmod, 0o700)
        self.start(); self.finish(78)
        self.assertIn('runtime path preflight failed', self.log())
        self.assertEqual(self.owned_starts(), [])

    def test_state_file_mode_refused(self):
        record = self.root/'run/active-release.json'
        record.chmod(0o644)
        self.start(); self.finish(78)
        self.assertIn('runtime path preflight failed', self.log())
        self.assertEqual(self.owned_starts(), [])
        record.chmod(0o600)
        pidfile = self.root/'run/opencode.pid'
        pidfile.write_text('999999')
        pidfile.chmod(0o644)
        self.start(); self.finish(78)
        self.assertIn('runtime path preflight failed', self.log())
        self.assertEqual(self.owned_starts(), [])
        pidfile.unlink()

    def test_private_log_fifo_refused(self):
        os.mkfifo(self.root/'logs/wrapper.out.log', 0o600)
        self.start(); self.finish(78)
        self.assertIn('private log preflight failed', self.log())
        self.assertEqual(self.owned_starts(), [])

    def test_teardown_does_not_signal_foreign_parent(self):
        self.write_scenario(wrong_parent=True)
        self.start(); self.wait_log('chain started')
        gateway_pid = [event['pid'] for event in self.events()
                       if event['role'] == 'gateway' and event['kind'] == 'start'][0]
        self.shim.terminate()
        self.assertEqual(self.shim.wait(20), 78, self.log())
        self.assertIn('gateway ownership unverified; not signalled', self.log())
        self.assertNotIn('gateway exit confirmed', self.log())
        # The gateway is still alive because the shim refused to signal it.
        os.kill(gateway_pid, 0)
        self.assertIsNone(self.dependency.poll())

    def test_opencode_start_failure_cleans_up(self):
        self.write_scenario(fail_start='opencode')
        self.start(); self.finish(78)
        self.assertEqual(self.owned_starts(), ['opencode'])

    def test_opencode_readiness_timeout_cleans_up(self):
        self.write_scenario(no_listener=True)
        self.start(); self.finish(78)
        self.assertIn('dedicated server identity/listener timeout', self.log())
        self.assertNotIn('wrapper', self.roles('start'))

    def test_wrapper_start_failure_cleans_dedicated_server(self):
        self.write_scenario(fail_start='wrapper')
        self.start(); self.finish(78)
        self.assertIn('opencode', self.roles('start'))
        self.assertNotIn('gateway', self.roles('start'))

    def test_wrapper_ready_timeout_cleans_up(self):
        self.write_scenario(no_ready=True)
        self.start(); self.finish(78)
        self.assertIn('wrapper READY timeout', self.log())

    def test_gateway_start_failure_cleans_partial_stack(self):
        self.write_scenario(fail_start='gateway')
        self.start(); self.finish(78)
        self.assertEqual(self.owned_starts(), ['opencode', 'wrapper', 'gateway'])
        self.assertNotIn('chain started', self.log())

    def test_gateway_wrong_health_body_never_ready(self):
        self.write_scenario(bad_health=True)
        self.start(); self.finish(78)
        self.assertIn('gateway health/listener timeout', self.log())

    def test_gateway_health_error_never_ready(self):
        self.write_scenario(health_error=True)
        self.start(); self.finish(78)
        self.assertIn('gateway health/listener timeout', self.log())

    def test_gateway_no_listener_never_ready(self):
        self.write_scenario(gateway_no_listener=True)
        self.start(); self.finish(78)
        self.assertIn('gateway health/listener timeout', self.log())

    def test_gateway_port_owned_by_foreign_pid_never_ready(self):
        self.write_scenario(gateway_foreign_owner=True)
        self.start(); self.finish(78)
        self.assertIn('gateway health/listener timeout', self.log())
        self.assertNotIn('chain started', self.log())

    def test_gateway_wildcard_listener_refused(self):
        self.write_scenario(gateway_wildcard=True)
        self.start(); self.finish(78)
        self.assertIn('gateway health/listener timeout', self.log())
        self.assertNotIn('chain started', self.log())

    def test_opencode_death_during_wrapper_wait_refused_promptly(self):
        self.write_scenario(no_ready=True)
        self.materialize(self.values, timeouts={'READY_TIMEOUT': '10'})
        self.start()
        self.wait_event('wrapper', 'start')
        started = time.monotonic()
        self.write_scenario(die='opencode')
        self.finish(78)
        elapsed = time.monotonic() - started
        self.assertIn('dedicated server exited during wrapper startup', self.log())
        self.assertNotIn('wrapper READY timeout', self.log())
        self.assertNotIn('gateway', self.owned_starts())
        self.assertLess(elapsed, 5.0)

    def test_interrupt_during_opencode_wait(self):
        self.write_scenario(no_listener=True)
        self.start(); self.wait_event('opencode', 'start')
        self.shim.terminate(); self.finish(0)

    def test_interrupt_during_wrapper_wait(self):
        self.write_scenario(no_ready=True)
        # Generous READY timeout: under full-suite load the fake wrapper
        # can take >2s to signal readiness; this test is about SIGINT
        # handling, not the timeout path (covered separately).
        self.materialize(self.values, timeouts={'READY_TIMEOUT': '30'})
        self.start(); self.wait_event('wrapper', 'ready')
        self.shim.send_signal(signal.SIGINT); self.finish(0)

    def test_interrupt_during_gateway_wait(self):
        self.write_scenario(bad_health=True)
        self.start(); self.wait_event('gateway', 'ready')
        self.shim.terminate(); self.finish(0)

    def test_foreign_listener_on_server_port_refused_and_not_signalled(self):
        self.write_scenario(foreign_listener=True)
        # The fake tools would accept this foreign PID's uid and command: only
        # the shim's "listener PID equals my owned child" rule may refuse it.
        fake_ps = [str(self.root/'bin/ps'), '-p', str(self.dependency.pid), '-o']
        uid = subprocess.run(fake_ps+['uid='], env=self.env, capture_output=True, text=True)
        command = subprocess.run(fake_ps+['command='], env=self.env, capture_output=True, text=True)
        self.assertEqual(int(uid.stdout), os.getuid())
        self.assertEqual(command.stdout.strip(),
                         str(self.binary)+' serve --hostname 127.0.0.1 --port '+str(self.server_port))
        self.start(); self.finish(78)
        self.assertIn('dedicated server identity/listener timeout', self.log())
        self.assertIsNone(self.dependency.poll())

    def test_mapped_executable_mismatch_refused(self):
        self.write_scenario(wrong_mapped=True)
        self.start(); self.finish(78)
        self.assertIn('dedicated server identity/listener timeout', self.log())
        self.assertNotIn('chain started', self.log())

    def test_server_uid_mismatch_refused(self):
        self.write_scenario(wrong_uid=True)
        self.start(); self.finish(78)
        self.assertIn('dedicated server identity/listener timeout', self.log())
        self.assertNotIn('chain started', self.log())

    def test_wildcard_listener_refused(self):
        self.write_scenario(wildcard=True)
        self.start(); self.finish(78)
        self.assertIn('dedicated server identity/listener timeout', self.log())

    def test_ambiguous_listener_refused(self):
        self.write_scenario(ambiguous_listener=True)
        self.start(); self.finish(78)

    def test_command_mismatch_refused(self):
        self.write_scenario(wrong_command=True)
        self.start(); self.finish(78)
        self.assertIn('dedicated server identity/listener timeout', self.log())

    def test_hash_mismatch_refused(self):
        self.binary.write_text('changed')
        self.start(); self.finish(78)
        self.assertIn('dedicated server identity/listener timeout', self.log())

    def test_optimized_environment_rejects_wrong_command(self):
        self.optimize_python('environment'); self.write_scenario(wrong_command=True)
        self.start(); self.finish(78, timeout=45)
        self.assertEqual(self.owned_starts(), ['opencode'])
        self.assertIn('dedicated server identity/listener timeout', self.log())

    def test_optimized_interpreter_rejects_wrong_command(self):
        self.optimize_python('interpreter'); self.write_scenario(wrong_command=True)
        self.start(); self.finish(78, timeout=45)
        self.assertIn('dedicated server identity/listener timeout', self.log())

    def test_optimized_environment_rejects_unsafe_runtime_directory(self):
        self.optimize_python('environment'); (self.root/'run').chmod(0o755)
        self.start(); self.finish(78, timeout=45)
        self.assertEqual(self.owned_starts(), [])
        self.assertIn('runtime path preflight failed', self.log())

    def test_optimized_interpreter_rejects_hash_mismatch(self):
        self.optimize_python('interpreter'); self.binary.write_text('changed')
        self.start(); self.finish(78, timeout=45)
        self.assertIn('dedicated server identity/listener timeout', self.log())

    def optimize_python(self, mode):
        if mode == 'environment':
            self.env['PYTHONOPTIMIZE'] = '1'
        else:
            # Optimization enforced by interpreter argv, independent of env.
            launcher = self.root/'python-optimized'
            launcher.write_text('#!/bin/sh\nexec '+shlex.quote(sys.executable)+' -O "$@"\n')
            launcher.chmod(0o700)
            text = re.sub(r'^PY=.*$', lambda _: 'PY='+shlex.quote(str(launcher)),
                          self.materialized.read_text(), flags=re.MULTILINE)
            self.materialized.write_text(text)

    def test_pidfiles_removed_after_owned_death(self):
        self.start(); self.wait_log('chain started')
        self.write_scenario(die='opencode')
        self.finish(70, timeout=45)
        self.assertEqual(sorted(path.name for path in (self.root/'run').glob('*.pid')), [])

    def test_pidfiles_removed_after_cleanup_refusal(self):
        # A refusal after every child was started still removes each pidfile
        # whose child the cleanup confirmed stopped.
        self.write_scenario(gateway_no_listener=True)
        self.start(); self.finish(78)
        self.assertEqual(self.owned_starts(), ['opencode', 'wrapper', 'gateway'])
        self.assertEqual(sorted(path.name for path in (self.root/'run').glob('*.pid')), [])

    def test_replaced_pidfile_content_is_not_deleted(self):
        self.start(); self.wait_log('chain started')
        path = self.write_pidfile('gateway.pid', self.dependency.pid)
        self.shim.terminate()
        self.finish(0)
        self.assertEqual(path.read_text(), str(self.dependency.pid))

    def test_stale_recorded_pid_is_ignored_and_overwritten(self):
        for name, role in (('opencode.pid', 'opencode'),
                           ('wrapper.pid', 'wrapper'), ('gateway.pid', 'gateway')):
            with self.subTest(pidfile=name):
                self.reset_events()
                self.set_ps_overrides({})
                unrelated = self.live_unrelated()
                self.write_pidfile(name, unrelated.pid)
                self.start(); self.wait_log('chain started')
                self.assertIn('stale pidfile %s (pid %d is not a chain process); ignoring'
                              % (name, unrelated.pid), self.log())
                self.assertIsNone(unrelated.poll(), 'unrelated process was killed')
                started = [event['pid'] for event in self.events()
                           if event['role'] == role and event['kind'] == 'start'][-1]
                self.assertEqual(int((self.root/'run'/name).read_text()), started)
                self.shim.terminate(); self.finish(0)
                self.assertIsNone(unrelated.poll(), 'unrelated process was killed')
                self.assertEqual(
                    sorted(path.name for path in (self.root/'run').glob('*.pid')), [])

    def test_genuine_duplicate_recorded_pid_refused_without_signalling_it(self):
        commands = {
            'opencode.pid': lambda: (str(self.binary)+' serve --hostname 127.0.0.1'
                                     ' --port '+str(self.server_port)),
            'wrapper.pid': lambda: self.wrapper_command(self.root),
            'gateway.pid': lambda: (sys.executable+' -m hina_opencode_worker.mcp_http_gateway'
                                    ' --config '+str(self.gateway_config)),
        }
        for name, make_command in commands.items():
            with self.subTest(pidfile=name):
                self.reset_events()
                unrelated = self.live_unrelated()
                self.set_ps_overrides({str(unrelated.pid): {
                    'uid': os.getuid(), 'command': make_command()}})
                path = self.write_pidfile(name, unrelated.pid)
                self.start(); self.finish(78)
                self.assertIn('existing recorded process alive; refusing duplicate', self.log())
                self.assertEqual(self.owned_starts(), [])
                self.assertIsNone(unrelated.poll(), 'recorded process was signalled')
                self.assertEqual(path.read_text(), str(unrelated.pid))
                self.set_ps_overrides({})

    def test_opencode_pid_launcher_command_is_ours(self):
        unrelated = self.live_unrelated()
        self.set_ps_overrides({str(unrelated.pid): {
            'uid': os.getuid(), 'command': sys.executable+' '+str(self.launcher)}})
        self.write_pidfile('opencode.pid', unrelated.pid)
        self.start(); self.finish(78)
        self.assertIn('existing recorded process alive; refusing duplicate', self.log())
        self.assertEqual(self.owned_starts(), [])
        self.assertIsNone(unrelated.poll())

    def test_wrapper_pid_from_previous_release_is_ours(self):
        unrelated = self.live_unrelated()
        previous = self.root/'old-release'
        command = (sys.executable+' '
                   + str(previous/'experiments/m4/a2/supervise_run.py')
                   + ' run --root '+str(self.root)+' --child-cmd x')
        self.set_ps_overrides({str(unrelated.pid): {
            'uid': os.getuid(), 'command': command}})
        self.write_pidfile('wrapper.pid', unrelated.pid)
        self.start(); self.finish(78)
        self.assertIn('existing recorded process alive; refusing duplicate', self.log())
        self.assertEqual(self.owned_starts(), [])
        self.assertIsNone(unrelated.poll())

    def assert_stale_command(self, name, command):
        unrelated = self.live_unrelated()
        self.set_ps_overrides({str(unrelated.pid): {'command': command}})
        self.write_pidfile(name, unrelated.pid)
        self.start(); self.wait_log('chain started')
        self.assertIn('stale pidfile %s (pid %d is not a chain process); ignoring'
                      % (name, unrelated.pid), self.log())
        self.assertNotIn('refusing duplicate', self.log())
        self.shim.terminate(); self.finish(0)
        self.assertIsNone(unrelated.poll())

    def wrapper_command(self, root):
        return (sys.executable+' '+str(self.release/'experiments/m4/a2/supervise_run.py')
                +' run --root '+str(root)+' --child-cmd x')

    def test_recorded_wrapper_with_different_root_is_stale(self):
        self.assert_stale_command('wrapper.pid', self.wrapper_command(self.root.parent/'other-root'))

    def test_recorded_wrapper_with_root_prefix_is_stale(self):
        self.assert_stale_command('wrapper.pid', self.wrapper_command(str(self.root)+'-muse-slice'))

    def test_recorded_gateway_with_different_config_is_stale(self):
        self.assert_stale_command('gateway.pid', sys.executable+' -m hina_opencode_worker.mcp_http_gateway'
                                  ' --config '+str(self.gateway_config.with_name('other.json')))

    def test_recorded_pid_with_another_uid_is_stale(self):
        unrelated = self.live_unrelated()
        command = (str(self.binary)+' serve --hostname 127.0.0.1'
                   ' --port '+str(self.server_port))
        self.set_ps_overrides({str(unrelated.pid): {
            'uid': os.getuid()+1, 'command': command}})
        self.write_pidfile('opencode.pid', unrelated.pid)
        self.start(); self.wait_log('chain started')
        self.assertIn('stale pidfile opencode.pid (pid %d is not a chain process); ignoring'
                      % unrelated.pid, self.log())
        self.assertIsNone(unrelated.poll())
        self.shim.terminate(); self.finish(0)

    def test_recorded_pid_with_binary_prefix_but_wrong_command_is_stale(self):
        # A prefix match on the binary path is not enough: only the exact
        # dedicated-server command (or the launcher) identifies our process.
        unrelated = self.live_unrelated()
        self.set_ps_overrides({str(unrelated.pid): {
            'uid': os.getuid(),
            'command': str(self.binary)+' run --not-the-server'}})
        self.write_pidfile('opencode.pid', unrelated.pid)
        self.start(); self.wait_log('chain started')
        self.assertIn('stale pidfile opencode.pid (pid %d is not a chain process); ignoring'
                      % unrelated.pid, self.log())
        self.assertIsNone(unrelated.poll())
        self.shim.terminate(); self.finish(0)

    def test_optimized_decisions_for_stale_and_duplicate_pids(self):
        server_command = (str(self.binary)+' serve --hostname 127.0.0.1'
                          ' --port '+str(self.server_port))
        for mode in ('environment', 'interpreter'):
            for case in ('stale', 'duplicate'):
                with self.subTest(mode=mode, case=case):
                    self.reset_events()
                    self.set_ps_overrides({})
                    self.env.pop('PYTHONOPTIMIZE', None)
                    if mode == 'environment':
                        self.optimize_python('environment')
                    else:
                        self.optimize_python('interpreter')
                    unrelated = self.live_unrelated()
                    if case == 'stale':
                        self.write_pidfile('opencode.pid', unrelated.pid)
                        self.start(); self.wait_log('chain started')
                        self.assertIn('stale pidfile opencode.pid', self.log())
                        self.assertIsNone(unrelated.poll())
                        self.shim.terminate(); self.finish(0)
                    else:
                        self.set_ps_overrides({str(unrelated.pid): {
                            'uid': os.getuid(), 'command': server_command}})
                        self.write_pidfile('opencode.pid', unrelated.pid)
                        self.start(); self.finish(78)
                        self.assertIn('existing recorded process alive', self.log())
                        self.assertEqual(self.owned_starts(), [])
                        self.assertIsNone(unrelated.poll())
                        self.set_ps_overrides({})

    def test_unsafe_pidfile_link_is_not_overwritten(self):
        sentinel = self.root/'sentinel'
        sentinel.write_text('preserve me')
        (self.root/'run/wrapper.pid').symlink_to(sentinel)
        self.start(); self.finish(78)
        self.assertEqual(sentinel.read_text(), 'preserve me')
        self.assertIn('runtime path preflight failed', self.log())

    def test_opencode_death_stops_the_chain(self):
        self.start(); self.wait_log('chain started')
        self.write_scenario(die='opencode')
        self.finish(70, timeout=45)
        self.assertIn('owned process exited; stopping chain', self.log())

    def test_wrapper_death_stops_the_chain(self):
        self.start(); self.wait_log('chain started')
        self.write_scenario(die='wrapper')
        self.finish(70, timeout=45)
        self.assertIn('owned process exited; stopping chain', self.log())

    def test_gateway_death_stops_the_chain(self):
        self.start(); self.wait_log('chain started')
        self.write_scenario(die='gateway')
        self.finish(70, timeout=45)
        self.assertIn('owned process exited; stopping chain', self.log())

    def test_term_survivor_is_not_clean_stop_and_pid_retained(self):
        self.write_scenario(ignore_term='gateway')
        self.start(); self.wait_log('chain started')
        gateway_pid = [event['pid'] for event in self.events()
                       if event['role'] == 'gateway' and event['kind'] == 'start'][0]
        self.shim.terminate()
        self.assertEqual(self.shim.wait(20), 78, self.log())
        os.kill(gateway_pid, 0)
        self.assertEqual(int((self.root/'run/gateway.pid').read_text()), gateway_pid)
        self.assertNotIn('owned chain stopped cleanly', self.log())
        self.assertIn('cleanup incomplete', self.log())
        self.assertIsNone(self.dependency.poll())

    def test_unresolved_placeholder_refused(self):
        for key in ('GATEWAY_CONFIG', 'CATALOG_GATE', 'LOCAL_APPROVAL'):
            with self.subTest(key=key):
                values = self.values.copy()
                del values[key]
                self.materialize(values)
                self.start(); self.finish(78, timeout=45)
                self.assertEqual(self.owned_starts(), [])
                self.assertIn('unresolved installation input', self.log())

    def test_shim_has_no_foreign_process_control(self):
        text = DRAFT.read_text()
        for token in ('pgrep', 'pkill', 'killall', '49374', '8899',
                      'tunnel_guard', 'tunnel_endpoint', 'FpFn',
                      'export OPENCODE_PASSWORD'):
            self.assertNotIn(token, text)
        for token in ('OPENCODE_LAUNCHER', 'OPENCODE_PASSWORD',
                      'opencode-dedicated.out.log', 'mcp-http-gateway.out.log'):
            self.assertIn(token, text)

    def test_plist_is_login_only_and_covers_three_term_graces(self):
        data = plistlib.loads(PLIST.read_bytes())
        self.assertEqual(data['LimitLoadToSessionType'], ['Aqua'])
        self.assertEqual(data['EnvironmentVariables']['M4_A3_LIVE'], '1')
        self.assertEqual(data['Umask'], 63)
        self.assertFalse(data['KeepAlive']['SuccessfulExit'])
        self.assertEqual(data['ThrottleInterval'], 30)
        self.assertNotIn('UserName', data)
        self.assertGreaterEqual(data['ExitTimeOut'], 3 * 15 + 5)
        check = subprocess.run(['/bin/sh', str(DRAFT), '--check'], capture_output=True, text=True)
        self.assertEqual(check.returncode, 0)
        self.assertIn('unbounded', check.stdout)
        self.assertIn('dedicated', check.stdout)
        self.assertIn('never inspected or signalled', check.stdout)


if __name__ == '__main__':
    unittest.main()
