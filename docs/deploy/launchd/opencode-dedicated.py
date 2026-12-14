"""Start the worker's own dedicated OpenCode server; no supervision loop.

ADR-004: the worker launches and owns ONE OpenCode server on its own loopback
port. This launcher never looks for, adopts, signals or reconfigures any other
OpenCode process (the Desktop bundle, the shared service, other agents'
--stdio servers); it only refuses when its own port is already taken.

Install only after review. The server password comes from a private file and is
passed only through the environment; it is never printed, passed in argv,
logged or copied. launchd (or the shim) owns the exec'd PID, and this launcher
signals nothing.
"""
import fcntl
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys

HOME = Path('/Users/example')
ROOT = HOME / 'Library/Application Support/HinaOpenCodeWorker'
BINARY = HOME / '.opencode/bin/opencode'
DIGEST = '4f257ba99f62159f66a449b3142b094789a65b24cdfc6954aecb4d707dd3bd05'
HOST = '127.0.0.1'
PORT = 48374
PASSWORD_FILE = ROOT / 'keys/opencode-server-password'
PATH = '/opt/anaconda3/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin'
PASSWORD_MIN_LENGTH = 32
PASSWORD_LIMIT = 4096

# Fixed, non-secret refusal reasons. The stderr line prints only the code, so an
# operator can tell a permanent refusal from a transient one without a path, a
# file content, an exception message or the password ever reaching the log.
REASON_CODES = ('arguments', 'runtime-dir', 'binary', 'password-file',
                'port-busy', 'port-check', 'lock-held', 'exec', 'unexpected')
REFUSAL = ('OpenCode dedicated start refused or failed; '
           'operator review required [reason=%s]')


class Refusal(Exception):
    """A refusal carrying one fixed reason code from REASON_CODES."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def owned_file(path, flags=os.O_RDONLY, mode=0o600):
    if path.resolve() != path:
        raise ValueError('noncanonical path')
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, mode)
    try:
        info = os.fstat(fd)
        if not (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == mode):
            raise ValueError('unsafe file')
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_limited(fd, limit):
    """Read at most limit+1 bytes from a validated descriptor.

    Short reads are retried so a large file is detected instead of being
    silently truncated to the first buffer."""
    chunks = []
    remaining = limit + 1
    while remaining > 0:
        chunk = os.read(fd, remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b''.join(chunks)


def read_password():
    """The password value never leaves this process except as an env value."""
    fd = owned_file(PASSWORD_FILE)
    try:
        raw = read_limited(fd, PASSWORD_LIMIT)
    finally:
        os.close(fd)
    if len(raw) > PASSWORD_LIMIT:
        raise ValueError('unsafe server password')
    try:
        value = raw.decode('ascii')
    except UnicodeDecodeError:
        raise ValueError('unsafe server password') from None
    if value.endswith('\n'):
        value = value[:-1]
    if (len(value) < PASSWORD_MIN_LENGTH or not value.isprintable()
            or any(char.isspace() for char in value)):
        raise ValueError('unsafe server password')
    return value


def preflight():
    try:
        for path in (ROOT, ROOT / 'launchd', ROOT / 'keys'):
            info = path.lstat()
            if not (path.resolve() == path and stat.S_ISDIR(info.st_mode)
                    and info.st_uid == os.getuid()
                    and stat.S_IMODE(info.st_mode) == 0o700):
                raise ValueError('unsafe runtime directory')
    except Exception:
        raise Refusal('runtime-dir') from None
    try:
        with os.fdopen(owned_file(BINARY, mode=0o755), 'rb') as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != DIGEST:
                raise ValueError('binary changed')
    except Exception:
        raise Refusal('binary') from None
    try:
        password = read_password()
    except Exception:
        raise Refusal('password-file') from None
    try:
        result = subprocess.run(
            ['/usr/sbin/lsof', '-nP', '-iTCP:' + str(PORT), '-sTCP:LISTEN', '-Fp'],
            capture_output=True, timeout=5)
    except subprocess.TimeoutExpired:
        raise Refusal('port-check') from None
    except Exception:
        raise Refusal('port-check') from None
    # Any listener, tool error, unexpected stderr or timeout is a refusal.
    # A process found here is never adopted, signalled or terminated.
    if result.returncode == 0 and result.stdout and not result.stderr:
        raise Refusal('port-busy')
    if result.returncode != 1 or result.stdout or result.stderr:
        raise Refusal('port-check')
    try:
        lock = owned_file(ROOT / 'launchd/opencode-dedicated.lock', os.O_RDWR | os.O_CREAT)
    except Exception:
        raise Refusal('lock-held') from None
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Inherited across exec: a second launcher is refused while the server
        # started by this one is still alive.
        os.set_inheritable(lock, True)
        return lock, password
    except BlockingIOError:
        os.close(lock)
        raise
    except Exception:
        os.close(lock)
        raise Refusal('lock-held') from None


def refuse(code):
    print(REFUSAL % code, file=sys.stderr)
    return 78


def main():
    os.umask(0o077)
    lock = None
    try:
        if len(sys.argv) != 1:
            raise Refusal('arguments')
        lock, password = preflight()
    except Refusal as refusal:
        return refuse(refusal.code)
    except BlockingIOError:
        return refuse('lock-held')
    except Exception:
        return refuse('unexpected')
    try:
        os.chdir(HOME)
    except Exception:
        os.close(lock)
        return refuse('unexpected')
    # Explicit environment: no inherited OPENCODE_*, XDG_* or credential
    # variables. Existing config and auth remain the authority.
    env = {'HOME': str(HOME), 'PATH': PATH, 'LANG': 'en_US.UTF-8',
           'OPENCODE_SERVER_PASSWORD': password}
    try:
        os.execve(BINARY, [str(BINARY), 'serve', '--hostname', HOST,
                           '--port', str(PORT)], env)
    except OSError:
        os.close(lock)
        return refuse('exec')
    except Exception:
        os.close(lock)
        return refuse('unexpected')
    # A real execve never returns here; only a test double can. Keep the
    # historical behaviour and print nothing in that case.
    return None


if __name__ == '__main__':
    sys.exit(main())
