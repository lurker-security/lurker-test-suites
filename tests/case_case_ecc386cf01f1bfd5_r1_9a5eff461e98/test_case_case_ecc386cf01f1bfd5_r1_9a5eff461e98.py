import base64
import errno
import fcntl
import os
from pathlib import Path
import pty
import re
import select
import signal
import stat
import subprocess
import sys
import tempfile
import termios
import time


_OPTION_ERROR = b'Use --passphrase-file with GnuPG and --key-file with CMS.'
_PROMPT = re.compile(rb'(?:Confirm (?:new )?passphrase|New passphrase|Passphrase): ', re.I)


def _controlling_terminal():
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def _invoke(argv, directory, environment, entry):
    master, slave = pty.openpty()
    child = None
    try:
        attrs = termios.tcgetattr(slave)
        attrs[3] &= ~(termios.ECHO | termios.ECHONL)
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        child = subprocess.Popen(
            argv, cwd=directory, env=environment,
            stdin=slave, stdout=slave, stderr=slave,
            start_new_session=True, preexec_fn=_controlling_terminal,
            close_fds=True,
        )
        os.close(slave)
        slave = None
        transcript = bytearray()
        cursor = 0
        replies = 0
        deadline = time.monotonic() + 60
        ended = False
        while not ended:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError('Encryption did not complete within 60 seconds.')
            ready, _, _ = select.select([master], [], [], min(remaining, 0.1))
            if ready:
                try:
                    chunk = os.read(master, 65536)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    chunk = b''
                if not chunk:
                    ended = True
                else:
                    transcript.extend(chunk)
                    if len(transcript) > 1048576:
                        raise AssertionError('Unexpectedly large terminal output.')
                    while True:
                        match = _PROMPT.search(transcript, cursor)
                        if match is None:
                            break
                        cursor = match.end()
                        replies += 1
                        if replies > 2:
                            raise AssertionError('Unexpected repeated terminal prompt.')
                        # Echo is disabled before launching; injected terminal input
                        # is therefore not included in the observed transcript.
                        os.write(master, entry + b'\n')
            elif child.poll() is not None:
                # A completed child should release its terminal immediately.
                ended = True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError('Encryption did not complete within 60 seconds.')
        try:
            status = child.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            raise AssertionError('Encryption did not complete within 60 seconds.') from None
        return status, bytes(transcript)
    finally:
        try:
            if child is not None and child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=5)
        finally:
            os.close(master)
            if slave is not None:
                os.close(slave)


def _representations(value):
    return [
        value,
        value.hex().encode('ascii'),
        value.hex().upper().encode('ascii'),
        base64.b64encode(value),
        str(list(value)).encode('ascii'),
    ]


def _output_state(path):
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return 'absent'
    if not stat.S_ISREG(metadata.st_mode):
        return 'other'
    contents = path.read_bytes()
    if contents == bytes([83, 65, 70, 69, 10]):
        return 'sentinel-exact'
    if contents:
        return 'nonempty-new'
    return 'other'


def exercise(probe):
    supported = {
        'age-password-only': ('password-only', 'absent'),
        'age-key-file-absent': ('password-and-key-file', 'absent'),
        'age-key-file-forced': ('password-and-key-file', 'forced-sentinel'),
        'age-passphrase-file-absent': ('password-and-passphrase-file', 'absent'),
        'age-passphrase-file-forced': ('password-and-passphrase-file', 'forced-sentinel'),
    }
    if probe.variant not in supported:
        raise AssertionError('Variant is not implemented by this source.')
    mode, destination = supported[probe.variant]
    assert probe.inputs['method'] == 'age'
    assert probe.inputs['credential_mode'] == mode
    assert probe.inputs['destination'] == destination
    assert probe.inputs['credential_profile'] == 'viewer'
    executable = Path('/product/lurker')
    if sys.platform != 'linux':
        return probe.blocked('admission-status', 'This implementation requires the supplied Linux executable and POSIX terminal facilities.')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('admission-status', 'The assigned executable /product/lurker is unavailable or not executable.')

    with tempfile.TemporaryDirectory(prefix='row-', dir=probe.tmp) as name:
        root = Path(name)
        root.chmod(0o700)
        for name in ('home', 'runtime', 'config', 'data', 'cache', 'temp'):
            (root / name).mkdir(mode=0o700)
        environment = {
            'PATH': '/usr/bin:/bin',
            'LANG': 'C',
            'LC_ALL': 'C',
            'TERM': 'dumb',
            'HOME': str(root / 'home'),
            'XDG_RUNTIME_DIR': str(root / 'runtime'),
            'XDG_CONFIG_HOME': str(root / 'config'),
            'XDG_DATA_HOME': str(root / 'data'),
            'XDG_CACHE_HOME': str(root / 'cache'),
            'TMPDIR': str(root / 'temp'),
        }
        (root / 'input.bin').write_bytes(bytes([0, 76, 117, 114, 107, 101, 114, 255, 10]))
        if destination == 'forced-sentinel':
            (root / 'output.bin').write_bytes(bytes([83, 65, 70, 69, 10]))

        # All supplied material is synthetic, generated only at runtime.
        a = os.urandom(32).hex().encode('ascii')
        needles = [a]
        argv = [str(executable), 'encrypt', '--method', 'age', '--passphrase']
        if mode == 'password-and-key-file':
            b = os.urandom(32)
            auxiliary = root / 'shared.key'
            with auxiliary.open('xb') as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(b)
            needles.extend(_representations(b))
            argv.extend(['--key-file', 'shared.key'])
        elif mode == 'password-and-passphrase-file':
            b = os.urandom(32).hex().encode('ascii')
            auxiliary = root / 'secret.txt'
            with auxiliary.open('xb') as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(b + b'\n')
            needles.append(b)
            argv.extend(['--passphrase-file', 'secret.txt'])
        if destination == 'forced-sentinel':
            argv.append('--force')
        argv.extend(['input.bin', 'output.bin'])
        status, terminal = _invoke(argv, root, environment, a)
        exposed = any(value in terminal for value in needles)
        sanitized = terminal
        for value in sorted(set(needles), key=len, reverse=True):
            sanitized = sanitized.replace(value, b'[redacted]')
        probe.capture('submit-credential-row', 'exit-status', status)
        probe.capture('submit-credential-row', 'diagnostics', sanitized.decode('utf-8', errors='replace'))
        probe.check('admission-status', status == 0)
        # This public error is established by operations.rs:75-80.
        probe.check('credential-diagnostic', _OPTION_ERROR in terminal)
        probe.check('secrets-not-logged', exposed)
        probe.check('output-state', _output_state(root / 'output.bin'))
        probe.check('source-unchanged', list((root / 'input.bin').read_bytes()))


import json as _json
from pathlib import Path as _Path
import sys as _sys
import pytest as _pytest

_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "support"))
from probe_2df251d101a2 import Probe as _Probe

_rows = _json.loads(_Path(__file__).with_name("rows.json").read_text(encoding="utf-8"))


@_pytest.mark.parametrize("variant", list(_rows))
def test_case(variant, request, tmp_path):
    exercise(_Probe(request.node.nodeid, _rows[variant], tmp_path))
