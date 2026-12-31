import errno
import fcntl
import os
import pty
import re
import secrets
import select
import signal
import stat
import subprocess
import tempfile
import termios
import time
from pathlib import Path


class TerminalChild:
    def __init__(self, executable, directory, environment):
        self.master = None
        self.slave = None
        self.process = None
        self.data = bytearray()
        self.cursor = 0
        self.eof = False
        try:
            self.master, self.slave = pty.openpty()
            self._disable_echo()
            slave = self.slave

            def controlling_terminal():
                fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

            self.process = subprocess.Popen(
                [str(executable), 'encrypt', '--method', 'age', '--passphrase',
                 'input.bin', 'output.bin'],
                cwd=directory, env=environment,
                stdin=slave, stdout=slave, stderr=slave,
                start_new_session=True, preexec_fn=controlling_terminal,
                close_fds=True)
        except BaseException:
            self.close()
            raise

    def _disable_echo(self):
        attributes = termios.tcgetattr(self.slave)
        attributes[3] &= ~(termios.ECHO | termios.ECHONL)
        termios.tcsetattr(self.slave, termios.TCSANOW, attributes)

    def pump(self, duration):
        if self.eof:
            time.sleep(min(duration, 0.01))
            return
        ready, _, _ = select.select([self.master], [], [], duration)
        if not ready:
            return
        try:
            chunk = os.read(self.master, 65536)
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            chunk = b''
        if chunk:
            self.data.extend(chunk)
        else:
            self.eof = True

    def prompt(self, confirmation, deadline):
        # Recognize semantic prompt terms, not an exact prompt spelling.
        pattern = re.compile(
            rb'([^\r\n:]{0,180}(?:passphrase|password|secret)[^\r\n:]{0,180}:\s*)',
            re.IGNORECASE)
        while time.monotonic() < deadline:
            segment = bytes(self.data[self.cursor:])
            for match in pattern.finditer(segment):
                text = match.group(1).lower()
                is_confirmation = bool(re.search(rb'confirm|repeat|re.?enter|again', text))
                if is_confirmation == confirmation:
                    self.cursor += match.end()
                    return
            if self.process.poll() is not None:
                raise AssertionError('Encryption exited before the required terminal checkpoint')
            self.pump(0.05)
        raise AssertionError('Timed out awaiting the required terminal checkpoint')

    def respond(self, value):
        # Harness-injected terminal echoes are excluded from diagnostic evidence.
        self._disable_echo()
        response = value + b'\n'
        if os.write(self.master, response) != len(response):
            raise AssertionError('Incomplete terminal response')

    def finish(self, deadline):
        while self.process.poll() is None:
            if time.monotonic() >= deadline:
                raise AssertionError('Encryption did not exit within the completion budget')
            self.pump(0.05)
        status = self.process.wait(timeout=2)
        # The parent retains the slave for echo control; drain available output
        # rather than waiting for terminal EOF.
        while select.select([self.master], [], [], 0.05)[0] and not self.eof:
            self.pump(0)
        return status

    def close(self):
        try:
            if self.process is not None:
                try:
                    os.killpg(self.process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    self.process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(self.process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    self.process.wait(timeout=3)
        finally:
            for descriptor in (self.master, self.slave):
                if descriptor is not None:
                    os.close(descriptor)
            self.master = None
            self.slave = None
            self.data.clear()


def classify_output(path):
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return 'absent'
    if not stat.S_ISREG(metadata.st_mode):
        return 'other'
    contents = path.read_bytes()
    return 'nonempty-regular-file' if contents else 'empty-regular-file'


def exercise(probe):
    if probe.variant not in ('confirmation-matches', 'confirmation-mismatch'):
        raise AssertionError('Unbound variant')
    executable = Path(probe.product)
    if executable.is_dir():
        executable = executable / 'lurker'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('checkpoint-output-absent', 'Assigned native lurker executable is unavailable')
    try:
        master, slave = pty.openpty()
        os.close(master)
        os.close(slave)
    except OSError:
        return probe.blocked('checkpoint-output-absent', 'A usable local pseudo-terminal is unavailable')

    with tempfile.TemporaryDirectory(prefix='confirmation-', dir=probe.tmp) as temporary:
        root = Path(temporary)
        os.chmod(root, 0o700)
        for name in ('home', 'config', 'cache', 'runtime', 'temp'):
            (root / name).mkdir(mode=0o700)
        environment = {
            'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C', 'TERM': 'dumb',
            'HOME': str(root / 'home'), 'XDG_CONFIG_HOME': str(root / 'config'),
            'XDG_CACHE_HOME': str(root / 'cache'),
            'XDG_RUNTIME_DIR': str(root / 'runtime'), 'TMPDIR': str(root / 'temp')}
        original = bytes([0, 76, 117, 114, 107, 101, 114, 255, 10])
        source = root / 'input.bin'
        output = root / 'output.bin'
        source.write_bytes(original)
        # Disposable, runtime-only synthetic values for the viewer profile.
        first = secrets.token_urlsafe(32).encode('ascii')
        different = secrets.token_urlsafe(32).encode('ascii')
        while different == first:
            different = secrets.token_urlsafe(32).encode('ascii')
        child = None
        try:
            started = time.monotonic()
            child = TerminalChild(executable.resolve(), root, environment)
            child.prompt(False, started + 30)
            child.respond(first)
            child.prompt(True, started + 30)
            probe.capture('start-and-check-unconfirmed-state', 'confirmation-pending', True)
            probe.check('checkpoint-output-absent', os.path.lexists(output))
            probe.check('checkpoint-input-preserved', list(source.read_bytes()))
            if child.process.poll() is not None:
                raise AssertionError('Encryption exited while confirmation was unanswered')
            confirmation = first if probe.variant == 'confirmation-matches' else different
            child.respond(confirmation)
            status = child.finish(time.monotonic() + 60)
            probe.capture('complete-and-inspect', 'exit-status', status)
            disclosed = any(value in child.data for value in (first, confirmation))
            probe.check('completion-status', status == 0)
            probe.check('final-output-state', classify_output(output))
            probe.check('final-input-preserved', list(source.read_bytes()))
            probe.check('no-secret-disclosure', disclosed)
        finally:
            try:
                if child is not None:
                    child.close()
            finally:
                first = different = b''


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
