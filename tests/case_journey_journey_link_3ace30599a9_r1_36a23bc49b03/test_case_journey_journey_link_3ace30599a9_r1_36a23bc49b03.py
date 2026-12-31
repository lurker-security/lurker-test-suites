import errno
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import tempfile
import time

try:
    import fcntl
    import pty
    import termios
except ImportError:
    fcntl = pty = termios = None


class Terminal:
    def __init__(self, master, child):
        self.master = master
        self.child = child
        self.data = bytearray()
        self.eof = False
        self.cursor = 0
        self.sent = 0

    def pump(self, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError('Timed out waiting for the product terminal')
        ready, _, _ = select.select([self.master], [], [], min(remaining, 0.1))
        if not ready:
            return
        try:
            chunk = os.read(self.master, 65536)
        except OSError as exc:
            if exc.errno != errno.EIO:
                raise
            chunk = b''
        if not chunk:
            self.eof = True
            return
        self.data.extend(chunk)
        if len(self.data) > 1048576:
            raise AssertionError('Product terminal exceeded the bounded observation buffer')

    def prompt(self, confirmation, deadline):
        while True:
            tail = bytes(self.data[self.cursor:])
            plain = re.sub(rb'\x1b\[[0-?]*[ -/]*[@-~]', b'', tail)
            match = re.search(
                rb'(?im)([^\r\n]*(?:passphrase|password)[^\r\n]*[:?])[ \t]*$',
                plain,
            )
            if match:
                line = match.group(1)
                repeated = bool(re.search(rb'confirm|repeat|re[- ]?enter|again', line, re.I))
                if repeated != confirmation:
                    raise AssertionError('Unexpected terminal prompt order')
                self.cursor = len(self.data)
                return line
            if self.eof or self.child.poll() is not None:
                raise AssertionError('Product exited before the required terminal checkpoint')
            self.pump(deadline)

    def submit(self, slave, value):
        flags = termios.tcgetattr(slave)
        if flags[3] & termios.ECHO:
            raise AssertionError('Terminal input echo is enabled; response was not submitted')
        payload = value + b'\n'
        offset = 0
        while offset < len(payload):
            offset += os.write(self.master, payload[offset:])
        self.sent += 1

    def finish(self, deadline):
        while not self.eof:
            self.pump(deadline)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError('Product did not complete within the assigned deadline')
        try:
            return self.child.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            raise AssertionError('Product did not complete within the assigned deadline') from None


def inspect_output(path):
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return 'absent', None
    if not stat.S_ISREG(metadata.st_mode):
        return 'other', None
    content = path.read_bytes()
    return ('nonempty-regular-file' if content else 'empty-regular-file'), content


def stop_child(child):
    if child is None:
        return
    if child.poll() is None:
        try:
            os.killpg(child.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait(timeout=5)
    else:
        child.wait(timeout=1)


def exercise(probe):
    if probe.variant != 'default':
        raise AssertionError('Unexpected variant')
    executable = Path('/product/lurker')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('1.checkpoint-output-absent', 'The assigned native /product/lurker executable is unavailable')
    if pty is None:
        return probe.blocked('1.checkpoint-output-absent', 'POSIX pseudo-terminal facilities are unavailable')

    child = None
    terminal = None
    master = slave = None
    entry = None
    with tempfile.TemporaryDirectory(prefix='run-', dir=probe.tmp) as directory:
        root = Path(directory)
        os.chmod(root, 0o700)
        try:
            try:
                master, slave = pty.openpty()
                attributes = termios.tcgetattr(slave)
                attributes[3] &= ~(termios.ECHO | termios.ECHONL)
                termios.tcsetattr(slave, termios.TCSANOW, attributes)
            except OSError:
                return probe.blocked('1.checkpoint-output-absent', 'An owned pseudo-terminal could not be initialized')

            locations = {}
            for name in ('home', 'config', 'cache', 'data', 'state', 'runtime', 'temp'):
                path = root / name
                path.mkdir(mode=0o700)
                locations[name] = str(path)
            environment = {
                'PATH': '/usr/bin:/bin',
                'HOME': locations['home'],
                'XDG_CONFIG_HOME': locations['config'],
                'XDG_CACHE_HOME': locations['cache'],
                'XDG_DATA_HOME': locations['data'],
                'XDG_STATE_HOME': locations['state'],
                'XDG_RUNTIME_DIR': locations['runtime'],
                'TMPDIR': locations['temp'],
                'TMP': locations['temp'],
                'TEMP': locations['temp'],
                'LC_ALL': 'C',
                'TERM': 'dumb',
            }
            source = root / 'input.bin'
            destination = root / 'output.bin'
            source.write_bytes(bytes([0, 76, 117, 114, 107, 101, 114, 255, 10]))
            # Synthetic, runtime-only terminal response; never written to a fixture.
            entry = os.urandom(32).hex().encode('ascii')

            def own_terminal():
                os.setsid()
                fcntl.ioctl(0, termios.TIOCSCTTY, 0)
                os.umask(0o077)

            first_deadline = time.monotonic() + 30
            child = subprocess.Popen(
                [str(executable), 'encrypt', '--method', 'age', '--passphrase', 'input.bin', 'output.bin'],
                cwd=root,
                env=environment,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                close_fds=True,
                preexec_fn=own_terminal,
            )
            terminal = Terminal(master, child)
            terminal.prompt(False, first_deadline)
            terminal.submit(slave, entry)
            pending = terminal.prompt(True, first_deadline)
            probe.capture('1', 'terminal_checkpoint', {
                'prompt': pending.replace(entry, b'[redacted]').decode('utf-8', 'replace'),
                'responses_sent': terminal.sent,
                'running': child.poll() is None,
            })
            probe.check('1.checkpoint-output-absent', os.path.lexists(destination))
            probe.check('1.checkpoint-input-preserved', list(source.read_bytes()))

            second_deadline = time.monotonic() + 60
            terminal.submit(slave, entry)
            os.close(slave)
            slave = None
            status = terminal.finish(second_deadline)
            # Echo was disabled before each response, so this buffer contains
            # product output rather than harness-injected terminal input echoes.
            disclosed = entry in terminal.data
            public_text = bytes(terminal.data).replace(entry, b'[redacted]').decode('utf-8', 'replace')
            probe.capture('2', 'process_result', {'exit_status': status, 'diagnostics': public_text})
            probe.check('2.completion-status', status == 0)
            classification, content = inspect_output(destination)
            probe.check('2.final-output-state', classification)
            content = None
            probe.check('2.final-input-preserved', list(source.read_bytes()))
            probe.check('2.no-secret-disclosure', disclosed)

            # Fresh consumer observation: no second invocation or file recreation.
            classification, content = inspect_output(destination)
            if classification == 'absent':
                final_state = 'absent'
            elif content == bytes([83, 65, 70, 69, 10]):
                final_state = 'sentinel-exact'
            elif classification == 'nonempty-regular-file':
                final_state = 'nonempty-new'
            else:
                final_state = 'other'
            source_bytes = list(source.read_bytes())
            probe.check('3.output-state', final_state)
            probe.check('3.source-unchanged', source_bytes)
        finally:
            try:
                stop_child(child)
            finally:
                for descriptor in (slave, master):
                    if descriptor is not None:
                        os.close(descriptor)
                if terminal is not None:
                    terminal.data.clear()
                entry = None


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
