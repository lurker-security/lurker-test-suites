import errno
import os
import pathlib
import pty
import re
import secrets
import select
import shutil
import signal
import stat
import tempfile
import termios
import time


class TerminalProcess:
    def __init__(self, executable, directory, environment):
        self.pid = None
        self.fd = None
        self.status = None
        self.eof = False
        self.data = bytearray()
        self.cursor = 0
        self.entries = 0
        pid, fd = pty.fork()
        if pid == 0:
            try:
                os.chdir(directory)
                os.execve(str(executable), [str(executable), 'encrypt', '--method', 'age', '--passphrase', 'input.bin', 'output.bin'], environment)
            except BaseException:
                os._exit(127)
        self.pid, self.fd = pid, fd
        os.set_blocking(fd, False)

    def poll(self):
        if self.status is None:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                self.status = os.waitstatus_to_exitcode(status)
        return self.status

    def read(self, delay):
        if self.eof:
            time.sleep(min(delay, 0.01))
            return
        ready, _, _ = select.select([self.fd], [], [], delay)
        if not ready:
            return
        try:
            chunk = os.read(self.fd, 8192)
        except BlockingIOError:
            return
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            chunk = b''
        if not chunk:
            self.eof = True
        else:
            self.data.extend(chunk)
            if len(self.data) > 1048576:
                raise AssertionError('Product terminal output exceeded the bounded transcript capacity')

    def prompt(self, confirmation, deadline):
        pattern = re.compile(rb'([^\r\n:]{0,160}(?:passphrase|password)[^\r\n:]{0,80}):[ \t]*$', re.I)
        while time.monotonic() < deadline:
            segment = bytes(self.data[self.cursor:])
            match = pattern.search(segment)
            if match:
                label = match.group(1).lower()
                is_confirmation = bool(re.search(rb'confirm|repeat|re[- ]?enter|again', label))
                if is_confirmation != confirmation:
                    raise AssertionError('Unexpected terminal prompt phase')
                flags = termios.tcgetattr(self.fd)[3]
                if not flags & termios.ECHO:
                    self.cursor = len(self.data)
                    return {'confirmation': is_confirmation, 'echo_disabled': not bool(flags & termios.ECHO), 'responses_sent': self.entries}
            if self.poll() is not None or self.eof:
                raise AssertionError('Product exited before the required password prompt')
            self.read(min(0.05, max(0, deadline - time.monotonic())))
        raise AssertionError('Timed out waiting for the required password prompt with echo disabled')

    def respond(self, value):
        if self.poll() is not None:
            raise AssertionError('Product exited before the terminal response')
        if termios.tcgetattr(self.fd)[3] & termios.ECHO:
            raise AssertionError('Refusing to submit a secret while terminal echo is enabled')
        pending = memoryview(value + b'\n')
        deadline = time.monotonic() + 2
        while pending:
            if time.monotonic() >= deadline:
                raise AssertionError('Timed out writing the terminal response')
            _, writable, _ = select.select([], [self.fd], [], 0.05)
            if writable:
                try:
                    count = os.write(self.fd, pending)
                except BlockingIOError:
                    continue
                pending = pending[count:]
        self.entries += 1

    def finish(self, deadline):
        while time.monotonic() < deadline:
            self.poll()
            if self.status is not None and self.eof:
                return self.status
            self.read(min(0.05, max(0, deadline - time.monotonic())))
        raise AssertionError('Product completion timed out; this is not credential refusal')

    def close(self):
        try:
            if self.pid is not None and self.poll() is None:
                os.kill(self.pid, signal.SIGTERM)
                deadline = time.monotonic() + 1
                while self.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                if self.poll() is None:
                    os.kill(self.pid, signal.SIGKILL)
                    deadline = time.monotonic() + 3
                    while self.poll() is None and time.monotonic() < deadline:
                        time.sleep(0.02)
                    if self.poll() is None:
                        raise AssertionError('Owned child could not be reaped; disposable state retained')
        finally:
            if self.fd is not None:
                os.close(self.fd)
                self.fd = None
            self.data.clear()


def output_state(path, final=False):
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return 'absent'
    if not stat.S_ISREG(metadata.st_mode):
        return 'other'
    contents = path.read_bytes()
    if final:
        if contents == bytes([83, 65, 70, 69, 10]):
            return 'sentinel-exact'
        return 'nonempty-new' if contents else 'other'
    return 'nonempty-regular-file' if contents else 'empty-regular-file'


def disclosed(process, supplied):
    public = bytes(process.data)
    return any(value in public for value in supplied)


def sanitized(process, supplied):
    public = bytes(process.data)
    for value in supplied:
        public = public.replace(value, b'[redacted]')
    return public.decode('utf-8', errors='replace')


def incompatible_credentials(process):
    public = bytes(process.data)
    messages = (
        b'Choose --passphrase or one or more --recipient recipients for age.',
        b'Use --passphrase-file with GnuPG and --key-file with CMS.',
        b'Specify the passphrase only once.',
        b'Use --recipient for encryption and --private-key or --certificate for decryption.',
    )
    return any(message in public for message in messages)


def exercise(probe):
    if probe.variant != 'default':
        raise AssertionError('Unexpected journey variant')
    executable = pathlib.Path('/product/lurker')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('1.checkpoint-output-absent', 'The revision-matched executable /product/lurker is unavailable')
    try:
        master, slave = pty.openpty()
        try:
            termios.tcgetattr(slave)
        finally:
            os.close(master)
            os.close(slave)
    except OSError:
        return probe.blocked('1.checkpoint-output-absent', 'Owned pseudo-terminal allocation or terminal attributes are unavailable')

    directory = pathlib.Path(tempfile.mkdtemp(prefix='confirmation-retry-', dir=probe.tmp))
    os.chmod(directory, 0o700)
    processes = []
    supplied = []
    step = '1'
    try:
        environment = {'PATH': os.defpath, 'LC_ALL': 'C', 'TERM': 'dumb'}
        for variable, name in [('HOME', 'home'), ('TMPDIR', 'tmp'), ('XDG_CONFIG_HOME', 'config'), ('XDG_CACHE_HOME', 'cache'), ('XDG_STATE_HOME', 'state'), ('XDG_DATA_HOME', 'data'), ('XDG_RUNTIME_DIR', 'runtime')]:
            owned = directory / name
            owned.mkdir(mode=0o700)
            environment[variable] = str(owned)
        source = directory / 'input.bin'
        destination = directory / 'output.bin'
        source.write_bytes(bytes([0, 76, 117, 114, 107, 101, 114, 255, 10]))
        supplied = [secrets.token_urlsafe(32).encode('ascii'), secrets.token_urlsafe(32).encode('ascii')]
        while supplied[1] == supplied[0]:
            supplied[1] = secrets.token_urlsafe(32).encode('ascii')

        first = TerminalProcess(executable, directory, environment)
        processes.append(first)
        deadline = time.monotonic() + 30
        first.prompt(False, deadline)
        first.respond(supplied[0])
        checkpoint = first.prompt(True, deadline)
        probe.capture('1', 'terminal-checkpoint', checkpoint)
        probe.check('1.checkpoint-output-absent', os.path.lexists(destination))
        probe.check('1.checkpoint-input-preserved', list(source.read_bytes()))

        step = '2'
        first.respond(supplied[1])
        status = first.finish(time.monotonic() + 60)
        probe.capture('2', 'completed-process', {'exit_status': status, 'diagnostics': sanitized(first, supplied)})
        probe.check('2.completion-status', status == 0)
        probe.check('2.final-output-state', output_state(destination))
        probe.check('2.final-input-preserved', list(source.read_bytes()))
        probe.check('2.no-secret-disclosure', disclosed(first, supplied))

        step = '3'
        probe.capture('3', 'retained-before-retry', {'output_state': output_state(destination), 'input_bytes': list(source.read_bytes())})
        second = TerminalProcess(executable, directory, environment)
        processes.append(second)
        deadline = time.monotonic() + 60
        second.prompt(False, deadline)
        second.respond(supplied[0])
        second.prompt(True, deadline)
        second.respond(supplied[0])
        status = second.finish(deadline)
        probe.capture('3', 'completed-process', {'exit_status': status, 'diagnostics': sanitized(second, supplied)})
        probe.check('3.admission-status', status == 0)
        probe.check('3.credential-diagnostic', incompatible_credentials(second))
        probe.check('3.secrets-not-logged', disclosed(second, supplied))

        step = '4'
        probe.check('4.output-state', output_state(destination, final=True))
        probe.check('4.source-unchanged', list(source.read_bytes()))
    finally:
        try:
            observations = {}
            for name in ('input.bin', 'output.bin'):
                path = directory / name
                try:
                    observations[name] = {'state': output_state(path), 'bytes': list(path.read_bytes()) if name == 'input.bin' and path.is_file() else None}
                except OSError as error:
                    observations[name] = {'inspection_errno': error.errno}
            observations['owned_process_exit_statuses'] = [process.poll() for process in processes]
            probe.capture(step, 'before-cleanup', observations)
        finally:
            failures = []
            for process in processes:
                try:
                    process.close()
                except BaseException as error:
                    failures.append(type(error).__name__)
            supplied.clear()
            if failures:
                raise AssertionError('Owned resource cleanup failed; disposable state retained')
            shutil.rmtree(directory)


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
