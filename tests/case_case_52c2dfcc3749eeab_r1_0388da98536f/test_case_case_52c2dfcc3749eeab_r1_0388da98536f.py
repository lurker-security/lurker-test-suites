import errno
import os
from pathlib import Path
import pty
import select
import shutil
import signal
import stat
import sys
import tempfile
import time


def _state(path):
    try:
        m = path.lstat()
    except FileNotFoundError:
        return {'absent': True}
    result = {
        'device': m.st_dev,
        'inode': m.st_ino,
        'type': stat.S_IFMT(m.st_mode),
        'links': m.st_nlink,
        'length': m.st_size,
    }
    if stat.S_ISREG(m.st_mode):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            opened = os.fstat(fd)
            if (opened.st_dev, opened.st_ino) != (m.st_dev, m.st_ino):
                raise AssertionError('Owned selection changed while reading')
            chunks = []
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            result['bytes_hex'] = b''.join(chunks).hex()
        finally:
            os.close(fd)
    return result


def _invoke(executable, selected, cwd, env):
    # A controlling terminal is available. Keep stdout and stderr separate.
    # cli.rs:248-252 opens Target before warning or confirmation. The denied
    # selection must therefore exit without asking for confirmation. Never
    # authorize destructive execution if it unexpectedly reaches that point.
    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()
    descriptors = {out_r, out_w, err_r, err_w}
    pid = None
    reaped = False
    streams = {'stdout': bytearray(), 'stderr': bytearray(), 'terminal': bytearray()}
    try:
        pid, master = pty.fork()
        if pid == 0:
            try:
                os.close(out_r)
                os.close(err_r)
                os.dup2(out_w, 1)
                os.dup2(err_w, 2)
                os.close(out_w)
                os.close(err_w)
                os.chdir(cwd)
                os.execve(str(executable), [str(executable), 'scramble', str(selected)], env)
            finally:
                os._exit(127)
        descriptors.add(master)
        os.close(out_w)
        descriptors.remove(out_w)
        os.close(err_w)
        descriptors.remove(err_w)
        active = {out_r: 'stdout', err_r: 'stderr', master: 'terminal'}
        deadline = time.monotonic() + 30.0
        status = None
        while status is None or active:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('Scramble did not complete within the 30-second watchdog')
            ready, _, _ = select.select(list(active), [], [], min(remaining, 0.05))
            for fd in ready:
                try:
                    data = os.read(fd, 65536)
                except OSError as exc:
                    if fd == master and exc.errno == errno.EIO:
                        data = b''
                    else:
                        raise
                if data:
                    streams[active[fd]].extend(data)
                else:
                    active.pop(fd)
                    os.close(fd)
                    descriptors.remove(fd)
            if status is None:
                done, value = os.waitpid(pid, os.WNOHANG)
                if done:
                    status = value
                    reaped = True
        return os.waitstatus_to_exitcode(status), {
            key: bytes(value).decode('utf-8', errors='replace')
            for key, value in streams.items()
        }
    finally:
        try:
            if pid is not None and pid > 0 and not reaped:
                # pty.fork creates an owned session/process group.
                try:
                    os.killpg(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)
        finally:
            for fd in descriptors:
                os.close(fd)


def exercise(probe):
    if probe.variant != 'read-only-file':
        raise AssertionError('Unexpected variant')
    if not sys.platform.startswith('linux'):
        return probe.blocked('access-refused', 'This binding requires the supplied Linux CLI build')
    if os.geteuid() == 0:
        return probe.blocked('access-refused', 'A genuinely nonprivileged effective user is required')
    executable = probe.product / 'lurker'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('access-refused', 'The supplied executable lurker is unavailable')
    if probe.inputs['selected_path'] != 'selected.bin':
        raise AssertionError('Unexpected selected path')

    root = Path(tempfile.mkdtemp(prefix='access-refusal-', dir=probe.tmp))
    selected = root / 'selected.bin'
    original_identity = None
    inspected = False
    readonly_mode = None
    after = None

    def inspect():
        nonlocal inspected, readonly_mode, after
        if inspected:
            return
        try:
            m = selected.lstat()
        except FileNotFoundError:
            m = None
        readonly_mode = stat.S_IMODE(m.st_mode) if m is not None else None
        probe.capture('inspect-preservation', 'permission_bits', readonly_mode)
        if (m is not None and stat.S_ISREG(m.st_mode)
                and (m.st_dev, m.st_ino) == original_identity):
            fd = os.open(selected, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                current = os.fstat(fd)
                if (current.st_dev, current.st_ino) != original_identity:
                    raise AssertionError('Owned selection changed before permission restoration')
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
        after = _state(selected)
        probe.capture('inspect-preservation', 'file_state', after)
        inspected = True

    try:
        os.chmod(root, 0o700)
        env = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C', 'TERM': 'dumb'}
        for variable, name in [
            ('HOME', 'home'), ('XDG_CONFIG_HOME', 'config'),
            ('XDG_DATA_HOME', 'data'), ('XDG_CACHE_HOME', 'cache'),
            ('XDG_STATE_HOME', 'state'), ('XDG_RUNTIME_DIR', 'runtime'),
            ('TMPDIR', 'tmp'),
        ]:
            directory = root / name
            directory.mkdir(mode=0o700)
            env[variable] = str(directory)
        payload = (b'ACCESS-REFUSAL\n' * 293)[:4096]
        assert len(payload) == 4096
        fd = os.open(selected, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, 'wb', closefd=False) as file:
                file.write(payload)
        finally:
            os.close(fd)
        baseline = _state(selected)
        assert baseline['links'] == 1
        original_identity = (baseline['device'], baseline['inode'])
        probe.capture('record-baseline', 'file_state', baseline)
        selected.chmod(0o400)
        try:
            fd = os.open(selected, os.O_RDWR | os.O_NOFOLLOW)
        except OSError as exc:
            if exc.errno != errno.EACCES:
                return probe.blocked('access-refused', 'Read-write denial was not the required permission denial')
        else:
            os.close(fd)
            return probe.blocked('access-refused', 'Effective user can open the selected file read-write')

        status, streams = _invoke(executable, selected.resolve(), root, env)
        probe.capture('submit-scramble', 'stdout', streams['stdout'])
        probe.capture('submit-scramble', 'stderr', streams['stderr'])
        probe.capture('submit-scramble', 'terminal_transcript', streams['terminal'])
        probe.capture('submit-scramble', 'exit_status', status)
        output = '\n'.join(streams.values())
        success = any(message in output for message in (
            'File overwritten and verified.',
            'File overwritten, verified and deleted.',
        ))
        # Match the native Linux access-denial diagnostic, not a generic
        # nonzero exit, confirmation cancellation, or argument error.
        denied = ('lurker:' in streams['stderr']
                  and os.strerror(errno.EACCES) in streams['stderr']
                  and not success)
        probe.check('access-refused', denied)
        probe.check('failure-status', status, status != 0)
        probe.check('no-success', success)
        inspect()
        probe.check('readonly-preserved', readonly_mode)
        probe.check('file-preserved', after)
    finally:
        try:
            if original_identity is not None and not inspected:
                inspect()
        finally:
            shutil.rmtree(root)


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
