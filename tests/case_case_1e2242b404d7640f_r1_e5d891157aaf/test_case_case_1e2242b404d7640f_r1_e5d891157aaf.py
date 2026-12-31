import errno
import fcntl
import os
import pty
import re
import select
import signal
import stat
import subprocess
import tempfile
import termios
import time
from pathlib import Path


def read_regular(path):
    try:
        m = path.lstat()
        if not stat.S_ISREG(m.st_mode):
            return None, None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as stream:
            data = stream.read()
        return m, data
    except OSError:
        return None, None


def control_snapshot(path):
    m, data = read_regular(path)
    if m is None:
        return None
    return dict(device=m.st_dev, inode=m.st_ino, length=m.st_size, full_bytes=list(data))


def names(parent):
    try:
        return sorted(p.name for p in parent.iterdir())
    except OSError:
        return None


def environment(root):
    env = {'PATH': '/usr/bin:/bin', 'TERM': 'xterm', 'LC_ALL': 'C'}
    for key, name in [('HOME', 'home'), ('XDG_DATA_HOME', 'data'),
                      ('XDG_CONFIG_HOME', 'config'), ('XDG_CACHE_HOME', 'cache'),
                      ('XDG_STATE_HOME', 'state'), ('XDG_RUNTIME_DIR', 'runtime'),
                      ('TMPDIR', 'tmp')]:
        p = root / name
        p.mkdir(mode=0o700)
        env[key] = str(p)
    return env


def terminal(probe, executable, parent, env):
    master, slave = pty.openpty()
    child = None
    chunks = []
    sent = False
    timed_out = False
    status = None
    def attach():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    try:
        child = subprocess.Popen([str(executable), 'scramble', 'target.bin'],
                                 cwd=parent, env=env, stdin=slave, stdout=slave,
                                 stderr=slave, preexec_fn=attach, close_fds=True)
        os.close(slave)
        slave = None
        deadline = time.monotonic() + 30
        while True:
            if time.monotonic() >= deadline:
                timed_out = True
                break
            ready, _, _ = select.select([master], [], [], 0.05)
            if ready:
                try:
                    part = os.read(master, 65536)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    part = b''
                if not part:
                    break
                chunks.append(part)
                text = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', b''.join(chunks).decode('utf-8', 'replace'))
                line = text.replace('\r', '').split('\n')[-1].lower()
                if not sent and 'scramble' in line and (re.search(r'\b(type|enter|confirm)\b', line) or line.rstrip().endswith((':', '>', '?'))):
                    os.write(master, b'scramble\n')
                    sent = True
            if child.poll() is not None and not ready:
                break
        if not timed_out:
            status = child.wait(timeout=max(0.1, deadline - time.monotonic()))
    finally:
        try:
            if child is not None:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=5)
                status = child.returncode
                while select.select([master], [], [], 0)[0]:
                    try:
                        part = os.read(master, 65536)
                    except OSError as exc:
                        if exc.errno != errno.EIO:
                            raise
                        break
                    if not part:
                        break
                    chunks.append(part)
        finally:
            os.close(master)
            if slave is not None:
                os.close(slave)
            probe.capture('invoke-scramble', 'terminal_transcript', b''.join(chunks).decode('utf-8', 'replace'))
            probe.capture('invoke-scramble', 'exit_status', status)
    if timed_out:
        raise TimeoutError('Scramble did not complete within 30 seconds')
    return status, b''.join(chunks).decode('utf-8', 'replace')


def exercise(probe):
    executable = probe.product / 'lurker'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('scramble-completed', 'Revision-built /product/lurker is unavailable')
    if os.geteuid() == 0:
        return probe.blocked('scramble-completed', 'A nonprivileged effective user is required')
    lengths = {'empty': 0, 'below-chunk': 131071, 'at-chunk': 131072, 'above-chunk': 131073}
    length = probe.inputs['length']
    assert length == lengths[probe.variant]
    with tempfile.TemporaryDirectory(dir=probe.tmp) as directory:
        root = Path(directory)
        env = environment(root)
        parent = root / 'work'
        parent.mkdir(mode=0o700)
        target = parent / probe.inputs['target']
        sentinel = parent / probe.inputs['sentinel']
        target.write_bytes(bytes([probe.inputs['fill_byte']]) * length)
        sentinel.write_bytes(probe.inputs['sentinel_bytes'].encode('ascii'))
        target.chmod(0o600)
        sentinel.chmod(0o600)
        before_meta, before_bytes = read_regular(target)
        assert before_meta is not None and before_meta.st_nlink == 1 and before_meta.st_uid == os.geteuid()
        fd = os.open(target, os.O_RDWR | os.O_NOFOLLOW)
        os.close(fd)
        identity_before = dict(device=before_meta.st_dev, inode=before_meta.st_ino)
        sentinel_before = control_snapshot(sentinel)
        names_before = names(parent)
        baseline = dict(target_identity=identity_before, target_bytes=list(before_bytes),
                        sentinel_snapshot=sentinel_before, parent_entries=names_before,
                        original_length=length)
        for key in ['target_identity', 'target_bytes', 'sentinel_snapshot', 'parent_entries']:
            probe.capture('record-baseline', key, baseline[key])
        probe.capture('record-baseline', 'baseline', baseline)
        try:
            exit_status, transcript = terminal(probe, executable, parent, env)
        finally:
            after_meta, after_bytes = read_regular(target)
            identity_after = None if after_meta is None else dict(device=after_meta.st_dev, inode=after_meta.st_ino)
            metadata_length = None if after_meta is None else after_meta.st_size
            read_length = None if after_bytes is None else len(after_bytes)
            sentinel_after = control_snapshot(sentinel)
            names_after = names(parent)
            probe.capture('inspect-retained-file', 'target_identity', identity_after)
            probe.capture('inspect-retained-file', 'metadata_length', metadata_length)
            probe.capture('inspect-retained-file', 'read_length', read_length)
            probe.capture('inspect-retained-file', 'sentinel_snapshot', sentinel_after)
            probe.capture('inspect-retained-file', 'parent_entries', names_after)
        overwritten = after_bytes is not None and (after_bytes == b'' if length == 0 else after_bytes != before_bytes)
        probe.check('scramble-completed', exit_status)
        probe.check('verified-message', transcript, probe.expected('verified-message') in transcript)
        probe.check('retained-identity', identity_after)
        probe.check('retained-length', metadata_length, metadata_length == probe.expected('retained-length') and read_length == probe.expected('retained-length'))
        assert metadata_length == read_length, 'Fresh metadata length and complete read count disagree'
        probe.check('contents-overwritten', overwritten)
        probe.check('control-preserved', sentinel_after)
        probe.check('entries-preserved', names_after)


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
