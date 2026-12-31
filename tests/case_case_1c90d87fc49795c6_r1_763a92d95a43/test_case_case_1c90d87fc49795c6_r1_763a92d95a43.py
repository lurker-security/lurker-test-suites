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


def snapshot(path):
    try:
        m = path.lstat()
        if not stat.S_ISREG(m.st_mode):
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as stream:
            data = stream.read()
        return dict(relative_name=path.name, device=m.st_dev, inode=m.st_ino,
                    length=m.st_size, full_bytes=list(data))
    except OSError:
        return None


def inventory(parent):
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
        child = subprocess.Popen([str(executable), 'shred', 'target.bin'],
                                 cwd=parent, env=env, stdin=slave, stdout=slave,
                                 stderr=slave, preexec_fn=attach, close_fds=True)
        os.close(slave)
        slave = None
        deadline = time.monotonic() + 30
        eof = False
        while not eof:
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
                    eof = True
                else:
                    chunks.append(part)
                    text = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', b''.join(chunks).decode('utf-8', 'replace'))
                    line = text.replace('\r', '').split('\n')[-1].lower()
                    if not sent and 'shred' in line and (re.search(r'\b(type|enter|confirm)\b', line) or line.rstrip().endswith((':', '>', '?'))):
                        os.write(master, b'shred\n')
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
            probe.capture('invoke-shred', 'terminal_transcript', b''.join(chunks).decode('utf-8', 'replace'))
            probe.capture('invoke-shred', 'exit_status', status)
    if timed_out:
        raise TimeoutError('Shred did not complete within 30 seconds; timeout is not refusal')
    return status, b''.join(chunks).decode('utf-8', 'replace')


def exercise(probe):
    executable = probe.product / 'lurker'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('access-refused', 'Revision-built /product/lurker is unavailable')
    if os.geteuid() == 0:
        return probe.blocked('access-refused', 'A genuinely nonprivileged effective user is required')
    try:
        status = Path('/proc/self/status').read_text()
        caps = int(re.search(r'^CapEff:\s*([0-9a-fA-F]+)', status, re.M).group(1), 16)
    except (OSError, AttributeError, ValueError):
        return probe.blocked('access-refused', 'Cannot verify absence of effective Linux DAC-bypass capabilities')
    if caps & ((1 << 1) | (1 << 2)):
        return probe.blocked('access-refused', 'Effective CAP_DAC_OVERRIDE or CAP_DAC_READ_SEARCH is present')
    assert probe.variant == 'read-only-file'
    with tempfile.TemporaryDirectory(dir=probe.tmp) as directory:
        root = Path(directory)
        env = environment(root)
        parent = root / 'work'
        parent.mkdir(mode=0o700)
        target = parent / probe.inputs['target']
        sentinel = parent / probe.inputs['sentinel']
        target.write_bytes(probe.inputs['target_bytes'].encode('ascii'))
        sentinel.write_bytes(probe.inputs['sentinel_bytes'].encode('ascii'))
        target.chmod(0o600)
        sentinel.chmod(0o600)
        m = target.lstat()
        assert stat.S_ISREG(m.st_mode) and m.st_nlink == 1 and m.st_uid == os.geteuid()
        target_before = snapshot(target)
        sentinel_before = snapshot(sentinel)
        names_before = inventory(parent)
        baseline = dict(target_snapshot=target_before, sentinel_snapshot=sentinel_before, parent_entries=names_before)
        for key, value in baseline.items():
            probe.capture('record-baseline', key, value)
        probe.capture('record-baseline', 'baseline', baseline)
        target.chmod(0o400)
        try:
            fd = os.open(target, os.O_RDWR | os.O_NOFOLLOW)
        except OSError as exc:
            if exc.errno != errno.EACCES:
                return probe.blocked('access-refused', 'O_RDWR prerequisite produced errno %s, not EACCES' % exc.errno)
        else:
            os.close(fd)
            return probe.blocked('access-refused', 'Separate O_RDWR open of the mode-0400 target succeeded')
        try:
            exit_status, transcript = terminal(probe, executable, parent, env)
        finally:
            target_after = snapshot(target)
            sentinel_after = snapshot(sentinel)
            names_after = inventory(parent)
            probe.capture('inspect-refusal', 'target_snapshot', target_after)
            probe.capture('inspect-refusal', 'sentinel_snapshot', sentinel_after)
            probe.capture('inspect-refusal', 'parent_entries', names_after)
        probe.check('access-refused', exit_status, exit_status != probe.expected('access-refused'))
        probe.check('open-diagnostic', transcript, probe.expected('open-diagnostic') in transcript)
        probe.check('no-disposal-success', 'File overwritten, verified and deleted.' in transcript)
        probe.check('target-preserved', target_after)
        probe.check('sentinel-preserved', sentinel_after)
        probe.check('parent-preserved', names_after)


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
