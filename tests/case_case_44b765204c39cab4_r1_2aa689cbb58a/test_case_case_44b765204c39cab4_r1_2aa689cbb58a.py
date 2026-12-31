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


def names(parent):
    try:
        return sorted(p.name for p in parent.iterdir())
    except OSError:
        return None


def trash_inventory(root):
    try:
        m = root.lstat()
    except FileNotFoundError:
        return False, []
    if not stat.S_ISDIR(m.st_mode):
        return True, None
    result = []
    def visit(directory):
        for p in sorted(directory.iterdir(), key=lambda p: p.name):
            m = p.lstat()
            row = {'relative_path': p.relative_to(root).as_posix()}
            if stat.S_ISDIR(m.st_mode):
                row['entry_type'] = 'directory'
                result.append(row)
                visit(p)
            elif stat.S_ISREG(m.st_mode):
                row['entry_type'] = 'file'
                fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
                with os.fdopen(fd, 'rb') as stream:
                    row['file_bytes'] = list(stream.read())
                result.append(row)
            else:
                row['entry_type'] = 'symlink' if stat.S_ISLNK(m.st_mode) else 'other'
                result.append(row)
    visit(root)
    return True, sorted(result, key=lambda row: row['relative_path'])


def environment(root):
    env = {'PATH': '/usr/bin:/bin', 'TERM': 'xterm', 'LC_ALL': 'C'}
    home = root / 'home'
    home.mkdir(mode=0o700)
    env['HOME'] = str(home)
    for key, name in [('XDG_DATA_HOME', 'data'), ('XDG_CONFIG_HOME', 'config'),
                      ('XDG_CACHE_HOME', 'cache'), ('XDG_STATE_HOME', 'state'),
                      ('XDG_RUNTIME_DIR', 'runtime'), ('TMPDIR', 'tmp')]:
        p = home / name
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
        deadline = time.monotonic() + 60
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
                if not sent and 'shred' in line and (re.search(r'\b(type|enter|confirm)\b', line) or line.rstrip().endswith((':', '>', '?'))):
                    probe.capture('confirm-shred', 'confirmation_prompt', text)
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
            probe.capture('confirm-shred', 'terminal_transcript', b''.join(chunks).decode('utf-8', 'replace'))
            probe.capture('confirm-shred', 'exit_status', status)
    if timed_out:
        raise TimeoutError('Shred did not complete within 60 seconds')
    if not sent:
        raise AssertionError('CLI exited without the selected typed-confirmation action')
    return status, b''.join(chunks).decode('utf-8', 'replace')


def exercise(probe):
    executable = probe.product / 'lurker'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('shred-completed', 'Revision-built /product/lurker is unavailable')
    if os.geteuid() == 0:
        return probe.blocked('shred-completed', 'A nonprivileged effective user is required')
    assert probe.variant == 'terminal'
    with tempfile.TemporaryDirectory(dir=probe.tmp) as directory:
        root = Path(directory)
        env = environment(root)
        home = Path(env['HOME'])
        parent = home / 'work'
        parent.mkdir(mode=0o700)
        trash = Path(env['XDG_DATA_HOME']) / 'Trash'
        trash.mkdir(mode=0o700)
        target = parent / probe.inputs['target']
        sentinel = parent / probe.inputs['sentinel']
        target.write_bytes(probe.inputs['target_bytes'].encode('ascii'))
        sentinel.write_bytes(probe.inputs['sentinel_bytes'].encode('ascii'))
        target.chmod(0o600)
        sentinel.chmod(0o600)
        m = target.lstat()
        assert stat.S_ISREG(m.st_mode) and m.st_nlink == 1 and m.st_uid == os.geteuid()
        if len({m.st_dev, home.stat().st_dev, trash.stat().st_dev}) != 1:
            return probe.blocked('shred-completed', 'Target, isolated HOME and isolated Trash must share a filesystem')
        fd = os.open(target, os.O_RDWR | os.O_NOFOLLOW)
        os.close(fd)
        sentinel_before = snapshot(sentinel)
        trash_present_before, trash_before = trash_inventory(trash)
        baseline = dict(target_snapshot=snapshot(target), sentinel_snapshot=sentinel_before,
                        parent_entries=names(parent), trash_snapshot=trash_before)
        probe.capture('record-baseline', 'baseline', baseline)
        probe.capture('record-baseline', 'sentinel_snapshot', sentinel_before)
        probe.capture('record-baseline', 'trash_snapshot', trash_before)
        probe.capture('record-baseline', 'trash_root_present', trash_present_before)
        try:
            exit_status, transcript = terminal(probe, executable, parent, env)
        finally:
            try:
                target.lstat()
            except OSError as exc:
                absent = exc.errno == errno.ENOENT
            else:
                absent = False
            names_after = names(parent)
            sentinel_after = snapshot(sentinel)
            trash_present_after, trash_after = trash_inventory(trash)
            probe.capture('inspect-removal', 'selected_absent', absent)
            probe.capture('inspect-removal', 'parent_entries', names_after)
            probe.capture('inspect-removal', 'sentinel_snapshot', sentinel_after)
            probe.capture('inspect-removal', 'trash_snapshot', trash_after)
            probe.capture('inspect-removal', 'trash_root_present', trash_present_after)
            survivors = []
            if parent.is_dir():
                def visit_owned(directory):
                    for p in sorted(directory.iterdir(), key=lambda p: p.name):
                        m = p.lstat()
                        survivors.append({'relative_path': p.relative_to(root).as_posix(),
                                          'mode': m.st_mode, 'length': m.st_size,
                                          'device': m.st_dev, 'inode': m.st_ino})
                        if stat.S_ISDIR(m.st_mode):
                            visit_owned(p)
                visit_owned(parent)
            probe.capture('inspect-removal', 'owned_survivors', survivors)
        probe.check('shred-completed', exit_status)
        probe.check('deletion-message', transcript, probe.expected('deletion-message') in transcript)
        probe.check('selected-absent', absent)
        probe.check('no-staged-survivor', names_after)
        probe.check('trash-unchanged', trash_after)
        probe.check('control-preserved', sentinel_after)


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
