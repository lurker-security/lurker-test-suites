import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import signal
import stat
import subprocess
import termios
import time


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=True), encoding='utf-8')


def read_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AssertionError('Not a regular file: ' + str(path))
        parts = []
        while True:
            part = os.read(fd, 65536)
            if not part:
                break
            parts.append(part)
        return st, b''.join(parts)
    finally:
        os.close(fd)


def snapshot(path):
    st, data = read_regular(path)
    return {'relative_name': path.name, 'device': st.st_dev, 'inode': st.st_ino,
            'length': st.st_size, 'full_bytes': list(data)}


def inventory(root):
    result = []
    def visit(directory):
        for path in sorted(directory.iterdir(), key=lambda p: p.name):
            st = path.lstat()
            row = {'relative_path': path.relative_to(root).as_posix()}
            if stat.S_ISDIR(st.st_mode):
                row['entry_type'] = 'directory'
                result.append(row)
                visit(path)
            elif stat.S_ISREG(st.st_mode):
                row.update(entry_type='file', full_bytes=list(read_regular(path)[1]))
                result.append(row)
            elif stat.S_ISLNK(st.st_mode):
                row.update(entry_type='symlink', link=os.readlink(path))
                result.append(row)
            else:
                row.update(entry_type='other', mode=st.st_mode)
                result.append(row)
    st = root.lstat()
    if not stat.S_ISDIR(st.st_mode):
        raise AssertionError('Inventory root is not a directory')
    visit(root)
    return sorted(result, key=lambda row: row['relative_path'])


def record_state(evidence, work, trash):
    result = {}
    for key, root in [('work', work), ('trash', trash)]:
        try:
            result[key] = {'root_present': root.exists(), 'inventory': inventory(root)}
        except Exception as exc:
            result[key] = {'error': type(exc).__name__, 'detail': str(exc)}
    save(evidence / 'final-state.json', result)


def pipe_command(exe, args, work, env, evidence, label):
    command = [str(exe), *args]
    child = subprocess.Popen(command, cwd=work, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    out = err = b''
    try:
        out, err = child.communicate(timeout=10)
    finally:
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
            out, err = child.communicate(timeout=5)
        save(evidence / (label + '.json'), {'argv': command, 'stdout': out.decode('utf-8', 'replace'),
             'stderr': err.decode('utf-8', 'replace'), 'status': child.returncode, 'stdin': 'closed pipe'})
    return child.returncode, out.decode('utf-8', 'replace')


def controlling_terminal():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def terminal_command(exe, action, operand, work, env, evidence, master, slave):
    command = [str(exe), action, operand]
    transcript = bytearray()
    reply = (action + '\n').encode('ascii')
    sent = False
    child = None
    try:
        child = subprocess.Popen(command, cwd=work, env=env, stdin=slave, stdout=slave,
                                 stderr=slave, preexec_fn=controlling_terminal, close_fds=True)
        os.close(slave)
        slave = None
        deadline = time.monotonic() + 60
        eof = False
        while not eof:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('Disposal process did not complete within 60 seconds')
            ready, _, _ = select.select([master], [], [], min(remaining, 0.1))
            if ready:
                try:
                    chunk = os.read(master, 65536)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    chunk = b''
                if not chunk:
                    eof = True
                else:
                    transcript.extend(chunk)
                    if not sent and b'Type the action name to continue: ' in transcript:
                        assert os.write(master, reply) == len(reply)
                        sent = True
            elif child.poll() is not None:
                break
        child.wait(timeout=max(0.01, deadline - time.monotonic()))
        assert sent, 'Process exited without the documented confirmation prompt'
        return child.returncode, transcript.decode('utf-8', 'replace')
    finally:
        if child is not None and child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=5)
        # Drain already available terminal output before releasing the master.
        while select.select([master], [], [], 0)[0]:
            try:
                chunk = os.read(master, 65536)
            except OSError as exc:
                if exc.errno == errno.EIO:
                    break
                raise
            if not chunk:
                break
            transcript.extend(chunk)
        save(evidence / 'disposal.json', {'argv': command, 'stdin': 'owned controlling terminal',
             'reply_bytes': list(reply) if sent else [], 'transcript': transcript.decode('utf-8', 'replace'),
             'status': None if child is None else child.returncode, 'reaped': child is not None and child.poll() is not None})
        if slave is not None:
            os.close(slave)
        os.close(master)


def exercise(probe):
    exe = Path('/product/lurker')
    if not exe.is_file() or not os.access(exe, os.X_OK):
        return probe.blocked('1.inventory-completed', 'Revision-built /product/lurker executable is unavailable')
    if os.geteuid() == 0:
        return probe.blocked('1.inventory-completed', 'This procedure requires a nonprivileged native process identity')
    try:
        master, slave = pty.openpty()
    except OSError as exc:
        return probe.blocked('1.inventory-completed', 'Owned pseudo-terminal unavailable: ' + str(exc))
    root = probe.tmp / 'disposable'
    evidence = probe.tmp / 'evidence'
    evidence.mkdir()
    work = root / 'work'
    trash = root / 'data' / 'Trash'
    terminal_owned = True
    try:
        root.mkdir(mode=0o700)
        for name in ['work', 'home', 'config', 'data', 'cache', 'runtime', 'temporary']:
            (root / name).mkdir(mode=0o700)
        trash.mkdir(mode=0o700)
        assert work.stat().st_dev == (root / 'home').stat().st_dev == trash.stat().st_dev
        env = {'HOME': str(root / 'home'), 'XDG_CONFIG_HOME': str(root / 'config'),
               'XDG_DATA_HOME': str(root / 'data'), 'XDG_CACHE_HOME': str(root / 'cache'),
               'XDG_RUNTIME_DIR': str(root / 'runtime'), 'TMPDIR': str(root / 'temporary'),
               'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C', 'TERM': 'dumb'}
        status, stdout = pipe_command(exe, ['help'], work, env, evidence, 'general-help')
        probe.check('1.inventory-completed', status)
        purposes = {'scramble': 'Overwrite a file with random bytes and keep its original length.',
                    'shred': 'Overwrite a file with random bytes, verify it and delete it.'}
        names, rows = {}, {}
        for line in stdout.splitlines():
            match = re.fullmatch(r'  (\S+)\s+(.+)', line)
            if match:
                for role, purpose in purposes.items():
                    if match.group(2) == purpose:
                        assert role not in names, 'Ambiguous disposal action table'
                        names[role], rows[role] = match.group(1), line
        probe.capture('1', 'disposal_names', names)
        save(evidence / 'action-rows.json', rows)
        probe.check('1.disposal-actions-listed', set(names) == set(purposes))
        for role in ['scramble', 'shred']:
            status, stdout = pipe_command(exe, ['help', names[role]], work, env, evidence, role + '-help')
            probe.check('2.' + role + '-help-completed', status)
            notice = probe.expected('2.' + role + '-help-confirmation')
            probe.check('2.' + role + '-help-confirmation', stdout, notice in stdout)
        target = work / probe.inputs['3.target']
        sentinel = work / probe.inputs['3.sentinel']
        for path, value in [(target, probe.inputs['3.target_bytes']), (sentinel, probe.inputs['3.sentinel_bytes'])]:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(value.encode('ascii'))
        st = target.lstat()
        assert stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and os.access(target, os.R_OK | os.W_OK)
        sentinel_snapshot = snapshot(sentinel)
        trash_snapshot = inventory(trash)
        baseline = {'target': snapshot(target), 'sentinel_snapshot': sentinel_snapshot,
                    'parent_entries': sorted(p.name for p in work.iterdir()), 'trash_snapshot': trash_snapshot}
        for key, value in [('baseline', baseline), ('sentinel_snapshot', sentinel_snapshot), ('trash_snapshot', trash_snapshot)]:
            probe.capture('3', key, value)
        save(evidence / 'baseline.json', baseline)
        terminal_owned = False
        status, transcript = terminal_command(exe, 'shred', probe.inputs['4.target'], work, env, evidence, master, slave)
        probe.check('4.shred-completed', status)
        probe.check('4.deletion-message', transcript, probe.expected('4.deletion-message') in transcript)
        try:
            (work / probe.inputs['5.target']).lstat()
            absent = False
        except FileNotFoundError:
            # The parent must independently remain present.
            absent = work.is_dir()
        probe.check('5.selected-absent', absent)
        probe.check('5.no-staged-survivor', sorted(p.name for p in work.iterdir()))
        actual_trash = inventory(trash)
        probe.check('5.trash-unchanged', actual_trash)
        probe.check('5.control-preserved', snapshot(work / probe.inputs['5.sentinel']))
    finally:
        try:
            record_state(evidence, work, trash)
        finally:
            if terminal_owned:
                os.close(slave)
                os.close(master)
            if root.exists():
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
