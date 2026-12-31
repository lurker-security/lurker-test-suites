import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import stat
import subprocess
import tempfile
import termios
import time


def _controlling_terminal():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def _manifest(root):
    result = {}
    def visit(path, name):
        try:
            s = path.lstat()
        except FileNotFoundError:
            result[name] = {'missing': True}
            return
        row = {'type': stat.S_IFMT(s.st_mode), 'device': s.st_dev,
               'inode': s.st_ino, 'mode': s.st_mode, 'size': s.st_size,
               'links': s.st_nlink}
        result[name] = row
        if stat.S_ISLNK(s.st_mode):
            row['symlink'] = os.readlink(path)
        elif stat.S_ISREG(s.st_mode):
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, 'rb') as stream:
                row['bytes_hex'] = stream.read().hex()
        elif stat.S_ISDIR(s.st_mode):
            row['entries'] = sorted(p.name for p in path.iterdir())
            for child in row['entries']:
                visit(path / child, child if name == '.' else name + '/' + child)
    visit(root, '.')
    return result


def _terminal_run(exe, work, env, selected, confirmation, evidence):
    master = slave = None
    child = None
    transcript = bytearray()
    sent = False
    timed_out = False
    alive_before_cleanup = False
    status = None
    try:
        master, slave = pty.openpty()
        child = subprocess.Popen([str(exe), 'scramble', selected], cwd=work,
                                 env=env, stdin=slave, stdout=slave, stderr=slave,
                                 preexec_fn=_controlling_terminal, close_fds=True)
        os.close(slave)
        slave = None
        deadline = time.monotonic() + 20
        eof = False
        while True:
            if child.poll() is not None and eof:
                break
            if time.monotonic() >= deadline:
                timed_out = True
                break
            ready, _, _ = select.select([master] if not eof else [], [], [], 0.05)
            if ready:
                try:
                    chunk = os.read(master, 65536)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    chunk = b''
                if not chunk:
                    eof = True
                transcript.extend(chunk)
                if not sent and b'Type the action name to continue: ' in transcript:
                    os.write(master, confirmation.encode('ascii'))
                    sent = True
            if eof and child.poll() is not None:
                break
        if not timed_out:
            status = child.wait(timeout=max(0.01, deadline - time.monotonic()))
    finally:
        try:
            if child is not None:
                alive_before_cleanup = child.poll() is None
                if alive_before_cleanup:
                    child.terminate()
                    try:
                        child.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=2)
                else:
                    child.wait(timeout=2)
        finally:
            for fd in (slave, master):
                if fd is not None:
                    os.close(fd)
            (evidence / 'terminal.txt').write_bytes(transcript)
            (evidence / 'process.json').write_text(json.dumps({
                'argv': [str(exe), 'scramble', selected], 'status': status,
                'watchdog_expired': timed_out, 'confirmation_sent': sent,
                'alive_before_cleanup': alive_before_cleanup,
                'terminal_descriptors_closed': True}), encoding='utf-8')
    if timed_out:
        raise TimeoutError('20-second harness watchdog expired; not a product refusal')
    return status, transcript.decode('utf-8', errors='replace')


def _target_refused(transcript, kind):
    # Only classify the final public error, never the pre-confirmation warning.
    messages = re.findall(r'(?:^|\n)lurker: ([^\r\n]+)', transcript)
    if not messages:
        return False
    message = messages[-1].lower()
    unrelated = r'unknown action|unknown option|usage:|terminal|confirmation|cancelled|permission denied|not found|no such file|administrator'
    if re.search(unrelated, message):
        return False
    class_terms = {
        'symlink': r'symlink|symbolic link|regular[- ]file',
        'directory': r'director|regular[- ]file',
        'multiple-links': r'hard[- ]links?|link count|single[- ]link|one link|multiple links'
    }
    refusal_terms = r'reject|refus|cannot|must|only|require|choose|select|not |unsupported|invalid|single|one '
    return bool(re.search(class_terms[kind], message) and re.search(refusal_terms, message))


def exercise(probe):
    exe = probe.product / 'lurker'
    if os.geteuid() == 0:
        return probe.blocked('refusal-status', 'Requires a nonprivileged invoking user')
    if not exe.is_file() or not os.access(exe, os.X_OK):
        return probe.blocked('refusal-status', 'Revision-matched executable is unavailable at ' + str(exe))
    kind = probe.inputs['target_kind']
    assert kind == probe.variant and kind in ('symlink', 'directory', 'multiple-links')
    assert probe.inputs['selected_path'] == 'selected'
    evidence = probe.tmp / 'evidence'
    evidence.mkdir()
    private = Path(tempfile.mkdtemp(prefix='scramble-', dir=probe.tmp))
    before = after = None
    try:
        work = private / 'work'
        work.mkdir()
        env = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C', 'TERM': 'dumb'}
        for variable, name in [('HOME', 'home'), ('XDG_CONFIG_HOME', 'config'),
                               ('XDG_DATA_HOME', 'data'), ('XDG_CACHE_HOME', 'cache'),
                               ('XDG_STATE_HOME', 'state'), ('XDG_RUNTIME_DIR', 'runtime'),
                               ('TMPDIR', 'tmp')]:
            path = private / name
            path.mkdir(mode=0o700)
            env[variable] = str(path)
        (work / 'unrelated.bin').write_bytes(bytes([85]) * 4096)
        selected = work / 'selected'
        try:
            if kind == 'symlink':
                (work / 'target.bin').write_bytes(bytes([65]) * 4096)
                selected.symlink_to('target.bin')
            elif kind == 'directory':
                selected.mkdir()
                (selected / 'sentinel.bin').write_bytes(bytes([66]) * 4096)
            else:
                selected.write_bytes(bytes([67]) * 4096)
                os.link(selected, work / 'alias.bin')
        except OSError as error:
            return probe.blocked('refusal-status', 'Cannot provision required filesystem target class: ' + str(error))
        before = _manifest(work)
        assert before['unrelated.bin']['bytes_hex'] == (bytes([85]) * 4096).hex()
        if kind == 'symlink':
            assert stat.S_ISLNK(selected.lstat().st_mode)
            assert os.readlink(selected) == 'target.bin'
            assert before['target.bin']['bytes_hex'] == (bytes([65]) * 4096).hex()
        elif kind == 'directory':
            assert stat.S_ISDIR(selected.lstat().st_mode)
            assert before['selected/sentinel.bin']['bytes_hex'] == (bytes([66]) * 4096).hex()
        else:
            assert stat.S_ISREG(selected.lstat().st_mode)
            assert selected.stat().st_nlink == 2
            assert os.path.samestat(selected.stat(), (work / 'alias.bin').stat())
            assert before['selected']['bytes_hex'] == (bytes([67]) * 4096).hex()
            assert before['alias.bin']['bytes_hex'] == before['selected']['bytes_hex']
        probe.capture('baseline', 'protected_before', before)
        (evidence / 'before.json').write_text(json.dumps(before), encoding='utf-8')
        try:
            status, transcript = _terminal_run(exe, work, env, probe.inputs['selected_path'],
                                               probe.inputs['confirmation'], evidence)
            # Collect fresh evidence before any assertion can stop execution.
            after = _manifest(work)
            (evidence / 'after.json').write_text(json.dumps(after), encoding='utf-8')
            try:
                probe.check('refusal-status', status, status != probe.expected('refusal-status'))
            finally:
                probe.check('target-refused', _target_refused(transcript, kind))
        finally:
            if after is None:
                after = _manifest(work)
                (evidence / 'after.json').write_text(json.dumps(after), encoding='utf-8')
            probe.check('protected-state', after)
    finally:
        shutil.rmtree(private)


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
