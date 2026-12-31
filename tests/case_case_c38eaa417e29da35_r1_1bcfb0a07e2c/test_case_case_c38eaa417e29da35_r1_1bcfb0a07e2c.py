import errno
import fcntl
import json
import os
from pathlib import Path
import pty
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


def _read_file(path):
    try:
        s = path.lstat()
    except FileNotFoundError:
        return {'missing': True}, None
    row = {'identity': {'device': s.st_dev, 'inode': s.st_ino},
           'type': stat.S_IFMT(s.st_mode), 'size': s.st_size, 'links': s.st_nlink}
    data = None
    if stat.S_ISREG(s.st_mode):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as stream:
            descriptor = os.fstat(stream.fileno())
            assert (descriptor.st_dev, descriptor.st_ino) == (s.st_dev, s.st_ino)
            data = stream.read()
            row['read_length'] = len(data)
            row['bytes_hex'] = data.hex()
    elif stat.S_ISLNK(s.st_mode):
        row['symlink'] = os.readlink(path)
    return row, data


def _unrelated(work):
    return {name: _read_file(work / name)[0] for name in ('unrelated.bin', 'another.bin')}


def _terminal_run(exe, work, env, selected, confirmation, evidence):
    master = slave = None
    child = None
    transcript = bytearray()
    sent = False
    timed_out = False
    status = None
    alive_before_cleanup = False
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
        raise TimeoutError('20-second harness watchdog expired; not product completion')
    return status, sent


def _unchanged_runs(data, initial_byte):
    runs = []
    start = None
    for offset, value in enumerate(data):
        if value == initial_byte:
            if start is None:
                start = offset
        elif start is not None:
            runs.append({'offset': start, 'length': offset - start})
            start = None
    if start is not None:
        runs.append({'offset': start, 'length': len(data) - start})
    return runs


def exercise(probe):
    exe = probe.product / 'lurker'
    if os.geteuid() == 0:
        return probe.blocked('completed', 'Requires a nonprivileged invoking user')
    if not exe.is_file() or not os.access(exe, os.X_OK):
        return probe.blocked('completed', 'Revision-matched executable is unavailable at ' + str(exe))
    assert probe.variant in ('terminal-empty', 'terminal-nonempty')
    length = probe.inputs['initial_length']
    initial_byte = probe.inputs['initial_byte']
    is_empty = probe.inputs['is_empty']
    assert length == (0 if probe.variant == 'terminal-empty' else 16384)
    assert is_empty == (length == 0) and initial_byte == 65
    assert probe.inputs['selected_path'] == 'selected.bin'
    original = bytes([initial_byte]) * length
    evidence = probe.tmp / 'evidence'
    evidence.mkdir()
    private = Path(tempfile.mkdtemp(prefix='scramble-', dir=probe.tmp))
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
        selected = work / probe.inputs['selected_path']
        selected.write_bytes(original)
        (work / 'unrelated.bin').write_bytes(bytes([85]) * 4096)
        (work / 'another.bin').write_bytes(bytes([86]) * 4096)
        baseline, data = _read_file(selected)
        assert data == original and baseline['size'] == length
        assert baseline['type'] == stat.S_IFREG and baseline['links'] == 1
        identity = baseline['identity']
        unrelated_before = _unrelated(work)
        initial_names = sorted(p.name for p in work.iterdir())
        probe.capture('baseline', 'selected_identity', identity)
        probe.capture('baseline', 'unrelated_before', unrelated_before)
        (evidence / 'before.json').write_text(json.dumps({
            'selected': baseline, 'unrelated': unrelated_before, 'names': initial_names}), encoding='utf-8')
        outcome = None
        try:
            outcome = _terminal_run(exe, work, env, probe.inputs['selected_path'],
                                    probe.inputs['confirmation'], evidence)
        finally:
            # Fresh reads happen even if the command or an assertion fails.
            final, output = _read_file(selected)
            unrelated_after = _unrelated(work)
            runs = _unchanged_runs(output, initial_byte) if output is not None else []
            regular = (final.get('type') == stat.S_IFREG and final.get('links') == 1
                       and output is not None)
            content_ok = (output == b'' if is_empty else
                          output is not None and output != original and
                          not any(run['length'] >= 64 for run in runs))
            (evidence / 'after.json').write_text(json.dumps({
                'selected': final, 'unrelated': unrelated_after,
                'names': sorted(p.name for p in work.iterdir()),
                'unchanged_runs': runs, 'content_rule': content_ok}), encoding='utf-8')
            try:
                if outcome is not None:
                    status, sent = outcome
                    probe.check('completed', status)
                    assert sent, 'Command exited without the required terminal confirmation interaction'
            finally:
                try:
                    probe.check('retained-regular', regular)
                finally:
                    try:
                        probe.check('retained-length', final.get('read_length'))
                        assert final.get('size') == final.get('read_length'), 'Descriptor/read length mismatch'
                    finally:
                        try:
                            probe.check('retained-identity', final.get('identity'))
                        finally:
                            try:
                                probe.check('content-rule', content_ok)
                            finally:
                                probe.check('unrelated-preserved', unrelated_after)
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
