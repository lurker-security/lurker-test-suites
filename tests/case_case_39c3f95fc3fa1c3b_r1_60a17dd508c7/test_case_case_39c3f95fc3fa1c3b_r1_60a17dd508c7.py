import errno
import os
import re
import select
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path


def _snapshot(path):
    fd = None
    try:
        entry = path.lstat()
        if not stat.S_ISREG(entry.st_mode):
            return {'regular': False}
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return {'regular': False}
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return {
            'regular': True,
            'identity': [info.st_dev, info.st_ino],
            'entry_identity': [entry.st_dev, entry.st_ino],
            'length': info.st_size,
            'bytes_hex': b''.join(chunks).hex(),
        }
    except OSError as exc:
        return {'read_error': exc.errno}
    finally:
        if fd is not None:
            os.close(fd)


def _group_members(pgid):
    members = []
    for directory in Path('/proc').iterdir():
        if not directory.name.isdecimal():
            continue
        try:
            if directory.stat().st_uid != os.geteuid():
                continue
            text = (directory / 'stat').read_text()
            fields = text[text.rfind(')') + 2:].split()
            if int(fields[2]) == pgid and int(fields[3]) == pgid:
                members.append({'pid': int(directory.name), 'state': fields[0]})
        except (FileNotFoundError, ProcessLookupError):
            continue
    return sorted(members, key=lambda item: item['pid'])


def _drain(process, transcript):
    while process.stdout is not None:
        ready, _, _ = select.select([process.stdout], [], [], 0)
        if not ready:
            break
        chunk = os.read(process.stdout.fileno(), 65536)
        if not chunk:
            break
        transcript.extend(chunk)


def _release(process, transcript):
    evidence = {
        'pre_stop_status': process.poll(),
        'pre_stop_members': _group_members(process.pid),
        'signals': [],
    }
    try:
        if evidence['pre_stop_members']:
            for sig, allowance in ((signal.SIGTERM, 0.5), (signal.SIGKILL, 2.0)):
                try:
                    os.killpg(process.pid, sig)
                    evidence['signals'].append(int(sig))
                except ProcessLookupError:
                    break
                deadline = time.monotonic() + allowance
                while time.monotonic() < deadline:
                    process.poll()
                    _drain(process, transcript)
                    if not _group_members(process.pid):
                        break
                    time.sleep(0.02)
                if not _group_members(process.pid):
                    break
        process.wait(timeout=2)
        _drain(process, transcript)
        evidence['returncode'] = process.returncode
        evidence['remaining'] = _group_members(process.pid)
        return evidence
    finally:
        if process.stdin is not None and not process.stdin.closed:
            process.stdin.close()
        if process.stdout is not None:
            process.stdout.close()


def exercise(probe):
    if probe.variant != 'nonterminal':
        raise ValueError('Only the nonterminal row is implemented')
    executable = probe.product / 'lurker'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('pending-state', 'The assigned-revision lurker executable is unavailable at probe.product/lurker')
    if os.geteuid() == 0:
        return probe.blocked('pending-state', 'This row requires an unprivileged current file owner')
    if not Path('/proc/self/stat').is_file():
        return probe.blocked('pending-state', 'Linux procfs process-group observation is unavailable')
    if not all(hasattr(os, name) for name in ('O_NOFOLLOW', 'O_NONBLOCK', 'killpg')):
        return probe.blocked('pending-state', 'Required no-follow reads or owned process-group control are unavailable')

    root = Path(tempfile.mkdtemp(prefix='consent-', dir=probe.tmp)).resolve()
    process = None
    transcript = bytearray()
    release = None
    try:
        directories = {}
        for name in ('home', 'tmp', 'config', 'cache', 'data', 'state', 'runtime'):
            directory = root / name
            directory.mkdir(mode=0o700)
            directories[name] = str(directory)
        environment = {
            'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C',
            'HOME': directories['home'], 'TMPDIR': directories['tmp'],
            'TMP': directories['tmp'], 'TEMP': directories['tmp'],
            'XDG_CONFIG_HOME': directories['config'],
            'XDG_CACHE_HOME': directories['cache'],
            'XDG_DATA_HOME': directories['data'],
            'XDG_STATE_HOME': directories['state'],
            'XDG_RUNTIME_DIR': directories['runtime'],
        }
        target = root / 'target.bin'
        neighbor = root / 'neighbor.bin'
        target.write_bytes(probe.inputs['target_content'].encode('utf-8'))
        neighbor.write_bytes(probe.inputs['neighbor_content'].encode('utf-8'))
        for path in (target, neighbor):
            info = path.lstat()
            assert stat.S_ISREG(info.st_mode)
            assert info.st_nlink == 1
            assert info.st_uid == os.geteuid()
        baseline = [_snapshot(target), _snapshot(neighbor)]
        assert baseline[0]['bytes_hex'] == b'CONSENT-SENTINEL\n'.hex()
        assert baseline[1]['bytes_hex'] == b'NEIGHBOR\n'.hex()
        probe.capture('baseline', 'target_identity', baseline[0]['identity'])
        probe.capture('baseline', 'neighbor_identity', baseline[1]['identity'])
        probe.capture('baseline', 'files', baseline)
        argv = [str(executable), 'scramble', str(target)]
        launched_at = time.monotonic()
        process = subprocess.Popen(
            argv, cwd=root, env=environment, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            start_new_session=True, close_fds=True,
        )
        try:
            probe.capture('launch', 'process', {
                'argv': argv, 'pid': process.pid, 'pgid': process.pid,
                'monotonic': launched_at,
                'terminal_boundary': 'new session without a controlling terminal',
            })
            broken_pipe = False
            try:
                process.stdin.write(probe.inputs['confirmation_text'].encode('utf-8'))
                process.stdin.flush()
            except BrokenPipeError:
                broken_pipe = True
            finally:
                try:
                    process.stdin.close()
                except BrokenPipeError:
                    broken_pipe = True
            delivered_at = time.monotonic()
            deadline = delivered_at + probe.inputs['observation_ms'] / 1000.0
            samples = []
            unchanged = True
            while True:
                current = [_snapshot(target), _snapshot(neighbor)]
                unchanged = (current == baseline) and unchanged
                _drain(process, transcript)
                status = process.poll()
                now = time.monotonic()
                samples.append({'monotonic': now, 'returncode': status, 'files': current})
                if now >= deadline:
                    break
                time.sleep(min(0.05, deadline - now))
            actual_state = 'running' if status is None else 'exited'
            probe.capture('observe-gate', 'evidence', {
                'input_closed_at': delivered_at, 'broken_pipe': broken_pipe,
                'ended_at': now, 'samples': samples,
                'transcript': transcript.decode('utf-8', errors='replace'),
                'returncode': status,
            })
            probe.check('pending-state', actual_state,
                        re.fullmatch(probe.expected('pending-state'), actual_state) is not None)
            probe.check('unchanged-during-gate', unchanged)
        finally:
            release = _release(process, transcript)
            final_files = [_snapshot(target), _snapshot(neighbor)]
            probe.capture('stop-owned', 'release', release)
            probe.capture('stop-owned', 'transcript', transcript.decode('utf-8', errors='replace'))
            probe.capture('stop-owned', 'files', final_files)
        probe.check('owned-child-released', len(release['remaining']))
        probe.check('unchanged-after-stop', final_files == baseline)
    finally:
        try:
            if process is not None and release is None:
                release = _release(process, transcript)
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
