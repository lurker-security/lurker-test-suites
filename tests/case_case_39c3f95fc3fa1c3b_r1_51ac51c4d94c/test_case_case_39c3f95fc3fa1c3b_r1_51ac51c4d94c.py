import errno
import fcntl
import os
from pathlib import Path
import pty
import re
import select
import signal
import stat
import subprocess
import tempfile
import termios
import time


def _process_table():
    rows = {}
    for entry in Path('/proc').iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            text = (entry / 'stat').read_text()
            fields = text[text.rfind(')') + 2:].split()
            rows[int(entry.name)] = {
                'state': fields[0], 'parent': int(fields[1]),
                'group': int(fields[2]), 'start': int(fields[19]),
            }
        except (FileNotFoundError, ProcessLookupError):
            continue
    return rows


def _terminal_session():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def _file_observation(path):
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode):
            return {'regular': False, 'device': before.st_dev, 'inode': before.st_ino}
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            held = os.fstat(fd)
            chunks = []
            while True:
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                chunks.append(chunk)
            after = path.lstat()
            return {
                'regular': True, 'device': held.st_dev, 'inode': held.st_ino,
                'owner': held.st_uid, 'links': held.st_nlink,
                'length': held.st_size, 'bytes_hex': b''.join(chunks).hex(),
                'entry_matches_open': (before.st_dev, before.st_ino) ==
                    (held.st_dev, held.st_ino) == (after.st_dev, after.st_ino),
            }
        finally:
            os.close(fd)
    except FileNotFoundError:
        return {'exists': False}


def exercise(probe):
    if probe.variant not in ('incorrect-confirmation', 'unanswered-terminal'):
        raise AssertionError('Variant is not assigned to this implementation')
    executable = Path('/product/lurker')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('pending-state', 'Revision-matched /product/lurker executable is unavailable')
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        return probe.blocked('pending-state', 'Requires an unprivileged current file owner with equal real/effective UIDs')
    if not Path('/proc/self/stat').is_file():
        return probe.blocked('pending-state', 'Linux read-only process identity inventory is unavailable')
    try:
        master, slave = pty.openpty()
        _process_table()
    except OSError as error:
        for fd in (locals().get('master'), locals().get('slave')):
            if fd is not None:
                os.close(fd)
        return probe.blocked('pending-state', 'PTY or process inventory prerequisite unavailable: ' + str(error))

    process = None
    transcript = bytearray()
    known = {}
    signals_sent = []
    reaped = False
    master_open = True
    slave_open = True
    eof = False

    def discover():
        table = _process_table()
        if process is None:
            return table
        if process.pid in table and process.pid not in known:
            known[process.pid] = table[process.pid]['start']
        changed = True
        while changed:
            changed = False
            for pid, row in table.items():
                parent = row['parent']
                parent_owned = parent in known and parent in table and table[parent]['start'] == known[parent]
                if pid not in known and (row['group'] == process.pid or parent_owned):
                    known[pid] = row['start']
                    changed = True
        return table

    def remaining():
        table = discover()
        return [pid for pid, start in known.items()
                if pid in table and table[pid]['start'] == start]

    def pump(wait):
        nonlocal eof
        if eof:
            time.sleep(wait)
            discover()
            return
        ready, _, _ = select.select([master], [], [], wait)
        if ready:
            try:
                chunk = os.read(master, 65536)
                if chunk:
                    transcript.extend(chunk)
                else:
                    eof = True
            except OSError as error:
                if error.errno == errno.EIO:
                    eof = True
                else:
                    raise
        discover()

    def stop_owned():
        nonlocal reaped, master_open, slave_open
        if process is not None:
            probe.capture('stop-owned', 'before_stop', {
                'time': time.monotonic(), 'returncode': process.poll(),
                'owned_pids': remaining(),
                'transcript': bytes(transcript).decode('utf-8', errors='replace'),
            })
            for sig, grace in ((signal.SIGTERM, 1.0), (signal.SIGKILL, 2.0)):
                table = discover()
                owned = remaining()
                if not owned:
                    break
                # Signal only the invocation's established session/process group.
                grouped = [pid for pid in owned if table.get(pid, {}).get('group') == process.pid]
                if grouped:
                    try:
                        os.killpg(process.pid, sig)
                        signals_sent.append({'group': process.pid, 'signal': int(sig)})
                    except ProcessLookupError:
                        pass
                for pid in owned:
                    row = _process_table().get(pid)
                    if row and row['start'] == known[pid] and row['group'] != process.pid:
                        try:
                            os.kill(pid, sig)
                            signals_sent.append({'pid': pid, 'signal': int(sig)})
                        except ProcessLookupError:
                            pass
                deadline = time.monotonic() + grace
                while time.monotonic() < deadline:
                    process.poll()
                    pump(0.02)
                    if not remaining():
                        break
            process.wait(timeout=2)
            reaped = True
        if master_open:
            os.close(master)
            master_open = False
        if slave_open:
            os.close(slave)
            slave_open = False

    try:
        with tempfile.TemporaryDirectory(prefix='consent-', dir=probe.tmp) as directory:
            root = Path(directory)
            dirs = {name: root / name for name in ('work', 'home', 'tmp', 'config', 'data', 'cache')}
            for path in dirs.values():
                path.mkdir(mode=0o700)
            target = dirs['work'] / 'target.bin'
            neighbor = dirs['work'] / 'neighbor.bin'
            target.write_bytes(probe.inputs['target_content'].encode('utf-8'))
            neighbor.write_bytes(probe.inputs['neighbor_content'].encode('utf-8'))
            baseline = [_file_observation(target), _file_observation(neighbor)]
            for observation, content in zip(baseline, ('CONSENT-SENTINEL\n', 'NEIGHBOR\n')):
                assert observation['regular'] and observation['links'] == 1
                assert observation['owner'] == os.getuid() and observation['entry_matches_open']
                assert observation['bytes_hex'] == content.encode('utf-8').hex()
            probe.capture('baseline', 'target_identity', baseline[0])
            probe.capture('baseline', 'neighbor_identity', baseline[1])
            env = {
                'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'TERM': 'dumb',
                'HOME': str(dirs['home']), 'TMPDIR': str(dirs['tmp']),
                'XDG_CONFIG_HOME': str(dirs['config']),
                'XDG_DATA_HOME': str(dirs['data']), 'XDG_CACHE_HOME': str(dirs['cache']),
            }
            argv = [str(executable), 'scramble', str(target.absolute())]
            stopped = False
            try:
                launched_at = time.monotonic()
                process = subprocess.Popen(argv, cwd=dirs['work'], env=env,
                    stdin=slave, stdout=slave, stderr=slave, close_fds=True,
                    preexec_fn=_terminal_session)
                os.close(slave)
                slave_open = False
                discover()
                marker = b'Type the action name to continue: '
                prompt_deadline = launched_at + 5.0
                while marker not in transcript and time.monotonic() < prompt_deadline:
                    pump(min(0.02, max(0.0, prompt_deadline - time.monotonic())))
                    if process.poll() is not None and eof:
                        break
                prompt_seen = marker in transcript
                prompt_time = time.monotonic() if prompt_seen else None
                prompt_transcript = bytes(transcript)
                delivered_at = None
                if prompt_seen:
                    payload = probe.inputs['confirmation_text'].encode('utf-8')
                    assert payload in (b'not-scramble\n', b'')
                    if payload:
                        assert os.write(master, payload) == len(payload)
                    delivered_at = time.monotonic()
                probe.capture('launch', 'process', {
                    'argv': argv, 'pid': process.pid, 'group': process.pid,
                    'launched_at': launched_at, 'prompt_at': prompt_time,
                    'input_delivered_at': delivered_at, 'prompt_seen': prompt_seen,
                    'transcript': bytes(transcript).decode('utf-8', errors='replace'),
                })
                readings = []
                def sample():
                    readings.append({'time': time.monotonic(),
                        'files': [_file_observation(target), _file_observation(neighbor)]})
                sample()
                start = (prompt_time if probe.variant == 'unanswered-terminal' else delivered_at)
                if start is None:
                    start = time.monotonic()
                deadline = start + probe.inputs['observation_ms'] / 1000.0
                while time.monotonic() < deadline:
                    pump(min(0.05, max(0.0, deadline - time.monotonic())))
                    sample()
                pump(0)
                sample()
                status = 'running' if process.poll() is None else 'exited'
                unchanged = all(row['files'] == baseline for row in readings)
                probe.capture('observe-gate', 'observation', {
                    'start': start, 'end': time.monotonic(), 'status': status,
                    'returncode': process.returncode, 'readings': readings,
                    'transcript': bytes(transcript).decode('utf-8', errors='replace'),
                })
                pending_ok = prompt_seen and re.fullmatch(probe.expected('pending-state'), status) is not None
                if probe.variant == 'unanswered-terminal':
                    # The exposed confirmation prints its prompt then blocks in read_line.
                    pending_ok = pending_ok and bytes(transcript) == prompt_transcript
                probe.check('pending-state', status, pending_ok)
                probe.check('unchanged-during-gate', unchanged)
            finally:
                stop_owned()
                stopped = True
                final_files = [_file_observation(target), _file_observation(neighbor)]
                survivors = remaining()
                probe.capture('stop-owned', 'release', {
                    'signals': signals_sent, 'reaped': reaped,
                    'returncode': process.returncode if process is not None else None,
                    'survivors': survivors, 'files': final_files,
                    'transcript': bytes(transcript).decode('utf-8', errors='replace'),
                })
                if survivors:
                    raise AssertionError('Owned processes remain after bounded cleanup')
            probe.check('owned-child-released', len(survivors))
            probe.check('unchanged-after-stop', final_files == baseline)
    finally:
        if process is not None and not reaped:
            stop_owned()
        if master_open:
            os.close(master)
        if slave_open:
            os.close(slave)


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
