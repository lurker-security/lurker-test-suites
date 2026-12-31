import json
import os
import signal
import stat
import subprocess
import tempfile
from pathlib import Path


def snapshot(root):
    entries = {}
    for path in [root, *sorted(root.rglob('*'))]:
        info = path.lstat()
        entry = {
            'mode': stat.S_IMODE(info.st_mode),
            'uid': info.st_uid,
            'gid': info.st_gid,
            'device': info.st_dev,
            'inode': info.st_ino,
            'size': info.st_size,
        }
        if stat.S_ISREG(info.st_mode):
            entry.update(type='file', bytes_hex=path.read_bytes().hex())
        elif stat.S_ISDIR(info.st_mode):
            entry.update(type='directory', listing=sorted(p.name for p in path.iterdir()))
        elif stat.S_ISLNK(info.st_mode):
            entry.update(type='symlink', target=os.readlink(path))
        else:
            entry['type'] = 'other'
        entries[path.relative_to(root).as_posix()] = entry
    return entries


def group_survives(pid):
    try:
        os.killpg(pid, 0)
        return True
    except ProcessLookupError:
        return False


def stop_owned_group(child):
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    child.wait(timeout=5)


def exercise(probe):
    if probe.variant != 'unprivileged-reentry':
        raise AssertionError('Unexpected variant')
    executable = Path('/product/lurker-helper')
    if os.getuid() == 0 or os.geteuid() == 0:
        return probe.blocked('exit-status', 'Requires an ordinary nonroot process runner.')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('exit-status', 'Revision-matched /product/lurker-helper is unavailable.')
    if executable.stat().st_mode & (stat.S_ISUID | stat.S_ISGID):
        return probe.blocked('exit-status', 'The helper must not have set-user-ID or set-group-ID execution enabled.')

    with tempfile.TemporaryDirectory(prefix='reentry-', dir=probe.tmp) as directory:
        root = Path(directory)
        paths = {name: root / name for name in ('home', 'config', 'data', 'cache', 'runtime', 'work', 'empty-path')}
        for path in paths.values():
            path.mkdir(mode=0o700)
        target = paths['work'] / probe.inputs['target']
        target.write_bytes(b'reentry-baseline-v1')
        (paths['work'] / 'destination').mkdir()
        env = {
            'HOME': str(paths['home']),
            'XDG_CONFIG_HOME': str(paths['config']),
            'XDG_DATA_HOME': str(paths['data']),
            'XDG_CACHE_HOME': str(paths['cache']),
            'XDG_RUNTIME_DIR': str(paths['runtime']),
            'PATH': str(paths['empty-path']),
        }
        # api.rs:45-62 and model.rs establish this complete Create schema.
        # Optional credential members are absent: decoding needs no credentials,
        # and the assigned refusal precedes request validation.
        request = {
            'action': 'create',
            'privilege_mode': probe.inputs['authority'],
            'target': str(target),
            'size_gb': '1',
            'force': False,
            'source_kind': 'file',
            'volume_type': 'luks',
            'cipher': 'aes',
        }
        baseline = snapshot(root)
        probe.capture('baseline', 'baseline', baseline)
        child = None
        fresh_recorded = False
        try:
            # main.rs:18-25 confirms the selector precedes run.
            child = subprocess.Popen(
                [str(executable), '--as-root', 'run'],
                cwd=paths['work'], env=env,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True,
            )
            try:
                stdout, stderr = child.communicate(json.dumps(request).encode('utf-8'), timeout=10)
            except subprocess.TimeoutExpired:
                probe.capture('invoke', 'timeout', True)
                raise
            probe.capture('invoke', 'command', {
                'executable': str(executable),
                'arguments': ['--as-root', 'run'],
                'stdout_hex': stdout.hex(),
                'stderr': stderr.decode('utf-8', errors='replace'),
                'exit_status': child.returncode,
            })
            probe.check('exit-status', child.returncode)
            try:
                response = json.loads(stdout.decode('utf-8'))
            except (ValueError, UnicodeError):
                response = None
            projected = None
            if isinstance(response, dict):
                projected = {key: response.get(key) for key in ('ok', 'error')}
            probe.check('refusal-envelope', projected)
            one_line = (
                isinstance(response, dict)
                and stdout.endswith(b'\n')
                and stdout.count(b'\n') == 1
                and b'\r' not in stdout
            )
            probe.check('response-line', one_line)
            fresh = snapshot(root)
            surviving = group_survives(child.pid)
            probe.capture('fresh-read', 'snapshot', fresh)
            probe.capture('fresh-read', 'owned-process-group-survives', surviving)
            fresh_recorded = True
            probe.check('unchanged-operands', fresh)
        finally:
            try:
                if not fresh_recorded:
                    probe.capture('fresh-read', 'snapshot-before-cleanup', snapshot(root))
                    if child is not None:
                        probe.capture('fresh-read', 'owned-process-group-survives', group_survives(child.pid))
            finally:
                if child is not None:
                    stop_owned_group(child)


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
