import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import tempfile
import threading


def _manifest(root):
    result = []
    for path in [root, *sorted(root.rglob('*'), key=lambda p: p.relative_to(root).as_posix())]:
        info = path.lstat()
        entry = {
            'name': '.' if path == root else path.relative_to(root).as_posix(),
            'mode': stat.S_IMODE(info.st_mode),
        }
        if stat.S_ISREG(info.st_mode):
            entry.update(type='file', bytes_hex=path.read_bytes().hex())
        elif stat.S_ISDIR(info.st_mode):
            entry['type'] = 'directory'
        elif stat.S_ISLNK(info.st_mode):
            entry.update(type='symlink', target=os.readlink(path))
        else:
            entry.update(type='other', file_type=stat.S_IFMT(info.st_mode))
        result.append(entry)
    return result


def _kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _submit(executable, payload, root, environment):
    process = subprocess.Popen(
        [str(executable), '--as-root', 'run'], cwd=root, env=environment,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True,
    )
    pipe = process.stdin
    process.stdin = None
    write_errors = []

    def write_input():
        try:
            remaining = memoryview(payload)
            while remaining:
                count = os.write(pipe.fileno(), remaining)
                if count <= 0:
                    raise OSError('stdin write made no progress')
                remaining = remaining[count:]
        except Exception as error:
            write_errors.append(str(error))
        finally:
            pipe.close()

    writer = threading.Thread(target=write_input, daemon=True)
    failure = None
    try:
        writer.start()
        try:
            stdout, stderr = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            failure = 'Helper did not complete naturally within 10 seconds.'
            _kill_group(process)
            stdout, stderr = process.communicate(timeout=2)
        writer.join(timeout=1)
        if writer.is_alive():
            failure = failure or 'stdin writer did not finish.'
        if write_errors:
            failure = failure or ('stdin write failed: ' + '; '.join(write_errors))
        return stdout, stderr, process.returncode, failure
    finally:
        _kill_group(process)
        process.wait(timeout=2)
        if writer.ident is not None:
            writer.join(timeout=2)
            if writer.is_alive():
                raise AssertionError('Owned stdin writer failed to terminate during cleanup.')


def _reject_constant(value):
    raise ValueError('Not a JSON constant: ' + value)


def exercise(probe):
    executable = Path('/product/lurker-helper')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('slot-stage', 'Revision-matched /product/lurker-helper executable is unavailable.')
    if os.geteuid() == 0:
        return probe.blocked('slot-stage', 'The --as-root authority guard requires an ordinary user with effective UID nonzero; no elevation or identity substitution is permitted.')
    variants = {
        'slot-omitted': (False, None),
        'slot-negative': (True, -1),
        'slot-zero': (True, 0),
        'slot-one': (True, 1),
        'slot-254': (True, 254),
        'slot-255': (True, 255),
        'slot-256': (True, 256),
    }
    assert probe.variant in variants
    present = probe.inputs['slot_present']
    slot = probe.inputs['slot_value']
    assert type(present) is bool
    assert (present, slot) == variants[probe.variant]
    if present:
        assert type(slot) is int

    with tempfile.TemporaryDirectory(prefix='helper-slot-', dir=probe.tmp) as directory:
        root = Path(directory).resolve()
        (root / 'target.bin').write_bytes(b'SYNTHETIC-NOT-A-VAULT')
        (root / 'keep.txt').write_bytes(b'KEEP-A')
        paths = {}
        for name in ('home', 'config', 'data', 'cache', 'runtime', 'empty-bin'):
            paths[name] = root / name
            paths[name].mkdir(mode=0o700)
        environment = {
            'HOME': str(paths['home']),
            'XDG_CONFIG_HOME': str(paths['config']),
            'XDG_DATA_HOME': str(paths['data']),
            'XDG_CACHE_HOME': str(paths['cache']),
            'XDG_RUNTIME_DIR': str(paths['runtime']),
            'XDG_CONFIG_DIRS': str(paths['config']),
            'XDG_DATA_DIRS': str(paths['data']),
            'PATH': str(paths['empty-bin']),
        }
        # Source contract: api.rs CommandAction (lines 6-13),
        # KeyslotOperation (263-269), and KeyslotsCommand (271-288).
        request = {
            'action': 'keyslots',
            'privilege_mode': 'privileged',
            'source': str(root / 'target.bin'),
            'operation': 'list',
        }
        if present:
            request['slot'] = slot
        baseline = _manifest(root)
        probe.capture('baseline', 'manifest', baseline)
        payload = json.dumps(request, separators=(',', ':')).encode('utf-8')
        probe.capture('baseline', 'request', request)
        probe.capture('submit', 'effective_uid', os.geteuid())
        stdout, stderr, status, failure = _submit(executable, payload, root, environment)
        probe.capture('submit', 'stdout_hex', stdout.hex())
        probe.capture('submit', 'stderr_hex', stderr.hex())
        probe.capture('submit', 'exit_status', status)
        probe.capture('submit', 'transport_failure', failure)
        fresh = _manifest(root)
        probe.capture('fresh-state', 'manifest', fresh)
        if failure is not None:
            raise AssertionError(failure)
        response = json.loads(stdout.decode('utf-8'), parse_constant=_reject_constant)
        assert isinstance(response, dict), 'Response is not an OperationResponse object.'
        assert type(response.get('ok')) is bool, 'Response.ok is not boolean.'
        assert isinstance(response.get('logs'), list), 'Response.logs is not an array.'
        assert isinstance(response.get('error'), str), 'Response.error is not a string.'
        probe.check('slot-stage', response['error'])
        probe.check('error-envelope', response['ok'])
        probe.check('state-unchanged', fresh)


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
