import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import threading


def _kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _submit(executable, arguments, payload, cwd, environment):
    process = subprocess.Popen(
        [str(executable), *arguments], cwd=cwd, env=environment,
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
    stdout = stderr = b''
    failure = None
    try:
        writer.start()
        try:
            stdout, stderr = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            failure = 'Helper did not complete naturally within 5000 ms.'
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
        return probe.blocked('payload_length', 'Revision-matched /product/lurker-helper executable is unavailable.')
    if os.geteuid() == 0:
        return probe.blocked('payload_length', 'This case requires a nonprivileged process runner with effective UID nonzero.')
    sizes = {'below_limit': 1048575, 'at_limit': 1048576, 'above_limit': 1048577}
    assert probe.variant in sizes
    total_bytes = probe.inputs['total_bytes']
    assert type(total_bytes) is int and total_bytes == sizes[probe.variant]

    with tempfile.TemporaryDirectory(prefix='helper-limit-', dir=probe.tmp) as directory:
        root = Path(directory)
        paths = {}
        for name in ('home', 'config', 'data', 'cache', 'runtime', 'work', 'empty-bin'):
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
        sentinel = paths['work'] / 'sentinel.txt'
        sentinel.write_bytes(b'sentinel-v1\n')
        stdin_bytes = b'{' + b' ' * (total_bytes - 1)
        probe.capture('prepare_payload', 'stdin_bytes', stdin_bytes.decode('ascii'))
        probe.check('payload_length', len(stdin_bytes))
        stdout, stderr, status, failure = _submit(
            executable, ['run'], stdin_bytes, paths['work'], environment,
        )
        probe.capture('submit', 'stdout_hex', stdout.hex())
        probe.capture('submit', 'stderr_hex', stderr.hex())
        probe.capture('submit', 'exit_status', status)
        probe.capture('submit', 'transport_failure', failure)
        # Read before assertions so a response failure cannot erase fresh-state evidence.
        saved_sentinel = sentinel.read_bytes().decode('utf-8')
        probe.capture('inspect_state', 'sentinel', saved_sentinel)
        if failure is not None:
            raise AssertionError(failure)
        response = None
        try:
            response = json.loads(stdout.decode('utf-8'), parse_constant=_reject_constant)
        except (UnicodeError, ValueError):
            pass
        shape = (
            isinstance(response, dict)
            and type(response.get('ok')) is bool
            and isinstance(response.get('logs'), list)
            and isinstance(response.get('error'), str)
        )
        probe.check('response_shape', shape)
        probe.check('operation_failed', response['ok'])
        probe.check('error_class', response['error'])
        probe.check('final_newline', stdout.endswith(b'\n'))
        probe.check('process_status', status)
        probe.check('sentinels_unchanged', saved_sentinel)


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
