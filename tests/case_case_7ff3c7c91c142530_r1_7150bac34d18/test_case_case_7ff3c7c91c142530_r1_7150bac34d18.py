import json
import os
import signal
import stat
import subprocess
import tempfile
from pathlib import Path


def stop_owned_group(child):
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    child.wait(timeout=5)


def reject_non_json_constant(value):
    raise ValueError('Non-JSON numeric constant')


def exercise(probe):
    if probe.variant not in ('empty', 'malformed'):
        raise AssertionError('Unexpected variant')
    executable = Path('/product/lurker-helper')
    if os.getuid() == 0 or os.geteuid() == 0:
        return probe.blocked('response_shape', 'Requires an ordinary nonroot process runner.')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('response_shape', 'Revision-matched /product/lurker-helper is unavailable.')
    if executable.stat().st_mode & (stat.S_ISUID | stat.S_ISGID):
        return probe.blocked('response_shape', 'The helper must not have set-user-ID or set-group-ID execution enabled.')

    with tempfile.TemporaryDirectory(prefix='decode-', dir=probe.tmp) as directory:
        root = Path(directory)
        paths = {name: root / name for name in ('home', 'config', 'data', 'cache', 'runtime', 'work', 'empty-path')}
        for path in paths.values():
            path.mkdir(mode=0o700)
        sentinel = paths['work'] / 'sentinel.txt'
        sentinel.write_bytes(b'sentinel-v1\n')
        env = {
            'HOME': str(paths['home']),
            'XDG_CONFIG_HOME': str(paths['config']),
            'XDG_DATA_HOME': str(paths['data']),
            'XDG_CACHE_HOME': str(paths['cache']),
            'XDG_RUNTIME_DIR': str(paths['runtime']),
            'PATH': str(paths['empty-path']),
        }
        child = None
        fresh_recorded = False
        try:
            child = subprocess.Popen(
                [str(executable), 'run'],
                cwd=paths['work'], env=env,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True,
            )
            try:
                stdout, stderr = child.communicate(
                    probe.inputs['stdin_utf8'].encode('utf-8'), timeout=5,
                )
            except subprocess.TimeoutExpired:
                probe.capture('submit', 'timeout', True)
                raise
            probe.capture('submit', 'command', {
                'executable': str(executable),
                'arguments': ['run'],
                'stdout_hex': stdout.hex(),
                'stderr_hex': stderr.hex(),
                'exit_status': child.returncode,
            })
            try:
                response = json.loads(
                    stdout.decode('utf-8'), parse_constant=reject_non_json_constant,
                )
            except (ValueError, UnicodeError):
                response = None
            shape = (
                isinstance(response, dict)
                and type(response.get('ok')) is bool
                and isinstance(response.get('logs'), list)
                and isinstance(response.get('error'), str)
            )
            probe.check('response_shape', shape)
            probe.check('operation_failed', response['ok'])
            probe.check('error_message', response['error'])
            probe.check('final_newline', stdout.endswith(b'\n'))
            probe.check('process_status', child.returncode)
            fresh = sentinel.read_bytes()
            probe.capture('inspect_state', 'sentinel_hex', fresh.hex())
            fresh_recorded = True
            probe.check('sentinels_unchanged', fresh.decode('utf-8'))
        finally:
            try:
                if not fresh_recorded:
                    # Preserve fresh state even when an earlier assertion fails.
                    if sentinel.is_file():
                        probe.capture('inspect_state', 'sentinel-before-cleanup-hex', sentinel.read_bytes().hex())
                    else:
                        probe.capture('inspect_state', 'sentinel-before-cleanup-missing', True)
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
