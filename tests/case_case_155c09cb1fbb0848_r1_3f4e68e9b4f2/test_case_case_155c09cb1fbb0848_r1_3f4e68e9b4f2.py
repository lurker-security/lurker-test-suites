import os
import platform
import signal
import subprocess
import tempfile
from pathlib import Path


def _invoke(executable, arguments, work, environment):
    child = subprocess.Popen(
        [str(executable), *arguments], cwd=work, env=environment,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, start_new_session=True,
    )
    try:
        stdout, stderr = child.communicate(timeout=10)
        return child.returncode, stdout, stderr
    except BaseException:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.communicate(timeout=5)
        raise


def exercise(probe):
    assert probe.variant == 'invalid-option'
    arguments = probe.inputs['argv']
    assert arguments == ['capabilities', '--airstrike-unknown-option']
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        return probe.blocked('rejected-status', 'This implementation requires the supplied Linux x86_64 helper build.')
    if os.geteuid() == 0:
        return probe.blocked('rejected-status', 'A non-root subprocess worker is required; no identity change or elevation is permitted.')
    executable = probe.product / 'lurker-helper'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('rejected-status', 'The supplied executable /product/lurker-helper is unavailable or not executable.')
    identity = executable.stat()
    with tempfile.TemporaryDirectory(prefix='invalid-capabilities-', dir=probe.tmp) as root_text:
        root = Path(root_text)
        paths = {name: root / name for name in ('work', 'home', 'config', 'data', 'cache')}
        for path in paths.values():
            path.mkdir(mode=0o700)
        environment = {
            'HOME': str(paths['home']),
            'XDG_CONFIG_HOME': str(paths['config']),
            'XDG_DATA_HOME': str(paths['data']),
            'XDG_CACHE_HOME': str(paths['cache']),
            'PATH': '/usr/bin:/bin',
            'LANG': 'C',
        }
        status, stdout, stderr = _invoke(executable, arguments, paths['work'], environment)
        probe.capture('invoke', 'process', {
            'host': dict(platform.uname()._asdict()),
            'executable': str(executable),
            'device': identity.st_dev, 'inode': identity.st_ino,
            'argv': arguments, 'status': status,
            'stdout_bytes': list(stdout), 'stderr_bytes': list(stderr),
        })
        probe.check('rejected-status', status)
        probe.check('no-capability-response', stdout.decode('utf-8'))
        probe.check('stderr-empty', stderr.decode('utf-8'))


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
