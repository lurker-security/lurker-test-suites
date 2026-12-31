import os
import stat
import subprocess
import tempfile
from pathlib import Path


def exercise(probe):
    executable = Path('/product/lurker')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('exit-success', 'Matching executable /product/lurker is unavailable or not executable.')
    if not hasattr(os, 'geteuid') or os.geteuid() == 0:
        return probe.blocked('exit-success', 'This case requires a nonprivileged process-control worker.')

    with tempfile.TemporaryDirectory(prefix='key-arguments-', dir=probe.tmp) as directory:
        root = Path(directory)
        output = root / 'output'
        output.mkdir(mode=0o700)
        env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}
        for variable, name in (
            ('HOME', 'home'),
            ('XDG_CONFIG_HOME', 'config'),
            ('XDG_DATA_HOME', 'data'),
            ('XDG_CACHE_HOME', 'cache'),
            ('XDG_STATE_HOME', 'state'),
            ('XDG_RUNTIME_DIR', 'runtime'),
            ('TMPDIR', 'temporary'),
        ):
            destination = root / name
            destination.mkdir(mode=0o700)
            env[variable] = str(destination)
        sentinel = output / 'sentinel.txt'
        sentinel.write_bytes(b'KEEP-SENTINEL\n')
        candidate = output / 'candidate.key'
        try:
            candidate.lstat()
        except FileNotFoundError:
            pass
        else:
            raise AssertionError('Fresh candidate destination is already occupied')

        child = subprocess.Popen(
            [str(executable), *probe.inputs['argv']],
            cwd=output,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding='utf-8',
            errors='replace',
        )
        try:
            stdout, stderr = child.communicate(timeout=5)
            probe.capture('invoke', 'completion', {
                'pid': child.pid,
                'returncode': child.returncode,
                'stdout': stdout,
                'stderr': stderr,
            })
            probe.check('exit-success', child.returncode == 0)
            probe.check('success-report', 'Created a private 32-byte key file.' in stdout)
            probe.check('error-report', bool(stderr.strip()))

            entries = sorted(entry.name for entry in output.iterdir())
            sentinel_text = sentinel.read_bytes().decode('ascii')
            try:
                metadata = candidate.lstat()
            except FileNotFoundError:
                size = None
            else:
                size = metadata.st_size if stat.S_ISREG(metadata.st_mode) else 'nonregular'
            probe.check('directory-entries', entries)
            probe.check('sentinel-preserved', sentinel_text)
            probe.check('destination-size', size)
        finally:
            try:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=5)
            finally:
                child.stdout.close()
                child.stderr.close()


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
