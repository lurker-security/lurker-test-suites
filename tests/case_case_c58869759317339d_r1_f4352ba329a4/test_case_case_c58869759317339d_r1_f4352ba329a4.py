import hashlib
import os
import platform
from pathlib import Path
import subprocess
import sys
import tempfile


def exercise(probe):
    if platform.system() != 'Linux':
        return probe.blocked('host-exit', 'This row requires a genuine Linux host; platform substitution is prohibited.')
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        return probe.blocked('host-exit', 'This row requires an unchanged nonroot identity with matching real and effective UID.')
    if not hasattr(hashlib, 'file_digest'):
        return probe.blocked('host-exit', 'The interpreter lacks hashlib.file_digest used by the authorized script.')

    checkout = Path(probe.source)
    script = checkout / 'lurker/native/folder/cryptomator/freebsd/probe.py'
    for name in ('probe.py', 'generate.py', 'abi_schema.py'):
        if not (script.parent / name).is_file():
            return probe.blocked('host-exit', 'Authorized adjacent Python source is unavailable: ' + name)

    assert probe.variant == 'linux-host-refusal'
    assert probe.inputs['output_name'] == 'new-probe-output'
    assert probe.inputs['sentinel_name'] == 'sentinel.txt'
    assert probe.inputs['sentinel_text'] == 'lurker-host-refusal-sentinel-v1\n'

    with tempfile.TemporaryDirectory(prefix='host-refusal-', dir=probe.tmp) as allocated:
        root = Path(allocated).absolute()
        env = {
            'PATH': os.defpath,
            'HOME': str(root),
            'TMPDIR': str(root),
            'LC_ALL': 'C',
            'PYTHONNOUSERSITE': '1',
            'PYTHONDONTWRITEBYTECODE': '1',
        }
        # Load the actual module and its adjacent imports without invoking main.
        # This is prerequisite validation, not evidence of host refusal.
        loader = (
            'import runpy, sys; '
            'sys.path.insert(0, sys.argv[1]); '
            'runpy.run_path(sys.argv[2], run_name="qualification_import_preflight")'
        )
        try:
            preflight = subprocess.run(
                [sys.executable, '-B', '-c', loader, str(script.parent), str(script)],
                cwd=checkout, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
            )
        except subprocess.TimeoutExpired:
            return probe.blocked('host-exit', 'Authorized script/import prerequisite validation did not complete within 10 seconds.')
        if preflight.returncode != 0:
            return probe.blocked('host-exit', 'The authorized script and adjacent imports cannot load with the selected interpreter; no host-refusal result is credited.')

        parent = root / 'parent'
        parent.mkdir(mode=0o700)
        sentinel = parent / probe.inputs['sentinel_name']
        sentinel.write_bytes(probe.inputs['sentinel_text'].encode('ascii'))
        output = parent / probe.inputs['output_name']
        assert sorted(p.name for p in parent.iterdir()) == ['sentinel.txt']
        assert sentinel.read_bytes() == b'lurker-host-refusal-sentinel-v1\n'
        assert not os.path.lexists(output)

        # subprocess.run kills and reaps its owned process on timeout; a timeout
        # propagates as a failure and is never credited as host refusal.
        result = subprocess.run(
            [sys.executable, '-B', str(script), '--output', str(output)],
            cwd=checkout, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            encoding='utf-8', timeout=30,
        )
        probe.check('host-exit', result.returncode)
        diagnostic = 'This probe requires a genuine native FreeBSD amd64 login user'
        probe.check('host-diagnostic', result.stderr, diagnostic in result.stderr)
        probe.check('host-stdout', result.stdout)

        probe.check('output-absent', os.path.lexists(output))
        probe.check('sentinel-unchanged', sentinel.read_bytes().decode('ascii'))
        probe.check('parent-unchanged', sorted(p.name for p in parent.iterdir()))
        # TemporaryDirectory removes only the allocated fixture root, including
        # unexpected output, on successful completion or any assertion failure.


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
