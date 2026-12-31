import os
from pathlib import Path
import subprocess
import tempfile


def exercise(probe):
    executable = Path('/product/lurker')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('help-exit', 'The assigned executable /product/lurker is unavailable or not executable.')
    if os.geteuid() == 0:
        return probe.blocked('help-exit', 'This case requires a nonprivileged process identity.')

    variants = {
        'age-without-output',
        'openssl-without-output',
        'gnupg-without-user-id',
    }
    if probe.variant not in variants:
        raise AssertionError('Unassigned variant')

    with tempfile.TemporaryDirectory(prefix='generation-admission-', dir=probe.tmp) as directory:
        root = Path(directory)
        locations = {}
        for name in ('work', 'home', 'gnupg', 'temporary', 'xdg-config', 'xdg-data', 'xdg-cache', 'xdg-state', 'xdg-runtime', 'evidence'):
            location = root / name
            location.mkdir(mode=0o700)
            locations[name] = location
        (locations['work'] / 'sentinel.txt').write_bytes(b'generation-admission-sentinel\n')
        environment = {
            'PATH': os.defpath,
            'LANG': 'C',
            'LC_ALL': 'C',
            'HOME': str(locations['home']),
            'GNUPGHOME': str(locations['gnupg']),
            'TMPDIR': str(locations['temporary']),
            'TMP': str(locations['temporary']),
            'TEMP': str(locations['temporary']),
            'XDG_CONFIG_HOME': str(locations['xdg-config']),
            'XDG_DATA_HOME': str(locations['xdg-data']),
            'XDG_CACHE_HOME': str(locations['xdg-cache']),
            'XDG_STATE_HOME': str(locations['xdg-state']),
            'XDG_RUNTIME_DIR': str(locations['xdg-runtime']),
        }
        # Only the public help checkpoint is implemented. No generation or
        # backend initialization is attempted without its isolation contract.
        result = subprocess.run(
            [str(executable), 'generateKeyPair', '--help'],
            cwd=locations['work'],
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=30,
            check=False,
        )
        output = result.stdout.decode('utf-8', errors='replace')
        probe.check('help-exit', result.returncode)
        hint = 'Use --output for age or OpenSSL, --user-id for GnuPG.'
        probe.check('help-requirements', output, hint in output)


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
