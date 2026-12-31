import os
import re
import subprocess
import tempfile
from pathlib import Path


def _help(probe, executable, arguments, cwd, env, step, key):
    argv = [str(executable), *arguments]
    child = subprocess.Popen(
        argv, cwd=cwd, env=env,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    timed_out = False
    try:
        try:
            stdout, stderr = child.communicate(input=b'', timeout=10)
        except subprocess.TimeoutExpired:
            timed_out = True
            child.kill()
            stdout, stderr = child.communicate(timeout=5)
        result = {
            'argv': argv,
            'stdout': stdout.decode('utf-8', errors='replace'),
            'stderr': stderr.decode('utf-8', errors='replace'),
            'exit_status': child.returncode,
            'timed_out': timed_out,
        }
        probe.capture(step, key, result)
        if timed_out:
            raise AssertionError('Help process exceeded its ten-second deadline')
        return result
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)
        for stream in (child.stdin, child.stdout, child.stderr):
            if stream is not None:
                stream.close()


def exercise(probe):
    executable = Path(probe.product) / 'lurker'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('inventory-completed', 'Revision-matched executable is required at probe.product/lurker')
    if not hasattr(os, 'geteuid') or os.geteuid() == 0:
        return probe.blocked('inventory-completed', 'An unprivileged native Unix process runner is required')

    with tempfile.TemporaryDirectory(prefix='disposal-help-', dir=probe.tmp) as directory:
        root = Path(directory)
        paths = {}
        for name in ('work', 'home', 'config', 'data', 'cache', 'runtime', 'temporary'):
            paths[name] = root / name
            paths[name].mkdir(mode=0o700)
        env = {
            'HOME': str(paths['home']),
            'XDG_CONFIG_HOME': str(paths['config']),
            'XDG_DATA_HOME': str(paths['data']),
            'XDG_CACHE_HOME': str(paths['cache']),
            'XDG_RUNTIME_DIR': str(paths['runtime']),
            'TMPDIR': str(paths['temporary']),
            'LC_ALL': 'C',
            'TERM': 'dumb',
        }
        inventory = _help(probe, executable, ['help'], paths['work'], env,
                          'inventory', 'process')
        probe.check('inventory-completed', inventory['exit_status'])

        # Identify actions from their public catalog purposes, not guessed spellings.
        purposes = {
            'Scramble': 'Overwrite a file with random bytes and keep its original length.',
            'Shred': 'Overwrite a file with random bytes, verify it and delete it.',
        }
        names = {}
        rows = {}
        for role, purpose in purposes.items():
            candidates = []
            for line in inventory['stdout'].splitlines():
                match = re.match(r'^\s*(\S+)\s+(.+)$', line)
                if match and purpose in match.group(2):
                    candidates.append((match.group(1), line))
            if len(candidates) == 1:
                names[role], rows[role] = candidates[0]
        probe.capture('inventory', 'disposal_names', names)
        probe.capture('inventory', 'disposal_table_rows', rows)
        probe.check('disposal-actions-listed',
                    set(names) == set(purposes) and len(set(names.values())) == 2)

        for role, prefix in (('Scramble', 'scramble'), ('Shred', 'shred')):
            result = _help(probe, executable, ['help', names[role]],
                           paths['work'], env, 'named-help', prefix + '_process')
            probe.check(prefix + '-help-completed', result['exit_status'])
            check_id = prefix + '-help-confirmation'
            probe.check(check_id, result['stdout'],
                        probe.expected(check_id) in result['stdout'])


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
