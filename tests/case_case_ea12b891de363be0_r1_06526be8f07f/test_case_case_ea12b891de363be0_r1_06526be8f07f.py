import hashlib
import json
import os
import platform
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path


def _release_owned_group(child):
    if child.stdin is not None:
        child.stdin.close()
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    child.wait(timeout=5)
    deadline = time.monotonic() + 3
    while True:
        try:
            os.killpg(child.pid, 0)
        except ProcessLookupError:
            return
        if time.monotonic() >= deadline:
            raise RuntimeError('Owned process group remains; disposable state retained')
        time.sleep(0.05)


def exercise(probe):
    # Authorized artifact association: source 9f4ef2ce8a03875d8ae64d88ee6fd5c30cde7165.
    # Independent workspace version: lurker/Cargo.toml:11, 0.1.0.
    variants = {
        'long': ['--version'],
        'short': ['-V'],
        'long-color': ['--version', '--color=always'],
        'short-color': ['-V', '--color=always'],
    }
    assert probe.variant in variants
    argv = probe.inputs['argv']
    assert argv == variants[probe.variant]
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        return probe.blocked('completed', 'Only the revision-associated Linux x86_64 CLI artifact is supplied; this host needs its identified native artifact')
    if os.getuid() == 0 or os.geteuid() == 0:
        return probe.blocked('completed', 'An isolated nonprivileged worker identity is required')
    executable = Path(probe.product) / 'lurker'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('completed', 'The supplied revision-associated executable is missing or not executable: ' + str(executable))

    evidence = Path(tempfile.mkdtemp(prefix='version-evidence-', dir=probe.tmp))
    provenance = {
        'artifact': str(executable),
        'artifact_sha256': hashlib.sha256(executable.read_bytes()).hexdigest(),
        'source_revision_association': '9f4ef2ce8a03875d8ae64d88ee6fd5c30cde7165',
        'association_source': 'authorized project build notes',
        'independent_workspace_version': '0.1.0',
        'host': platform.platform(),
        'argv': [str(executable), *argv],
    }
    (evidence / 'artifact.json').write_text(json.dumps(provenance, indent=2), encoding='utf-8')
    state = Path(tempfile.mkdtemp(prefix='version-state-', dir=probe.tmp))
    child = None
    try:
        directories = {name: state / name for name in ('home', 'work', 'config', 'data', 'cache', 'tmp')}
        for directory in directories.values():
            directory.mkdir()
        env = {
            'PATH': '/usr/bin:/bin',
            'LANG': 'C.UTF-8',
            'LC_ALL': 'C.UTF-8',
            'HOME': str(directories['home']),
            'XDG_CONFIG_HOME': str(directories['config']),
            'XDG_DATA_HOME': str(directories['data']),
            'XDG_CACHE_HOME': str(directories['cache']),
            'TMPDIR': str(directories['tmp']),
        }
        stdout_path = evidence / 'stdout.dat'
        stderr_path = evidence / 'stderr.dat'
        with stdout_path.open('wb') as stdout_file, stderr_path.open('wb') as stderr_file:
            started_wall = time.time()
            started = time.monotonic()
            deadline = started + 10.0
            child = subprocess.Popen(
                [str(executable), *argv],
                cwd=directories['work'], env=env,
                stdin=subprocess.PIPE, stdout=stdout_file, stderr=stderr_file,
                start_new_session=True, close_fds=True,
            )
            completed = False
            status = None
            timed_out = False
            try:
                status = child.wait(timeout=max(0.0, deadline - time.monotonic()))
                completed = time.monotonic() <= deadline
            except subprocess.TimeoutExpired:
                timed_out = True
            finished = time.monotonic()
            # No communicate(): stdin stays empty and open through completion observation.
            record = {
                'pid': child.pid,
                'process_group': child.pid,
                'started_unix_seconds': started_wall,
                'elapsed_seconds': finished - started,
                'completed_before_deadline': completed,
                'wait_timed_out': timed_out,
                'exit_status': status,
                'stdin_bytes_sent': 0,
                'stdin_open_at_observation': not child.stdin.closed,
            }
            (evidence / 'completion.json').write_text(json.dumps(record, indent=2), encoding='utf-8')
            probe.check('completed', completed)
            probe.check('exit_status', status)
            probe.check('version_text', stdout_path.read_bytes().decode('utf-8'))
            probe.check('diagnostics', stderr_path.read_bytes().decode('utf-8'))
    finally:
        # Evidence remains outside disposable HOME/work, including on assertion failure.
        # If release fails, propagate the failure and retain state for recovery.
        if child is not None:
            _release_owned_group(child)
        shutil.rmtree(state)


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
