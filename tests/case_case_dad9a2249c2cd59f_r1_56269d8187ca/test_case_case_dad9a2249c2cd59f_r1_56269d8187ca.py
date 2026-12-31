import hashlib
import os
import platform
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path


def entries(directory):
    paths = []
    def visit(current):
        with os.scandir(current) as scan:
            children = sorted(scan, key=lambda entry: entry.name)
        for entry in children:
            path = Path(entry.path)
            paths.append(path.relative_to(directory).as_posix())
            if entry.is_dir(follow_symlinks=False):
                visit(path)
    visit(directory)
    return sorted(paths)


def group_members(pgid):
    found = []
    for directory in Path('/proc').iterdir():
        if not directory.name.isdigit():
            continue
        try:
            text = (directory / 'stat').read_text()
            fields = text[text.rfind(')') + 2:].split()
            if int(fields[2]) == pgid and int(fields[3]) == pgid:
                found.append({'pid': int(directory.name), 'state': fields[0], 'start_ticks': fields[19]})
        except (FileNotFoundError, ProcessLookupError):
            continue
    return sorted(found, key=lambda item: item['pid'])


def release(process):
    if group_members(process.pid):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    process.communicate(timeout=5)
    deadline = time.monotonic() + 3
    while any(item['state'] != 'Z' for item in group_members(process.pid)):
        if time.monotonic() >= deadline:
            raise RuntimeError('owned helper process group did not release')
        time.sleep(0.05)


def snapshot(dirs):
    listing = {}
    for name, directory in dirs.items():
        try:
            listing[name] = entries(directory)
        except OSError as error:
            listing[name] = {'enumeration_error': str(error)}
    try:
        sentinel = (dirs['work'] / 'plan-guard.txt').read_bytes()
        value = sentinel.decode('utf-8')
    except (OSError, UnicodeError) as error:
        value = {'read_error': str(error)}
    return listing, value


def decoded(data):
    try:
        return data.decode('utf-8')
    except UnicodeError:
        return {'invalid_utf8_hex': data.hex()}


def exercise(probe):
    if platform.system() != 'Linux' or platform.machine() != 'x86_64' or os.geteuid() == 0:
        return probe.blocked('rejected-status', 'Requires an unprivileged Linux x86_64 caller and the supplied native helper build.')
    executable = probe.product / 'lurker-helper'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('rejected-status', 'The supplied lurker-helper executable is missing or not executable.')
    root = Path(tempfile.mkdtemp(prefix='vault-plan-', dir=probe.tmp))
    process = None
    dirs = {}
    try:
        os.chmod(root, 0o700)
        dirs = {name: root / name for name in ['work', 'home', 'config', 'data', 'cache']}
        for directory in dirs.values():
            directory.mkdir(mode=0o700)
        sentinel = dirs['work'] / 'plan-guard.txt'
        sentinel.write_bytes(b'keep\n')
        baseline_entries, baseline_sentinel = snapshot(dirs)
        assert baseline_entries == {'cache': [], 'config': [], 'data': [], 'home': [], 'work': ['plan-guard.txt']}
        assert baseline_sentinel == 'keep\n'
        env = {'HOME': str(dirs['home']), 'XDG_CONFIG_HOME': str(dirs['config']),
               'XDG_DATA_HOME': str(dirs['data']), 'XDG_CACHE_HOME': str(dirs['cache']),
               'PATH': '/usr/bin:/bin', 'LANG': 'C'}
        argv = [str(executable), *probe.inputs['argv']]
        probe.capture('invoke', 'setup', {
            'argv': argv, 'cwd': str(dirs['work']), 'environment': env,
            'uname': list(platform.uname()), 'uid': os.getuid(), 'euid': os.geteuid(),
            'gid': os.getgid(), 'egid': os.getegid(),
            'authorized_source_revision': '9f4ef2ce8a03875d8ae64d88ee6fd5c30cde7165',
            'artifact_sha256': hashlib.sha256(executable.read_bytes()).hexdigest(),
            'baseline_entries': baseline_entries, 'baseline_sentinel': baseline_sentinel})
        try:
            process = subprocess.Popen(argv, cwd=dirs['work'], env=env,
                                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, start_new_session=True)
        except OSError as error:
            return probe.blocked('rejected-status', 'Cannot launch the supplied native helper: ' + str(error))
        timed_out = False
        try:
            stdout, stderr = process.communicate(timeout=10)
        except subprocess.TimeoutExpired as error:
            timed_out = True
            probe.capture('invoke', 'timeout_partial', {
                'stdout_hex': (error.output or b'').hex(), 'stderr_hex': (error.stderr or b'').hex()})
            release(process)
            stdout, stderr = process.communicate(timeout=5)
        status = None if timed_out else process.returncode
        probe.capture('invoke', 'completion', {'exit_status': status,
                      'reaped_status': process.returncode, 'timed_out': timed_out,
                      'stdout_hex': stdout.hex(), 'stderr_hex': stderr.hex()})
        # Retain both independent filesystem observations even if a process check stops execution.
        actual_entries, actual_sentinel = snapshot(dirs)
        probe.capture('inspect-state', 'entries', actual_entries)
        probe.capture('inspect-state', 'sentinel', actual_sentinel)
        probe.capture('inspect-state', 'remaining_group', group_members(process.pid))
        probe.check('rejected-status', status)
        probe.check('no-plan-output', decoded(stdout))
        probe.check('rejection-stderr', decoded(stderr))
        probe.check('entries-unchanged', actual_entries)
        probe.check('sentinel-unchanged', actual_sentinel)
    finally:
        try:
            listing, guard = snapshot(dirs)
            probe.capture('cleanup', 'pre_cleanup', {
                'entries': listing, 'sentinel': guard,
                'remaining_group': group_members(process.pid) if process is not None else []})
        finally:
            try:
                if process is not None:
                    release(process)
            finally:
                shutil.rmtree(root)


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
