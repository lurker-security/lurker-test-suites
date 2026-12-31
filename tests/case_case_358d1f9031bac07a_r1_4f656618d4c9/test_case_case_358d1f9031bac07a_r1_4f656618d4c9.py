import os
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


_ARGUMENTS = {
    'general': ['help', '--color=never'],
    'help-open': ['help', 'open', '--color=never'],
    'open-help': ['open', '--help', '--color=never'],
    'mount-help': ['help', 'mount', '--color=never'],
    'unmount-help': ['help', 'unmount', '--color=never'],
    'unknown': ['help', 'airstrike-unknown-action-17', '--color=never'],
    'early-pipe': ['help', '--color=never'],
}


def _inventory(root):
    result = {}

    def visit(directory):
        with os.scandir(directory) as entries:
            for entry in sorted(entries, key=lambda item: item.name):
                path = Path(entry.path)
                relative = path.relative_to(root).as_posix()
                mode = entry.stat(follow_symlinks=False).st_mode
                if stat.S_ISLNK(mode):
                    result[relative] = ('symlink', os.readlink(path))
                elif stat.S_ISDIR(mode):
                    result[relative] = ('directory',)
                    visit(path)
                elif stat.S_ISREG(mode):
                    result[relative] = ('file', path.read_bytes())
                else:
                    result[relative] = ('special', stat.S_IFMT(mode))

    visit(root)
    return result


def _describe(value):
    if value is None:
        return None
    if value[0] == 'file':
        return {'type': 'file', 'bytes_hex': value[1].hex()}
    if value[0] == 'directory':
        return {'type': 'directory'}
    return {'type': value[0], 'value': value[1]}


def _differences(before, after):
    return [
        {'path': name, 'before': _describe(before.get(name)),
         'after': _describe(after.get(name))}
        for name in sorted(before.keys() | after.keys())
        if before.get(name) != after.get(name)
    ]


def _group_present(pgid):
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    return True


def _stop_owned_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    if process.poll() is None:
        process.wait(timeout=5)


def exercise(probe):
    variant = probe.variant
    if variant not in _ARGUMENTS:
        raise AssertionError('Unassigned variant: ' + variant)
    if sys.platform != 'linux':
        return probe.blocked('exit-result', 'The supplied executable requires a Linux worker.')
    if os.getuid() == 0 or os.geteuid() == 0:
        return probe.blocked('exit-result', 'An isolated nonprivileged caller is required.')
    executable = probe.product / 'lurker'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('exit-result', 'The supplied executable is unavailable: ' + str(executable))
    argv = list(probe.inputs['argv'])
    assert argv == _ARGUMENTS[variant]
    consumer = probe.inputs['consumer']
    assert consumer == ('closed-read-end-before-spawn' if variant == 'early-pipe' else 'capture-all')

    with tempfile.TemporaryDirectory(prefix='help-', dir=probe.tmp) as temporary:
        root = Path(temporary)
        locations = {}
        for name in ('work', 'home', 'config', 'data', 'cache', 'state', 'runtime', 'tmp'):
            locations[name] = root / name
            locations[name].mkdir(mode=0o700)
        (locations['work'] / 'sentinel.txt').write_bytes(b'help-sentinel-17')
        environment = {
            'HOME': str(locations['home']),
            'XDG_CONFIG_HOME': str(locations['config']),
            'XDG_DATA_HOME': str(locations['data']),
            'XDG_CACHE_HOME': str(locations['cache']),
            'XDG_STATE_HOME': str(locations['state']),
            'XDG_RUNTIME_DIR': str(locations['runtime']),
            'TMPDIR': str(locations['tmp']),
            'TMP': str(locations['tmp']),
            'TEMP': str(locations['tmp']),
            'PATH': '/usr/bin:/bin',
            'LANG': 'C.UTF-8',
            'LC_ALL': 'C.UTF-8',
        }
        before = _inventory(root)
        process = None
        write_fd = None
        try:
            stdout_destination = subprocess.PIPE
            if consumer == 'closed-read-end-before-spawn':
                read_fd, write_fd = os.pipe()
                os.close(read_fd)
                stdout_destination = write_fd
            try:
                process = subprocess.Popen(
                    [str(executable), *argv],
                    cwd=locations['work'], env=environment,
                    stdin=subprocess.DEVNULL, stdout=stdout_destination,
                    stderr=subprocess.PIPE, close_fds=True,
                    start_new_session=True,
                )
            finally:
                if write_fd is not None:
                    os.close(write_fd)
                    write_fd = None
            try:
                stdout_bytes, stderr_bytes = process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                _stop_owned_group(process)
                stdout_bytes, stderr_bytes = process.communicate(timeout=5)
                probe.capture('invoke', 'result', {
                    'completed_before_deadline': False,
                    'exit_status': process.returncode,
                    'stdout_hex': None if stdout_bytes is None else stdout_bytes.hex(),
                    'stderr_hex': stderr_bytes.hex(),
                })
                raise AssertionError('Help did not complete within 10000 ms')

            result = {
                'completed_before_deadline': True,
                'exit_status': process.returncode,
                'stdout_hex': None if stdout_bytes is None else stdout_bytes.hex(),
                'stderr_hex': stderr_bytes.hex(),
            }
            probe.capture('invoke', 'result', result)
            # Preserve fresh-state observations before any assertion can stop reporting.
            after = _inventory(root)
            changes = _differences(before, after)
            group_present = _group_present(process.pid)
            probe.capture('fresh-state', 'observations', {
                'filesystem_differences': changes,
                'owned_process_group_present': group_present,
            })
            probe.check('exit-result', result['exit_status'] == 0)
            if variant == 'unknown':
                deviations = []
                if stdout_bytes != b'':
                    deviations.append({
                        'requirement': 'Unknown-action help emits no stdout usage',
                        'stdout_hex': stdout_bytes.hex(),
                    })
                probe.check('usage', deviations)
            probe.check('diagnostic', stderr_bytes.decode('utf-8', errors='backslashreplace'))
            probe.check('unchanged', changes)
        finally:
            if write_fd is not None:
                os.close(write_fd)
            if process is not None:
                try:
                    _stop_owned_group(process)
                finally:
                    for stream in (process.stdout, process.stderr, process.stdin):
                        if stream is not None:
                            stream.close()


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
