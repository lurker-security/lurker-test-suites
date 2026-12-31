import json
import os
import platform
import signal
import stat
import subprocess
import tempfile
from pathlib import Path

import pytest


def _snapshot(root):
    entries = {}

    def visit(path, relative):
        metadata = path.lstat()
        mode = metadata.st_mode
        item = {'mode': stat.S_IMODE(mode)}
        if stat.S_ISLNK(mode):
            item.update(type='symlink', target=os.readlink(path))
        elif stat.S_ISDIR(mode):
            item['type'] = 'directory'
        elif stat.S_ISREG(mode):
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(descriptor, 'rb') as stream:
                opened = os.fstat(stream.fileno())
                if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
                    raise AssertionError('Snapshot entry changed while opening: ' + relative)
                item.update(type='regular', bytes_hex=stream.read().hex())
        else:
            kinds = [(stat.S_ISFIFO, 'fifo'), (stat.S_ISSOCK, 'socket'),
                     (stat.S_ISBLK, 'block'), (stat.S_ISCHR, 'character')]
            item['type'] = next((name for predicate, name in kinds if predicate(mode)), 'other')
        entries[relative] = item
        if stat.S_ISDIR(mode):
            with os.scandir(path) as directory:
                names = sorted(entry.name for entry in directory)
            for name in names:
                child_relative = name if relative == '.' else relative + '/' + name
                visit(path / name, child_relative)

    visit(root, '.')
    return dict(sorted(entries.items()))


def _inventory_present(stdout):
    text = stdout.decode('utf-8', errors='replace')
    decoder = json.JSONDecoder()
    for offset, character in enumerate(text):
        if character != '{':
            continue
        try:
            value, _ = decoder.raw_decode(text, offset)
        except ValueError:
            continue
        if isinstance(value, dict) and {'ok', 'volumes', 'error'} <= value.keys():
            return True
    return False


def _kill_owned_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def exercise(probe):
    if probe.variant != 'extra-positional':
        raise AssertionError('Unexpected variant: ' + probe.variant)
    executable = Path('/product/lurker-helper')
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        return probe.blocked('argument-rejected', 'Requires the supplied Linux x86_64 helper build.')
    if os.getuid() == 0 or os.geteuid() == 0:
        return probe.blocked('argument-rejected', 'Requires an ordinary non-root execution identity.')
    try:
        executable_metadata = executable.stat()
    except OSError as error:
        return probe.blocked('argument-rejected', 'Supplied helper is unavailable: ' + str(error))
    if not stat.S_ISREG(executable_metadata.st_mode) or not os.access(executable, os.X_OK):
        return probe.blocked('argument-rejected', 'Supplied helper is not an executable regular file.')
    if executable_metadata.st_mode & (stat.S_ISUID | stat.S_ISGID):
        return probe.blocked('argument-rejected', 'The supplied helper must not change identity through set-ID execution.')
    try:
        temporary = tempfile.TemporaryDirectory(prefix='inventory-parser-', dir=probe.tmp)
    except OSError as error:
        return probe.blocked('argument-rejected', 'Cannot allocate the required private temporary tree: ' + str(error))

    with temporary as name:
        root = Path(name)
        process = None
        streams_recorded = False
        try:
            directories = {}
            for key in ('home', 'config', 'data', 'state', 'cache', 'runtime', 'tmp', 'work'):
                directory = root / key
                directory.mkdir(mode=0o700)
                directories[key] = directory
            (directories['work'] / 'sentinel.txt').write_bytes(b'inventory-parser-sentinel\n')
            environment = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C'}
            for variable, key in [('HOME', 'home'), ('XDG_CONFIG_HOME', 'config'),
                                  ('XDG_DATA_HOME', 'data'), ('XDG_STATE_HOME', 'state'),
                                  ('XDG_CACHE_HOME', 'cache'), ('XDG_RUNTIME_DIR', 'runtime'),
                                  ('TMPDIR', 'tmp')]:
                environment[variable] = str(directories[key])
            baseline = _snapshot(root)
            probe.capture('baseline', 'baseline', baseline)
            arguments = [str(executable), 'list-native', probe.inputs['extra_arg']]
            probe.capture('invoke', 'request', {
                'executable': str(executable), 'argv': arguments,
                'uid': os.getuid(), 'euid': os.geteuid(),
                'gid': os.getgid(), 'egid': os.getegid(),
                'cwd': str(directories['work']), 'environment': environment
            })
            process = subprocess.Popen(
                arguments, cwd=directories['work'], env=environment,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                shell=False, close_fds=True, start_new_session=True
            )
            timed_out = False
            try:
                stdout, stderr = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_owned_group(process)
                stdout, stderr = process.communicate(timeout=2)
            probe.capture('invoke', 'completion', {
                'exit_status': process.returncode, 'timed_out': timed_out,
                'stdout_hex': stdout.hex(), 'stderr_hex': stderr.hex()
            })
            streams_recorded = True
            inventory_present = _inventory_present(stdout)
            probe.capture('invoke', 'inventory_response_present', inventory_present)
            after = _snapshot(root)
            probe.capture('inspect-state', 'snapshot', after)
            probe.capture('inspect-state', 'changed_paths', [
                path for path in sorted(set(baseline) | set(after))
                if baseline.get(path) != after.get(path)
            ])
            if timed_out:
                pytest.fail('Helper exceeded the 5000 ms invocation limit; timeout is not parser refusal.')
            probe.check('argument-rejected', process.returncode)
            probe.check('no-inventory', inventory_present)
            probe.check('state-preserved', after, after == baseline)
        finally:
            try:
                if process is not None:
                    _kill_owned_group(process)
                    stdout, stderr = process.communicate(timeout=2)
                    if not streams_recorded:
                        probe.capture('cleanup', 'process_evidence', {
                            'exit_status': process.returncode,
                            'stdout_hex': stdout.hex(), 'stderr_hex': stderr.hex()
                        })
            finally:
                try:
                    available = _snapshot(root)
                except Exception as error:
                    probe.capture('cleanup', 'snapshot_error', str(error))
                    raise
                else:
                    probe.capture('cleanup', 'pre_cleanup_tree', available)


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
