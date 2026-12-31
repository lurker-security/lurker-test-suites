import os
import platform
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def _release(child):
    try:
        if child.poll() is None:
            child.terminate()
        try:
            child.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate(timeout=3)
    finally:
        for stream in (child.stdin, child.stdout, child.stderr):
            if stream is not None:
                stream.close()


def exercise(probe):
    assert probe.variant == 'ordinary-concurrency'
    assert probe.inputs['destination'] == 'key.bin'
    executable = probe.product / 'lurker'
    if sys.platform != 'linux' or platform.machine().lower() not in ('x86_64', 'amd64'):
        return probe.blocked('publication-outcomes', 'This binding requires the supplied Linux x86_64 executable; matching native artifacts and a runner are needed for other hosts.')
    if os.geteuid() == 0:
        return probe.blocked('publication-outcomes', 'A nonprivileged process identity is required.')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('publication-outcomes', 'The matching executable is required at probe.product/lurker.')

    executable = executable.resolve()
    children = []
    with tempfile.TemporaryDirectory(prefix='publication-', dir=probe.tmp) as temporary:
        root = Path(temporary)
        directories = {}
        for name in ('output', 'home', 'config', 'data', 'cache', 'state', 'runtime', 'temporary'):
            directory = root / name
            directory.mkdir(mode=0o700)
            directories[name] = directory
        output = directories['output']
        destination = output / 'key.bin'
        environment = {
            'HOME': str(directories['home']),
            'XDG_CONFIG_HOME': str(directories['config']),
            'XDG_DATA_HOME': str(directories['data']),
            'XDG_CACHE_HOME': str(directories['cache']),
            'XDG_STATE_HOME': str(directories['state']),
            'XDG_RUNTIME_DIR': str(directories['runtime']),
            'TMPDIR': str(directories['temporary']),
            'TMP': str(directories['temporary']),
            'TEMP': str(directories['temporary']),
            'LC_ALL': 'C',
            'LANG': 'C',
            'PATH': '/usr/bin:/bin',
        }
        try:
            try:
                destination.lstat()
            except FileNotFoundError:
                pass
            else:
                raise AssertionError('Destination must initially be absent')
            assert list(output.iterdir()) == []

            for actor in ('A', 'B'):
                child = subprocess.Popen(
                    [str(executable), 'generateKeyFile', probe.inputs['destination']],
                    cwd=output,
                    env=environment,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                )
                children.append((actor, child))
            probe.capture('launch-publishers', 'publishers', [
                {'actor': actor, 'pid': child.pid} for actor, child in children
            ])

            deadline = time.monotonic() + 20
            completions = []
            for actor, child in children:
                stdout, stderr = child.communicate(timeout=max(0.001, deadline - time.monotonic()))
                completions.append({
                    'actor': actor,
                    'pid': child.pid,
                    'returncode': child.returncode,
                    'stdout': stdout.decode('utf-8', errors='replace'),
                    'stderr': stderr.decode('utf-8', errors='replace'),
                })
            probe.capture('collect-completions', 'results', completions)
            probe.check('publication-outcomes', sorted(item['returncode'] == 0 for item in completions))
            loser = next(item for item in completions if item['returncode'] != 0)
            diagnostic = loser['stdout'] + '\n' + loser['stderr']
            probe.check('loser-refusal', diagnostic, re.fullmatch(probe.expected('loser-refusal'), diagnostic) is not None)

            complete = False
            byte_count = None
            regular = False
            read_error = None
            try:
                descriptor = os.open(destination, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(descriptor, 'rb') as reader:
                    regular = stat.S_ISREG(os.fstat(reader.fileno()).st_mode)
                    if regular:
                        byte_count = 0
                        while True:
                            chunk = reader.read(4096)
                            if not chunk:
                                break
                            byte_count += len(chunk)
                            del chunk
                        complete = byte_count == 32
            except OSError as error:
                read_error = type(error).__name__
            staging = sorted(entry.name for entry in output.iterdir() if entry.name.startswith('.lurker-key-'))
            probe.capture('inspect-publication', 'reader', {
                'regular': regular,
                'byte_count': byte_count,
                'read_error': read_error,
            })
            probe.capture('inspect-publication', 'entries', sorted(entry.name for entry in output.iterdir()))
            probe.check('complete-file', complete)
            probe.check('staging-released', staging)
        finally:
            release_errors = []
            for actor, child in children:
                try:
                    _release(child)
                except Exception as error:
                    release_errors.append({'actor': actor, 'error': type(error).__name__})
            probe.capture('remove-owned-state', 'children', [
                {'actor': actor, 'pid': child.pid, 'returncode': child.returncode}
                for actor, child in children
            ])
            probe.capture('remove-owned-state', 'remaining_entries', sorted(
                str(entry.relative_to(root)) for entry in root.rglob('*')
            ))
            if release_errors:
                probe.capture('remove-owned-state', 'release_errors', release_errors)
                raise RuntimeError('Failed to release an owned publisher')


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
