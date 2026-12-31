import os
import platform
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def _fresh_read(path):
    try:
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        fd = os.open(path, flags)
        with os.fdopen(fd, 'rb') as reader:
            regular = stat.S_ISREG(os.fstat(reader.fileno()).st_mode)
            if not regular:
                return False, None
            return True, reader.read()
    except OSError:
        return False, None


def _collect(child, timeout):
    stdout, stderr = child.communicate(timeout=timeout)
    return {
        'pid': child.pid,
        'returncode': child.returncode,
        'stdout': stdout.decode('utf-8', errors='replace'),
        'stderr': stderr.decode('utf-8', errors='replace'),
    }


def _release(children):
    errors = []
    for child in children:
        try:
            if child.poll() is None:
                child.terminate()
            try:
                child.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.communicate(timeout=3)
        except Exception as exc:
            errors.append(type(exc).__name__)
        finally:
            for stream in (child.stdin, child.stdout, child.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception as exc:
                        errors.append(type(exc).__name__)
    if errors:
        raise RuntimeError('Owned child cleanup failed: ' + ', '.join(errors))


def exercise(probe):
    if probe.variant != 'default':
        raise ValueError('Unexpected variant')
    first_check = '2.publication-outcomes'
    executable = probe.product if probe.product.is_file() else probe.product / 'lurker'
    if not sys.platform.startswith('linux') or platform.machine() != 'x86_64':
        return probe.blocked(first_check, 'This implementation requires the supplied Linux x86_64 executable.')
    if os.geteuid() == 0:
        return probe.blocked(first_check, 'A nonprivileged process-control worker is required.')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked(first_check, 'Matching executable is missing or not executable: ' + str(executable))
    executable = executable.resolve()
    try:
        temporary = tempfile.TemporaryDirectory(prefix='publication-', dir=probe.tmp)
    except OSError as exc:
        return probe.blocked(first_check, 'Cannot allocate writable private scratch state: ' + str(exc))

    children = []
    key_bytes = None
    saved_bytes = None
    with temporary as root_text:
        try:
            root = Path(root_text)
            output = root / 'output'
            output.mkdir()
            environment = {'LC_ALL': 'C'}
            for variable, name in (
                ('HOME', 'home'),
                ('XDG_CONFIG_HOME', 'config'),
                ('XDG_DATA_HOME', 'data'),
                ('XDG_CACHE_HOME', 'cache'),
                ('TMPDIR', 'temporary'),
            ):
                directory = root / name
                directory.mkdir()
                environment[variable] = str(directory)

            initial = output / probe.inputs['1.destination']
            try:
                initial.lstat()
            except FileNotFoundError:
                pass
            else:
                raise AssertionError('Initial destination is occupied')

            # One shared setup; no reset or extra generation between steps.
            argv = [str(executable), 'generateKeyFile', probe.inputs['1.destination']]
            for _ in range(2):
                children.append(subprocess.Popen(
                    argv, cwd=output, env=environment,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                ))
            publishers = tuple(children)
            probe.capture('1', 'publishers', [child.pid for child in publishers])

            deadline = time.monotonic() + 20
            completions = []
            for child in publishers:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('Publishers did not complete within 20 seconds')
                completions.append(_collect(child, remaining))
            probe.capture('2', 'completions', completions)
            probe.check('2.publication-outcomes', sorted(item['returncode'] == 0 for item in completions))
            losers = [item for item in completions if item['returncode'] != 0]
            if len(losers) != 1:
                raise AssertionError('Exactly one unsuccessful publisher is required')
            diagnostic = losers[0]['stdout'] + '\n' + losers[0]['stderr']
            probe.check('2.loser-refusal', diagnostic,
                        re.fullmatch(probe.expected('2.loser-refusal'), diagnostic) is not None)

            regular, contents = _fresh_read(output / probe.inputs['3.destination'])
            probe.capture('3', 'read-length', None if contents is None else len(contents))
            complete = regular and contents is not None and len(contents) == 32
            contents = None
            probe.check('3.complete-file', complete)
            staging = sorted(entry.name for entry in output.iterdir()
                             if entry.name.startswith('.lurker-key-'))
            probe.check('3.staging-released', staging)

            regular, key_bytes = _fresh_read(output / probe.inputs['4.destination'])
            # Credential baseline remains only in local memory, never probe evidence.
            probe.capture('4', 'read-length', None if key_bytes is None else len(key_bytes))
            probe.check('4.new-file-size', regular and key_bytes is not None and len(key_bytes) == 32)

            replay = subprocess.Popen(
                [str(executable), 'generateKeyFile', probe.inputs['5.destination']],
                cwd=output, env=environment, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            children.append(replay)
            replay_result = _collect(replay, 15)
            probe.capture('5', 'completion', replay_result)
            probe.check('5.replay-refused', replay_result['returncode'] == 0)
            diagnostic = replay_result['stdout'] + '\n' + replay_result['stderr']
            probe.check('5.refusal-reason', diagnostic,
                        probe.expected('5.refusal-reason') in diagnostic)

            regular, saved_bytes = _fresh_read(output / probe.inputs['6.destination'])
            preserved = regular and saved_bytes is not None and saved_bytes == key_bytes
            probe.capture('6', 'read-lengths', [
                None if key_bytes is None else len(key_bytes),
                None if saved_bytes is None else len(saved_bytes),
            ])
            # Do not credit 6.saved-bytes-preserved: its bound actual is credential
            # bytes, which cannot be submitted as evidence. Still inspect locally.
            if not preserved:
                raise AssertionError('Fresh post-refusal read did not preserve the publication')
        finally:
            key_bytes = None
            saved_bytes = None
            _release(children)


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
