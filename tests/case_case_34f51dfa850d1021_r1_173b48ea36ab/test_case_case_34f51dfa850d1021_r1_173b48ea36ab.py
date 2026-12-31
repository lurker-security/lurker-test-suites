import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def _bytes(value):
    return bytes.fromhex(value['bytes_hex']) if isinstance(value, dict) else value.encode('ascii')


def _inventory(root):
    result = {}
    def visit(path, relative):
        info = os.lstat(path)
        kind = stat.S_IFMT(info.st_mode)
        payload = None
        if stat.S_ISREG(info.st_mode):
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as stream:
                payload = stream.read()
        elif stat.S_ISLNK(info.st_mode):
            payload = os.readlink(path)
        result[relative] = (kind, payload)
        if stat.S_ISDIR(info.st_mode):
            for name in sorted(os.listdir(path)):
                visit(os.path.join(path, name), os.path.join(relative, name))
    visit(root, b'')
    return result


def _process(pid):
    try:
        data = Path('/proc', str(pid), 'stat').read_bytes()
    except (FileNotFoundError, ProcessLookupError):
        return None
    fields = data[data.rfind(b')') + 2:].split()
    return (int(pid), fields[0].decode('ascii'), int(fields[3]), int(fields[19]))


def _owned(session):
    found = []
    for entry in os.listdir('/proc'):
        if entry.isdigit():
            info = _process(int(entry))
            if info is not None and info[2] == session and info[1] not in ('Z', 'X'):
                found.append(info)
    return sorted(found)


def _stop(process):
    if process is None:
        return
    # The producer starts a new session. Never signal a worker-wide group.
    deadline = time.monotonic() + 2
    while True:
        remaining = _owned(process.pid)
        for info in remaining:
            current = _process(info[0])
            if current is not None and current[2:] == info[2:]:
                try:
                    os.kill(info[0], signal.SIGKILL)
                except ProcessLookupError:
                    pass
        if process.poll() is None:
            process.kill()
        process.wait(timeout=2)
        if not _owned(process.pid):
            break
        if time.monotonic() >= deadline:
            raise AssertionError('Owned processes survived cleanup')
        time.sleep(0.02)
    for stream in (process.stdout, process.stderr):
        if stream is not None:
            stream.close()


def exercise(probe):
    executable = Path('/product/lurker')
    if not sys.platform.startswith('linux') or os.geteuid() == 0:
        return probe.blocked('completed-error', 'Requires Linux and a nonprivileged Unix account')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('completed-error', 'Supplied executable /product/lurker is unavailable')
    try:
        _process(os.getpid())
        _owned(-1)
    except OSError as error:
        return probe.blocked('completed-error', 'Linux process-session observation unavailable: ' + str(error))
    root = None
    process = None
    observed = False
    try:
        try:
            root = os.fsencode(tempfile.mkdtemp(prefix='native-argv-', dir=probe.tmp))
            locations = {}
            for name in ('work', 'home', 'config', 'data', 'cache', 'state', 'runtime', 'tmp'):
                path = os.path.join(root, name.encode('ascii'))
                os.mkdir(path, 0o700)
                locations[name] = path
            work = locations['work']
            source_name = _bytes(probe.inputs['source_path'])
            source = os.path.join(work, source_name)
            with open(source, 'xb') as stream:
                stream.write(b'X' * 4096)
            if source_name not in os.listdir(work):
                raise OSError('Filesystem did not preserve the exact source filename')
            baseline = _inventory(root)
        except OSError as error:
            return probe.blocked('completed-error', 'Exact-byte disposable fixture unavailable: ' + str(error))
        env = {
            b'HOME': locations['home'], b'XDG_CONFIG_HOME': locations['config'],
            b'XDG_DATA_HOME': locations['data'], b'XDG_CACHE_HOME': locations['cache'],
            b'XDG_STATE_HOME': locations['state'], b'XDG_RUNTIME_DIR': locations['runtime'],
            b'TMPDIR': locations['tmp'], b'TMP': locations['tmp'], b'TEMP': locations['tmp'],
            b'PATH': b'/usr/bin:/bin', b'LANG': b'C', b'LC_ALL': b'C', b'TERM': b'dumb'
        }
        argv = [os.fsencode(executable)] + [_bytes(item) for item in probe.inputs['argv']]
        process = subprocess.Popen(argv, cwd=work, env=env, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   close_fds=True, start_new_session=True)
        timed_out = False
        try:
            stdout, stderr = process.communicate(timeout=5)
        except subprocess.TimeoutExpired as error:
            timed_out = True
            stdout, stderr = error.output or b'', error.stderr or b''
        returncode = process.returncode
        probe.capture('invoke', 'result', {
            'argv_hex': [item.hex() for item in argv], 'source_name_hex': source_name.hex(),
            'timeout': timed_out, 'returncode': returncode,
            'stdout_hex': stdout.hex(), 'stderr_hex': stderr.hex(),
            'stderr_readable': stderr.decode('utf-8', 'backslashreplace')
        })
        message = b'Unrecognized encrypted file. Choose --method age, gnupg or openssl.'
        plain_stderr = re.sub(rb'\x1b\[[0-?]*[ -/]*[@-~]', b'', stderr)
        preserved = False
        try:
            info = os.lstat(source)
            if source_name in os.listdir(work) and stat.S_ISREG(info.st_mode):
                fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, 'rb') as stream:
                    preserved = stat.S_ISREG(os.fstat(stream.fileno()).st_mode) and stream.read(4097) == b'X' * 4096
        except FileNotFoundError:
            pass
        output_exists = os.path.lexists(os.path.join(work, b'recovered.bin'))
        after = _inventory(root)
        survivors = _owned(process.pid)
        changed = baseline != after
        probe.capture('inspect-files', 'state', {
            'source_name_hex': source_name.hex(), 'source_preserved': preserved,
            'output_exists': output_exists, 'inventory_changed': changed,
            'baseline_paths_hex': sorted(key.hex() for key in baseline),
            'after_paths_hex': sorted(key.hex() for key in after),
            'changed_paths_hex': sorted(key.hex() for key in set(baseline) | set(after)
                                        if baseline.get(key) != after.get(key)),
            'live_owned_processes': [list(item) for item in survivors]
        })
        observed = True
        probe.check('completed-error', not timed_out and returncode is not None and returncode > 0 and bool(stderr))
        probe.check('diagnostic-stage', message in plain_stderr)
        probe.check('source-preserved', preserved)
        probe.check('no-output', output_exists)
        probe.check('no-extra-state', changed or bool(survivors))
    finally:
        try:
            if process is not None and not observed:
                probe.capture('inspect-files', 'release-before-cleanup', {
                    'returncode': process.poll(),
                    'live_owned_processes': [list(item) for item in _owned(process.pid)],
                    'paths_hex': sorted(key.hex() for key in _inventory(root))
                })
        finally:
            try:
                _stop(process)
            finally:
                if root is not None:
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
