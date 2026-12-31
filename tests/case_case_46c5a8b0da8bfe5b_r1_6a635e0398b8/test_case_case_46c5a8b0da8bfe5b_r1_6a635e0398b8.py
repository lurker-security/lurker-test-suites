import os
import platform
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def _group_alive(pid):
    try:
        os.killpg(pid, 0)
        return True
    except ProcessLookupError:
        return False


def _read_sentinel(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        return None, {'error': type(exc).__name__, 'errno': exc.errno}
    with os.fdopen(fd, 'rb') as stream:
        mode = os.fstat(stream.fileno()).st_mode
        if not stat.S_ISREG(mode):
            return None, {'mode': mode, 'regular': False}
        data = stream.read()
        return data.decode('utf-8', errors='backslashreplace'), {
            'mode': mode, 'regular': True, 'bytes_hex': data.hex()
        }


def exercise(probe):
    executable = Path('/product/lurker-helper')
    if sys.platform != 'linux' or platform.machine().lower() not in ('x86_64', 'amd64'):
        return probe.blocked('status-64', 'Requires the revision-matched Linux x86_64 helper build.')
    if os.geteuid() == 0:
        return probe.blocked('status-64', 'Requires an unprivileged worker account; --as-root is syntax only.')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('status-64', 'Required executable /product/lurker-helper is unavailable.')

    allowed = {
        'missing-endpoint': ['loop-lease'],
        'extra-endpoint': ['loop-lease', 'endpoint-a.sock', 'endpoint-b.sock'],
        'as-root-syntax': ['--as-root', 'loop-lease', 'endpoint-a.sock'],
    }
    argv = probe.inputs['argv']
    if argv != allowed[probe.variant]:
        raise ValueError('Argument vector does not match the assigned variant')

    root = None
    child = None
    try:
        try:
            root = Path(tempfile.mkdtemp(prefix='loop-refusal-', dir=probe.tmp))
            os.chmod(root, 0o700)
            directories = {name: root / name for name in ('work', 'home', 'tmp', 'runtime')}
            for directory in directories.values():
                directory.mkdir(mode=0o700)
            work = directories['work']
            (work / 'sentinel.txt').write_bytes(b'loop-lease-refusal\n')
        except OSError as exc:
            return probe.blocked('status-64', 'Cannot prepare private disposable state: ' + str(exc))

        env = {
            'PATH': '/usr/bin:/bin',
            'HOME': str(directories['home']),
            'TMPDIR': str(directories['tmp']),
            'XDG_RUNTIME_DIR': str(directories['runtime']),
            'LANG': 'C',
        }
        stdout_path = root / 'stdout.dat'
        stderr_path = root / 'stderr.dat'
        status = None
        timed_out = False
        started = time.monotonic()
        with stdout_path.open('wb') as stdout, stderr_path.open('wb') as stderr:
            child = subprocess.Popen(
                [str(executable), *argv],
                cwd=work, env=env, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, start_new_session=True,
            )
            try:
                status = child.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                timed_out = True
            elapsed = time.monotonic() - started

        out = stdout_path.read_bytes()
        err = stderr_path.read_bytes()
        probe.capture('invoke', 'completion', {
            'argv': [str(executable), *argv],
            'elapsed_seconds': elapsed,
            'timed_out': timed_out,
            'normal_completion': not timed_out,
            'return_status': status,
            'stdout_hex': out.hex(),
            'stderr_hex': err.hex(),
        })

        # Preserve all refusal side effects before any assertion can stop execution.
        listing = []
        with os.scandir(work) as entries:
            for entry in entries:
                listing.append({'name': entry.name, 'mode': entry.stat(follow_symlinks=False).st_mode})
        listing.sort(key=lambda entry: entry['name'])
        sentinel, sentinel_evidence = _read_sentinel(work / 'sentinel.txt')
        probe.capture('inspect-before-cleanup', 'filesystem-and-process', {
            'timestamp_ns': time.time_ns(),
            'entries': listing,
            'sentinel': sentinel_evidence,
            'owned_leader_alive': child.poll() is None,
            'owned_group_alive': _group_alive(child.pid),
        })

        probe.check('status-64', status)
        probe.check('stdout-empty', out.decode('utf-8', errors='backslashreplace'))
        probe.check('stderr-empty', err.decode('utf-8', errors='backslashreplace'))
        probe.check('work-unchanged', [entry['name'] for entry in listing])
        probe.check('sentinel-preserved', sentinel)
    finally:
        cleanup_errors = []
        try:
            if child is not None:
                probe.capture('cleanup-owned-state', 'before-teardown', {
                    'leader_alive': child.poll() is None,
                    'group_alive': _group_alive(child.pid),
                })
                if _group_alive(child.pid):
                    try:
                        os.killpg(child.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    deadline = time.monotonic() + 0.25
                    while _group_alive(child.pid) and time.monotonic() < deadline:
                        child.poll()
                        time.sleep(0.01)
                    if _group_alive(child.pid):
                        try:
                            os.killpg(child.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                child.wait(timeout=2.0)
        except Exception as exc:
            cleanup_errors.append('Owned process cleanup: ' + repr(exc))
        finally:
            if root is not None:
                try:
                    shutil.rmtree(root)
                except Exception as exc:
                    cleanup_errors.append('Disposable directory cleanup: ' + repr(exc))
        if cleanup_errors:
            probe.capture('cleanup-owned-state', 'errors', cleanup_errors)
            raise RuntimeError('; '.join(cleanup_errors))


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
