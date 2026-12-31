import os
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def exercise(probe):
    executable = Path('/product/lurker')
    if not sys.platform.startswith('linux') or os.geteuid() == 0:
        return probe.blocked('help-prefix', 'Requires Linux and a nonprivileged Unix account')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('help-prefix', 'Supplied executable /product/lurker is unavailable')
    root = None
    endpoints = []
    producers = []
    outcomes = []
    reader = None
    reader_result = {'byte': b'', 'error': None, 'closed': False}
    stop = threading.Event()
    release_recorded = False

    def release_state():
        return {
            'producer_statuses': [p.returncode for p in producers],
            'timeouts': [item['timeout'] for item in outcomes],
            'reader_joined': reader is not None and not reader.is_alive(),
            'reader_error': reader_result['error'],
            'endpoints_closed': [endpoint.closed for endpoint in endpoints]
        }

    def collect(process):
        try:
            _, stderr = process.communicate(timeout=5)
            result = {'timeout': False, 'returncode': process.returncode, 'stderr': stderr}
        except subprocess.TimeoutExpired as error:
            result = {'timeout': True, 'returncode': process.returncode, 'stderr': error.stderr or b''}
        outcomes.append(result)
        return result

    try:
        try:
            root = Path(tempfile.mkdtemp(prefix='help-pipe-', dir=probe.tmp))
            directories = {}
            for name in ('work', 'home', 'config', 'data', 'cache', 'state', 'runtime', 'tmp'):
                directories[name] = root / name
                directories[name].mkdir(mode=0o700)
            read_fd, write_fd = os.pipe()
            read_end = os.fdopen(read_fd, 'rb', buffering=0)
            endpoints.append(read_end)
            write_end = os.fdopen(write_fd, 'wb', buffering=0)
            endpoints.append(write_end)
        except OSError as error:
            return probe.blocked('help-prefix', 'Disposable directories or anonymous pipe unavailable: ' + str(error))
        env = {
            'HOME': str(directories['home']), 'XDG_CONFIG_HOME': str(directories['config']),
            'XDG_DATA_HOME': str(directories['data']), 'XDG_CACHE_HOME': str(directories['cache']),
            'XDG_STATE_HOME': str(directories['state']), 'XDG_RUNTIME_DIR': str(directories['runtime']),
            'TMPDIR': str(directories['tmp']), 'TMP': str(directories['tmp']), 'TEMP': str(directories['tmp']),
            'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C', 'TERM': 'dumb'
        }
        argv = [str(executable)] + list(probe.inputs['argv'])

        def read_prefix():
            try:
                deadline = time.monotonic() + 5
                while not stop.is_set():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        reader_result['error'] = 'Reader deadline exceeded'
                        break
                    ready, _, _ = select.select([read_end], [], [], min(0.05, remaining))
                    if ready:
                        reader_result['byte'] = os.read(read_end.fileno(), 1)
                        break
            except Exception as error:
                reader_result['error'] = repr(error)
            finally:
                read_end.close()
                reader_result['closed'] = True

        first = subprocess.Popen(argv, cwd=directories['work'], env=env,
                                 stdin=subprocess.DEVNULL, stdout=write_end,
                                 stderr=subprocess.PIPE, close_fds=True,
                                 start_new_session=True)
        producers.append(first)
        write_end.close()
        reader = threading.Thread(target=read_prefix, name='owned-help-prefix-reader')
        reader.start()
        prefix = collect(first)
        reader.join(timeout=5.1)
        probe.capture('prefix-close', 'result', {
            'byte_hex': reader_result['byte'].hex(), 'reader_error': reader_result['error'],
            'reader_joined': not reader.is_alive(), 'timeout': prefix['timeout'],
            'returncode': prefix['returncode'], 'stderr_hex': prefix['stderr'].hex()
        })
        probe.check('help-prefix', reader_result['byte'].decode('ascii', 'backslashreplace'))
        probe.check('prefix-exit', prefix['returncode'])
        assert not prefix['timeout'], 'Prefix producer timed out'
        probe.check('prefix-quiet', prefix['stderr'].decode('utf-8', 'backslashreplace'))

        read_fd, write_fd = os.pipe()
        closed_read = os.fdopen(read_fd, 'rb', buffering=0)
        endpoints.append(closed_read)
        closed_write = os.fdopen(write_fd, 'wb', buffering=0)
        endpoints.append(closed_write)
        closed_read.close()
        second = subprocess.Popen(argv, cwd=directories['work'], env=env,
                                  stdin=subprocess.DEVNULL, stdout=closed_write,
                                  stderr=subprocess.PIPE, close_fds=True,
                                  start_new_session=True)
        producers.append(second)
        closed_write.close()
        closed = collect(second)
        probe.capture('closed-reader', 'result', {
            'timeout': closed['timeout'], 'returncode': closed['returncode'],
            'stderr_hex': closed['stderr'].hex()
        })
        probe.check('closed-exit', closed['returncode'])
        assert not closed['timeout'], 'Closed-consumer producer timed out'
        probe.check('quiet-closed-reader', closed['stderr'].decode('utf-8', 'backslashreplace'))

        state = release_state()
        probe.capture('observe-release', 'ownership', state)
        release_recorded = True
        released = (
            len(producers) == 2 and len(outcomes) == 2
            and all(p.returncode is not None for p in producers)
            and not any(item['timeout'] for item in outcomes)
            and not reader.is_alive() and reader_result['closed']
            and reader_result['error'] is None
            and all(endpoint.closed for endpoint in endpoints)
            and all(p.stderr.closed for p in producers)
        )
        probe.check('owned-resources-released', released)
    finally:
        try:
            if not release_recorded:
                probe.capture('observe-release', 'ownership-before-forced-cleanup', release_state())
        finally:
            stop.set()
            try:
                for process in producers:
                    if process.poll() is None:
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                    process.wait(timeout=2)
                    if process.stderr is not None:
                        process.stderr.close()
            finally:
                try:
                    if reader is not None:
                        reader.join(timeout=1)
                        if reader.is_alive():
                            raise AssertionError('Owned reader failed to join during cleanup')
                finally:
                    try:
                        for endpoint in endpoints:
                            if not endpoint.closed:
                                endpoint.close()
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
