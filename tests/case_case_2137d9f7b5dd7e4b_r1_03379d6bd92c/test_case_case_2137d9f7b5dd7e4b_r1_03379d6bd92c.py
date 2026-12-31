import errno
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time


def _manifest(root):
    result = []
    def visit(path):
        info = path.lstat()
        name = path.relative_to(root).as_posix()
        kind = stat.S_IFMT(info.st_mode)
        if stat.S_ISLNK(info.st_mode):
            value = os.readlink(path)
        elif stat.S_ISREG(info.st_mode):
            with path.open('rb') as stream:
                value = stream.read()
        else:
            value = None
        result.append((name, kind, value))
        if stat.S_ISDIR(info.st_mode):
            for child in sorted(path.iterdir(), key=lambda p: p.name):
                visit(child)
    visit(root)
    return result


def _manifest_evidence(entries):
    return [{'name': name, 'type': kind,
             'bytes_hex': value.hex() if isinstance(value, bytes) else None,
             'link_target': value if isinstance(value, str) else None}
            for name, kind, value in entries]


def _sentinel(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        return None, None, error.errno
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            return None, None, 'not-regular'
        return (info.st_dev, info.st_ino), stream.read(), None


def _group_exists(pgid):
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _release(process):
    # The invocation owns a new session/process group; never signal a shared group.
    for sig in (signal.SIGTERM, signal.SIGKILL):
        if _group_exists(process.pid):
            os.killpg(process.pid, sig)
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            continue
        deadline = time.monotonic() + 1
        while _group_exists(process.pid) and time.monotonic() < deadline:
            time.sleep(0.02)
        if not _group_exists(process.pid):
            return True
    return not _group_exists(process.pid)


def exercise(probe):
    if sys.platform != 'linux' or os.geteuid() == 0:
        return probe.blocked('refused-exit', 'Requires a nonprivileged Linux process; no elevation or identity substitution is permitted.')
    binary = probe.product / 'lurker' if probe.product.is_dir() else probe.product
    if not binary.is_file() or not os.access(binary, os.X_OK):
        return probe.blocked('refused-exit', 'The authorized built lurker executable is unavailable or not executable.')

    inputs = probe.inputs
    assert probe.variant == 'missing-source'
    assert inputs['argv'] == ['create', '--method', 'luks2', '--size', '1GiB']
    assert inputs['sentinel_name'] == 'sentinel.txt'
    assert inputs['sentinel_text'] == 'lurker-missing-source-sentinel-v1\n'
    root = Path(tempfile.mkdtemp(prefix='missing-source-', dir=probe.tmp))
    process = None
    released = True
    completed = False
    stdout = b''
    stderr = b''
    before = None
    after = None
    before_identity = None
    before_bytes = None
    after_identity = None
    after_bytes = None
    sentinel_error = None
    watchdog = False
    unexpected_group = False
    rc = None
    try:
        os.chmod(root, 0o700)
        for name in ('work', 'home', 'runtime', 'temp', 'config', 'data', 'cache', 'bin'):
            (root / name).mkdir(mode=0o700)
        working = root / 'work'
        sentinel = working / inputs['sentinel_name']
        sentinel.write_bytes(inputs['sentinel_text'].encode('utf-8'))
        env = {
            'HOME': str(root / 'home'),
            'XDG_RUNTIME_DIR': str(root / 'runtime'),
            'XDG_CONFIG_HOME': str(root / 'config'),
            'XDG_DATA_HOME': str(root / 'data'),
            'XDG_CACHE_HOME': str(root / 'cache'),
            'TMPDIR': str(root / 'temp'), 'TMP': str(root / 'temp'),
            'TEMP': str(root / 'temp'), 'PATH': str(root / 'bin'),
            'LC_ALL': 'C', 'LANG': 'C',
        }
        before_identity, before_bytes, error = _sentinel(sentinel)
        assert error is None
        assert before_bytes == inputs['sentinel_text'].encode('utf-8')
        before = _manifest(root)
        probe.capture('snapshot-before', 'before-manifest', _manifest_evidence(before))
        # Keep the identity tuple in memory; only its integer components are serialized.
        probe.capture('snapshot-before', 'before-sentinel-identity', list(before_identity))
        probe.capture('snapshot-before', 'sentinel-bytes-hex', before_bytes.hex())
        argv = [str(binary), *inputs['argv']]
        probe.capture('invoke-create', 'argv', argv)
        probe.capture('invoke-create', 'working-directory', str(working))
        process = subprocess.Popen(argv, cwd=working, env=env,
                                   stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   start_new_session=True)
        try:
            stdout, stderr = process.communicate(timeout=60)
            rc = process.returncode
            completed = True
            unexpected_group = _group_exists(process.pid)
        except subprocess.TimeoutExpired as error:
            watchdog = True
            stdout = error.output or b''
            stderr = error.stderr or b''
            released = _release(process)
            try:
                stdout, stderr = process.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                released = False
        finally:
            probe.capture('invoke-create', 'completion', {
                'completed': completed, 'watchdog': watchdog,
                'exit-status': rc,
                'unexpected-owned-group': unexpected_group,
            })
            probe.capture('invoke-create', 'stdout-bytes-hex', stdout.hex())
            probe.capture('invoke-create', 'stderr-bytes-hex', stderr.hex())

        after = _manifest(root)
        after_identity, after_bytes, sentinel_error = _sentinel(sentinel)
        probe.capture('inspect-after', 'after-manifest', _manifest_evidence(after))
        probe.capture('inspect-after', 'sentinel-observation', {
            'identity': list(after_identity) if after_identity is not None else None,
            'identity-unchanged': after_identity == before_identity,
            'bytes-hex': after_bytes.hex() if after_bytes is not None else None,
            'read-error': sentinel_error,
        })
        diagnostic = stdout.decode('utf-8', errors='replace') + '\n' + stderr.decode('utf-8', errors='replace')
        probe.capture('invoke-create', 'combined-diagnostic', diagnostic)
        probe.check('refused-exit', rc, completed and rc is not None and rc > 0)
        pattern = '(?i)(invalid arguments for create|supply a source or choose a file method)'
        probe.check('refusal-message', diagnostic, re.search(pattern, diagnostic) is not None)
        probe.check('directory-unchanged', after == before)
        probe.check('sentinel-unchanged', sentinel_error is None and
                    after_identity == before_identity and
                    after_bytes == inputs['sentinel_text'].encode('utf-8'))
        assert not unexpected_group, 'Unexpected owned worker remained after CLI completion'
    finally:
        try:
            if process is not None and _group_exists(process.pid):
                probe.capture('cleanup-owned', 'owned-group-retained', True)
                released = _release(process) and released
            if before is not None and after is None:
                probe.capture('cleanup-owned', 'failure-manifest', _manifest_evidence(_manifest(root)))
                identity, contents, error = _sentinel(root / 'work' / inputs['sentinel_name'])
                probe.capture('cleanup-owned', 'failure-sentinel', {
                    'identity-unchanged': identity == before_identity,
                    'bytes-hex': contents.hex() if contents is not None else None,
                    'read-error': error,
                })
            probe.capture('cleanup-owned', 'release-confirmed', released)
        finally:
            if process is not None:
                if process.stdout is not None:
                    process.stdout.close()
                if process.stderr is not None:
                    process.stderr.close()
            if released:
                shutil.rmtree(root)
        if not released:
            raise AssertionError('Owned process release could not be confirmed; isolated state retained')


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
