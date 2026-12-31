import hashlib
import os
from pathlib import Path
import stat
import subprocess
import tempfile


_SENTINEL = b'length-sentinel-v1'
_ALPHABET = frozenset('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_')


def _manifest(root):
    result = {}

    def visit(path):
        info = path.lstat()
        entry = {
            'mode': info.st_mode,
            'uid': info.st_uid,
            'gid': info.st_gid,
            'device': info.st_dev,
            'inode': info.st_ino,
            'links': info.st_nlink,
            'size': info.st_size,
            'mtime_ns': info.st_mtime_ns,
            'ctime_ns': info.st_ctime_ns,
            'rdev': info.st_rdev,
            'blocks': getattr(info, 'st_blocks', None),
        }
        if stat.S_ISREG(info.st_mode):
            data = path.read_bytes()
            entry['sha256'] = hashlib.sha256(data).hexdigest()
            if path == root / 'work' / 'sentinel.txt':
                # Never retain unexpected file contents, which could be a credential.
                entry['sentinel_bytes'] = list(data) if data == _SENTINEL else None
            del data
        elif stat.S_ISLNK(info.st_mode):
            entry['target'] = os.readlink(path)
        result[path.relative_to(root).as_posix()] = entry
        if stat.S_ISDIR(info.st_mode):
            for child in sorted(path.iterdir(), key=lambda p: p.name):
                visit(child)

    visit(root)
    return result


def _run_help(executable, cwd, env):
    with subprocess.Popen(
        [str(executable), 'help', 'generatePassphrase'],
        cwd=cwd, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True,
    ) as child:
        try:
            out, err = child.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate()
            raise AssertionError('Public generation help timed out') from None
        if child.returncode != 0:
            raise AssertionError('Public generation help failed')
        text = out.decode('utf-8')
        if 'lurker generatePassphrase [OPTIONS]' not in text:
            raise AssertionError('Generation help did not expose the assigned action grammar')
        if not any(line.startswith('  --length N ') for line in text.splitlines()):
            raise AssertionError('Generation help did not expose --length N')


def _generate_metrics(executable, cwd, env, length):
    out = err = b''
    credential = diagnostic = ''
    child = None
    try:
        child = subprocess.Popen(
            [str(executable), 'generatePassphrase', '--length', length],
            cwd=cwd, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            out, err = child.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate()
            raise AssertionError('Generation exceeded its 10000 ms deadline') from None
        # The CLI's writeln output delimiter is one LF; preserve all other bytes.
        payload = out[:-1] if out.endswith(b'\n') else out
        credential = payload.decode('utf-8', errors='replace')
        present = bool(credential)
        diagnostic = err.decode('utf-8', errors='replace')
        if credential:
            diagnostic = diagnostic.replace(credential, '<redacted>')
        result = (
            child.returncode == 0,
            present,
            len(credential) if present else None,
            all(char in _ALPHABET for char in credential),
            diagnostic,
        )
        payload = b''
        return result
    finally:
        out = err = b''
        credential = diagnostic = ''
        if child is not None:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            if child.stdout is not None:
                child.stdout.close()
            if child.stderr is not None:
                child.stderr.close()


def exercise(probe):
    executable = probe.product / 'lurker'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('status', 'The revision-matched /product/lurker executable is unavailable')
    if os.geteuid() == 0:
        return probe.blocked('status', 'This case requires an unprivileged worker identity')
    if not os.access('/dev/urandom', os.R_OK):
        return probe.blocked('status', 'Readable system randomness at /dev/urandom is unavailable')

    with tempfile.TemporaryDirectory(prefix='length-boundary-', dir=probe.tmp) as directory:
        root = Path(directory)
        paths = {name: root / name for name in ('work', 'home', 'runtime', 'preferences', 'temporary', 'data', 'cache')}
        for path in paths.values():
            path.mkdir(mode=0o700)
        env = {
            'HOME': str(paths['home']),
            'XDG_RUNTIME_DIR': str(paths['runtime']),
            'XDG_CONFIG_HOME': str(paths['preferences']),
            'XDG_DATA_HOME': str(paths['data']),
            'XDG_CACHE_HOME': str(paths['cache']),
            'TMPDIR': str(paths['temporary']),
            'TMP': str(paths['temporary']),
            'TEMP': str(paths['temporary']),
            'LC_ALL': 'C',
            'PATH': '/usr/bin:/bin',
        }
        _run_help(executable, paths['work'], env)
        (paths['work'] / 'sentinel.txt').write_bytes(_SENTINEL)
        baseline = _manifest(root)
        probe.capture('baseline', 'manifest', baseline)
        after = None
        try:
            try:
                metrics = _generate_metrics(executable, paths['work'], env, probe.inputs['length_text'])
            finally:
                # Independently reread before any check can abort execution or cleanup.
                after = _manifest(root)
            success, present, count, alphabet, diagnostic = metrics
            del metrics
            probe.check('status', success)
            probe.check('credential', present)
            probe.check('count', count)
            probe.check('alphabet', alphabet)
            probe.check('diagnostic', diagnostic, probe.expected('diagnostic') in diagnostic)
            probe.check('unchanged', after)
        finally:
            # Keep only non-secret observations; TemporaryDirectory removes owned state.
            if after is None:
                after = _manifest(root)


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
