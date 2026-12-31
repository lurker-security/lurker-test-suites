import base64
import binascii
import hashlib
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path


def _manifest(root):
    result = {}

    def visit(path):
        info = path.lstat()
        entry = {'mode': stat.S_IMODE(info.st_mode)}
        if stat.S_ISDIR(info.st_mode):
            entry['type'] = 'directory'
        elif stat.S_ISREG(info.st_mode):
            entry['type'] = 'file'
            # Read contents afresh; record fingerprints rather than possible secrets.
            flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
            fd = os.open(path, flags)
            try:
                with os.fdopen(fd, 'rb') as stream:
                    digest = hashlib.sha256()
                    size = 0
                    while True:
                        chunk = stream.read(65536)
                        if not chunk:
                            break
                        digest.update(chunk)
                        size += len(chunk)
                    chunk = b''
                entry['content_sha256'] = digest.hexdigest()
                entry['bytes'] = size
            finally:
                # fdopen owns the descriptor after successful construction.
                try:
                    os.close(fd)
                except OSError:
                    pass
        elif stat.S_ISLNK(info.st_mode):
            entry['type'] = 'symlink'
            entry['target'] = os.readlink(path)
        else:
            entry['type'] = 'other'
            entry['file_type'] = stat.S_IFMT(info.st_mode)
        result[path.relative_to(root).as_posix()] = entry
        if stat.S_ISDIR(info.st_mode):
            for child in sorted(path.iterdir(), key=lambda item: item.name):
                visit(child)

    visit(root)
    return result


def _format_metrics(raw):
    payload = raw
    decoded = b''
    try:
        if payload.endswith(b'\r\n'):
            payload = payload[:-2]
        elif payload.endswith(b'\n'):
            payload = payload[:-1]
        if re.fullmatch(rb'[A-Za-z0-9_-]+={0,2}', payload) is None:
            return False, None
        body = payload.rstrip(b'=')
        needed = (-len(body)) % 4
        supplied = len(payload) - len(body)
        if supplied and supplied != needed:
            return False, None
        try:
            decoded = base64.b64decode(body + b'=' * needed,
                                       altchars=b'-_', validate=True)
        except (binascii.Error, ValueError):
            return False, None
        canonical = base64.urlsafe_b64encode(decoded)
        if not supplied:
            canonical = canonical.rstrip(b'=')
        valid = canonical == payload
        count = len(decoded)
        canonical = b''
        return valid, count
    finally:
        raw = payload = decoded = body = b''


def exercise(probe):
    executable = probe.product / 'lurker'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('default-success',
                             'Revision-matched executable /product/lurker is unavailable or not executable.')

    child = None
    stdout = stderr = b''
    with tempfile.TemporaryDirectory(prefix='default-format-', dir=probe.tmp) as directory:
        root = Path(directory)
        paths = {name: root / name for name in
                 ('work', 'home', 'config', 'data', 'cache', 'state', 'runtime', 'tmp')}
        for path in paths.values():
            path.mkdir(mode=0o700)
        paths['runtime'].chmod(0o700)
        (paths['work'] / 'sentinel.txt').write_bytes(b'default-format-sentinel')
        environment = {
            'HOME': str(paths['home']),
            'XDG_CONFIG_HOME': str(paths['config']),
            'XDG_DATA_HOME': str(paths['data']),
            'XDG_CACHE_HOME': str(paths['cache']),
            'XDG_STATE_HOME': str(paths['state']),
            'XDG_RUNTIME_DIR': str(paths['runtime']),
            'TMPDIR': str(paths['tmp']),
            'TMP': str(paths['tmp']),
            'TEMP': str(paths['tmp']),
            'LC_ALL': 'C',
            'LANG': 'C',
            'PATH': '/usr/bin:/bin',
        }
        baseline = _manifest(root)
        probe.capture('snapshot-before', 'baseline', baseline)
        try:
            try:
                child = subprocess.Popen(
                    [str(executable), *probe.inputs['arguments']],
                    cwd=paths['work'], env=environment,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                try:
                    stdout, stderr = child.communicate(timeout=10)
                except subprocess.TimeoutExpired as error:
                    error.output = error.stderr = None
                    child.kill()
                    stdout, stderr = child.communicate(timeout=5)
                status = child.returncode
                valid, count = _format_metrics(stdout)
            finally:
                stdout = stderr = b''
                if child is not None:
                    if child.poll() is None:
                        child.kill()
                    child.wait(timeout=5)
                    if child.stdout is not None:
                        child.stdout.close()
                    if child.stderr is not None:
                        child.stderr.close()
                # Attempt the state observation even when execution fails.
                after = _manifest(root)

            probe.check('default-success', status)
            probe.check('default-format', valid)
            probe.check('default-decoded-size', count)
            probe.check('default-state', after)
        finally:
            stdout = stderr = b''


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
