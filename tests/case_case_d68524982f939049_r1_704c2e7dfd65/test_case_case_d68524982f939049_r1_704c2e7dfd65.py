import os
import platform
import stat
import subprocess
import tempfile
from pathlib import Path


def _snapshot(path):
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return None
    state = {
        'device': metadata.st_dev,
        'inode': metadata.st_ino,
        'type': stat.S_IFMT(metadata.st_mode),
        'mode': stat.S_IMODE(metadata.st_mode),
    }
    if stat.S_ISLNK(metadata.st_mode):
        state['link_text'] = os.readlink(path)
    elif stat.S_ISREG(metadata.st_mode):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as reader:
            if not stat.S_ISREG(os.fstat(reader.fileno()).st_mode):
                raise AssertionError('Protected regular entry changed type during inspection')
            state['bytes'] = reader.read()
    elif stat.S_ISDIR(metadata.st_mode):
        state['children'] = {name: _snapshot(path / name) for name in sorted(os.listdir(path))}
    return state


def _protected(data):
    return {
        'chosen': _snapshot(data / 'chosen'),
        'control': _snapshot(data / 'control.bin'),
        'missing_exists': (data / 'missing.bin').is_symlink() or _snapshot(data / 'missing.bin') is not None,
    }


def _reportable(value):
    if isinstance(value, dict):
        return {key: (len(item) if key == 'bytes' else _reportable(item)) for key, item in value.items()}
    return value


def exercise(probe):
    executable = Path('/product/lurker')
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        return probe.blocked('refused', 'The supplied executable requires Linux x86_64.')
    if os.geteuid() == 0:
        return probe.blocked('refused', 'A nonprivileged worker is required.')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('refused', 'Matching executable /product/lurker is unavailable or not executable.')
    if not probe.tmp.is_dir() or not os.access(probe.tmp, os.W_OK | os.X_OK):
        return probe.blocked('refused', 'The variant temporary directory is not writable and searchable.')
    kind = probe.inputs['entry_type']
    if kind != probe.variant or kind not in ('regular', 'directory', 'symlink-file', 'symlink-dangling') or probe.inputs['destination'] != 'data/chosen':
        raise AssertionError('Unexpected assigned inputs')

    baseline = None
    after = None
    completion = None
    with tempfile.TemporaryDirectory(prefix='occupied-', dir=probe.tmp) as temporary:
        root = Path(temporary)
        data = root / 'data'
        try:
            data.mkdir()
            isolated = {name: root / name for name in ('home', 'temporary', 'config', 'xdg-data', 'cache')}
            for directory in isolated.values():
                directory.mkdir()
            env = {
                'HOME': str(isolated['home']),
                'TMPDIR': str(isolated['temporary']),
                'XDG_CONFIG_HOME': str(isolated['config']),
                'XDG_DATA_HOME': str(isolated['xdg-data']),
                'XDG_CACHE_HOME': str(isolated['cache']),
                'LC_ALL': 'C',
            }
            (data / 'control.bin').write_bytes(b'control-sentinel-0123456789')
            chosen = data / 'chosen'
            if kind == 'regular':
                chosen.write_bytes(b'occupied-sentinel-ABCDEFGHIJKLMNOPQRSTUVWXYZ')
            elif kind == 'directory':
                chosen.mkdir()
                (chosen / 'child.bin').write_bytes(b'directory-child-sentinel')
            else:
                target = 'control.bin' if kind == 'symlink-file' else 'missing.bin'
                try:
                    chosen.symlink_to(target)
                except OSError as error:
                    return probe.blocked('refused', 'Disposable filesystem cannot create the required symbolic link: errno=' + str(error.errno))

            baseline = _protected(data)
            probe.capture('baseline', 'nonsecret-inventory', _reportable(baseline))
            result = subprocess.run(
                [str(executable), 'generateKeyFile', probe.inputs['destination']],
                cwd=root, env=env, input=b'', stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=10, check=False,
            )
            completion = result.returncode
            probe.capture('invoke', 'completion', {'returncode': result.returncode})
            probe.check('refused', result.returncode, result.returncode != 0)

            after = _protected(data)
            preserved = after == baseline
            probe.capture('inspect', 'nonsecret-inventory', _reportable(after))
            probe.capture('inspect', 'protected-state-equal', preserved)
            # No occupied-state-preserved probe.check: its resolved observation
            # includes byte-valued fields forbidden in retained evidence.
            if not preserved:
                raise AssertionError('Protected occupied-destination state changed')
        finally:
            baseline = None
            after = None
            probe.capture('release-and-clean', 'pre-cleanup', {
                'completed_returncode': completion,
                'remaining_data_entries': sorted(p.name for p in data.iterdir()) if data.is_dir() else [],
            })
            # subprocess.run kills and reaps on timeout. TemporaryDirectory
            # removes the owned tree without traversing symbolic links.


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
