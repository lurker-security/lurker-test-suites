import base64
import hashlib
import json
import os
import pwd
import shutil
import signal
import stat
import subprocess
import tempfile
from pathlib import Path


def _stop(child):
    if child.poll() is None:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait(timeout=10)


def _run(probe, label, argv, cwd, env):
    child = subprocess.Popen(
        [str(a) for a in argv], cwd=cwd, env=env,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, start_new_session=True,
    )
    try:
        try:
            out, err = child.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            out, err = child.communicate(timeout=10)
            probe.capture('save-inputs' if label == 'preparation' else 'check-sidecar',
                          label + '_timeout', {
                              'stdout': out.decode('utf-8', 'replace'),
                              'stderr': err.decode('utf-8', 'replace'),
                              'returncode': child.returncode,
                          })
            raise AssertionError(label + ' exceeded the harness watchdog; not a product refusal')
        result = {
            'argv': [str(a) for a in argv],
            'returncode': child.returncode,
            'stdout': out.decode('utf-8', 'replace'),
            'stderr': err.decode('utf-8', 'replace'),
        }
        probe.capture('save-inputs' if label == 'preparation' else 'check-sidecar',
                      label + '_result', result)
        return result
    finally:
        _stop(child)


def _manifest(root, source, backup):
    paths = [backup]
    if source.exists():
        paths.extend(sorted(source.rglob('*')))
    result = {}
    for path in paths:
        key = path.relative_to(root).as_posix()
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            result[key] = {'missing': True}
            continue
        if stat.S_ISREG(mode):
            result[key] = list(path.read_bytes())
        elif stat.S_ISLNK(mode):
            result[key] = {'symlink': os.readlink(path)}
        elif not stat.S_ISDIR(mode):
            result[key] = {'nonregular_mode': stat.S_IFMT(mode)}
    return result


def exercise(probe):
    materials = {
        'sidecar-validation-valid': 'valid',
        'sidecar-validation-malformed': 'malformed-encoding',
        'sidecar-validation-digest-mismatch': 'unchanged-digest-altered-content',
    }
    assert probe.variant in materials
    assert probe.inputs['material'] == materials[probe.variant]
    assert probe.inputs['source_name'] == 'source'
    assert probe.inputs['backup_name'] == 'recovery.json'
    executable = probe.product / 'lurker'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('validation-status', 'The supplied built /product/lurker executable is unavailable')
    home = Path('/tmp/home')
    if (os.getuid() != 1000 or os.getgid() != 1000
            or Path(pwd.getpwuid(os.getuid()).pw_dir) != home
            or Path(os.environ.get('HOME', '')) != home):
        return probe.blocked('validation-status', 'Requires the guaranteed disposable UID/GID 1000 account with account home and HOME /tmp/home')
    appstate = home / '.lurker'
    if os.path.lexists(appstate):
        return probe.blocked('validation-status', 'A clean disposable account state is required to identify and clean only runtime state owned by this test; /tmp/home/.lurker already exists')
    try:
        with tempfile.TemporaryDirectory(prefix='sidecar-', dir=probe.tmp) as directory:
            root = Path(directory)
            source = root / 'source'
            source.mkdir(mode=0o700)
            backup = root / 'recovery.json'
            metadata = b'{"EncryptedKey":"synthetic-sidecar-only","Version":2,"ScryptObject":{"N":16},"FeatureFlags":[]}\n'
            (source / 'gocryptfs.conf').write_bytes(metadata)
            env = {
                'PATH': os.defpath, 'HOME': str(home),
                'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8',
            }
            for variable, name in [('TMPDIR', 'tmp'), ('XDG_CONFIG_HOME', 'config'),
                                   ('XDG_CACHE_HOME', 'cache'), ('XDG_DATA_HOME', 'data'),
                                   ('XDG_RUNTIME_DIR', 'runtime')]:
                path = root / name
                path.mkdir(mode=0o700)
                env[variable] = str(path)
            # This case explicitly permits a product-produced baseline bundle.
            prepared = _run(probe, 'preparation', [
                executable, 'metadataBackup', '--method', 'gocryptfs',
                '--output', backup, source,
            ], root, env)
            assert prepared['returncode'] == 0, 'Public metadataBackup failed during fixture preparation'
            bundle = json.loads(backup.read_bytes())
            assert bundle['version'] == 1
            assert bundle['method'] == 'gocryptfs'
            assert bundle['source'] == hashlib.sha256(os.fsencode(source.resolve())).hexdigest()
            assert isinstance(bundle['digest'], str) and bundle['digest']
            decoded = [base64.b64decode(item, validate=True) for item in bundle['files']]
            assert decoded == [metadata]
            material = materials[probe.variant]
            if material == 'malformed-encoding':
                bundle['files'][0] = '!'
                backup.write_text(json.dumps(bundle), encoding='utf-8')
            elif material == 'unchanged-digest-altered-content':
                altered = bytearray(decoded[0])
                # Change a string value, leaving the metadata structurally valid.
                index = altered.index(b'synthetic-sidecar-only')
                altered[index] ^= 1
                assert isinstance(json.loads(bytes(altered))['EncryptedKey'], str)
                bundle['files'][0] = base64.b64encode(altered).decode('ascii')
                backup.write_text(json.dumps(bundle), encoding='utf-8')
            baseline = _manifest(root, source, backup)
            probe.capture('save-inputs', 'baseline', baseline)
            try:
                result = _run(probe, 'validation', [
                    executable, 'check', '--method', 'gocryptfs',
                    '--backup', backup, source,
                ], root, env)
                probe.check('validation-status', result['returncode'] == 0)
                transcript = result['stdout'] + result['stderr']
                probe.check('validation-message', transcript,
                            probe.expected('validation-message') in transcript)
            finally:
                fresh = _manifest(root, source, backup)
                probe.check('inputs-unchanged', fresh)
    finally:
        # The account-state path was absent before this test's product calls.
        if os.path.lexists(appstate):
            if appstate.is_symlink() or not appstate.is_dir():
                appstate.unlink()
            else:
                shutil.rmtree(appstate)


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
