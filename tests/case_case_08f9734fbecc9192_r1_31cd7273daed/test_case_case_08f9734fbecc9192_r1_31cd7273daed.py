import json
import os
import platform
import signal
import stat
import subprocess
import tempfile
from pathlib import Path


def manifest(root):
    result = []

    def visit(path, relative):
        info = path.lstat()
        mode = info.st_mode
        entry = {'path': relative, 'permissions': stat.S_IMODE(mode)}
        if stat.S_ISLNK(mode):
            entry.update(type='symlink', target=os.readlink(path))
        elif stat.S_ISREG(mode):
            entry.update(type='file', bytes_hex=path.read_bytes().hex())
        elif stat.S_ISDIR(mode):
            entry.update(type='directory')
        else:
            entry.update(type='other', file_type=stat.S_IFMT(mode))
        result.append(entry)
        if stat.S_ISDIR(mode):
            for child in sorted(path.iterdir(), key=lambda item: item.name):
                visit(child, child.relative_to(root).as_posix())

    visit(root, '.')
    return result


def stop_owned(process):
    if process is None:
        return
    try:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.communicate(timeout=2)
    finally:
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                stream.close()


def exercise(probe):
    hosts = {'archlinux', 'debian', 'ubuntu', 'fedora', 'opensuse', 'gentoo'}
    if probe.variant not in hosts:
        return probe.blocked('process-status', 'No authorized macOS arm64 helper artifact or macOS runner is supplied.')
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        return probe.blocked('process-status', 'This row requires its actual native Linux x86_64 target; host simulation is not permitted.')
    if os.geteuid() == 0:
        return probe.blocked('process-status', 'An ordinary non-root process identity is required.')
    executable = Path('/product/lurker-helper')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('process-status', 'The revision-matched executable /product/lurker-helper is unavailable.')
    assert probe.inputs['host'] == probe.variant
    assert probe.inputs['argv'] == ['list-native']
    argv = [str(executable), *probe.inputs['argv']]
    process = None
    with tempfile.TemporaryDirectory(prefix='inventory-', dir=probe.tmp) as temporary:
        root = Path(temporary)
        root.chmod(0o700)
        try:
            for name in ('work', 'home', 'config', 'cache', 'data', 'state', 'runtime', 'tmp'):
                (root / name).mkdir(mode=0o700)
            (root / 'work' / 'guard.txt').write_bytes(b'inventory-refusal-guard\n')
            environment = {
                'HOME': str(root / 'home'),
                'XDG_CONFIG_HOME': str(root / 'config'),
                'XDG_CACHE_HOME': str(root / 'cache'),
                'XDG_DATA_HOME': str(root / 'data'),
                'XDG_STATE_HOME': str(root / 'state'),
                'XDG_RUNTIME_DIR': str(root / 'runtime'),
                'TMPDIR': str(root / 'tmp'),
                'PATH': '/nonexistent',
                'LANG': 'C',
                'LC_ALL': 'C',
            }
            before = manifest(root)
            probe.capture('baseline', 'manifest', before)
            probe.capture('request', 'invocation', {
                'executable': str(executable), 'argv': argv,
                'target': probe.variant, 'uname': list(platform.uname()),
                'effective_uid': os.geteuid(), 'cwd': str(root / 'work'),
            })
            process = subprocess.Popen(
                argv, cwd=root / 'work', env=environment,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, start_new_session=True,
            )
            try:
                stdout, stderr = process.communicate(timeout=10)
            except subprocess.TimeoutExpired as error:
                probe.capture('request', 'timeout', {
                    'seconds': 10,
                    'stdout_hex': (error.output or b'').hex(),
                    'stderr_hex': (error.stderr or b'').hex(),
                })
                raise AssertionError('Helper did not complete within ten seconds') from error
            probe.capture('request', 'completion', {
                'returncode': process.returncode,
                'normal_completion': process.returncode >= 0,
                'stdout_hex': stdout.hex(), 'stderr_hex': stderr.hex(),
            })
            probe.check('process-status', process.returncode)
            try:
                response = json.loads(stdout.decode('utf-8'))
            except (UnicodeError, ValueError) as error:
                probe.check('unsupported-response', stdout.decode('utf-8', errors='surrogateescape'))
                raise AssertionError('Complete stdout is not one JSON response') from error
            probe.check('unsupported-response', response)
            expected = {
                'error': 'Authorized native listing is supported on BSD only.',
                'ok': False, 'volumes': [],
            }
            assert json.dumps(response, sort_keys=True) == json.dumps(expected, sort_keys=True)
            probe.check('stderr-empty', stderr.decode('utf-8', errors='surrogateescape'))
            after = manifest(root)
            probe.capture('inspect-state', 'difference', {
                'before': before, 'after': after,
            })
            probe.check('state-preserved', after)
        finally:
            try:
                probe.capture('cleanup-owned', 'pre_cleanup_manifest', manifest(root))
            finally:
                stop_owned(process)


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
