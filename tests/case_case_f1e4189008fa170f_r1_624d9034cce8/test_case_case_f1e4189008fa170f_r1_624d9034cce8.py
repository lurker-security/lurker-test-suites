import os
import platform
import signal
import stat
import subprocess
import tempfile
from pathlib import Path


def manifest(root):
    entries = []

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
        entries.append(entry)
        if stat.S_ISDIR(mode):
            for child in sorted(path.iterdir(), key=lambda item: item.name):
                visit(child, child.relative_to(root).as_posix())

    visit(root, '.')
    return entries


def owned_members(group):
    members = []
    for entry in Path('/proc').iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            record = (entry / 'stat').read_text(encoding='utf-8')
        except ProcessLookupError:
            continue
        except FileNotFoundError:
            continue
        fields = record.rsplit(')', 1)[1].split()
        # Linux proc stat: state, parent PID, process group, session.
        if int(fields[2]) == group and int(fields[3]) == group:
            if fields[0] not in ('Z', 'X', 'x'):
                members.append({'pid': int(entry.name), 'state': fields[0]})
    return sorted(members, key=lambda item: item['pid'])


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
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        return probe.blocked('syntax-rejected', 'A native Linux x86_64 worker is required.')
    if os.geteuid() == 0:
        return probe.blocked('syntax-rejected', 'The invocation must use an ordinary non-root identity.')
    executable = Path('/product/lurker-helper')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('syntax-rejected', 'The revision-matched /product/lurker-helper executable is unavailable.')
    try:
        # Establish the process-metadata observer before invoking the product.
        owned_members(-1)
    except (OSError, ValueError, IndexError) as error:
        return probe.blocked('syntax-rejected', 'Readable Linux /proc process-group metadata is required: ' + str(error))
    assert probe.variant == 'conflicting-flags'
    assert probe.inputs['argv'] == ['/product/lurker-helper', '--as-root', 'list-native', '--tracked']
    assert probe.inputs['stdin'] == ''
    argv = list(probe.inputs['argv'])
    process = None
    with tempfile.TemporaryDirectory(prefix='parser-', dir=probe.tmp) as temporary:
        root = Path(temporary)
        root.chmod(0o700)
        try:
            for name in ('work', 'home', 'config', 'data', 'cache', 'tmp'):
                (root / name).mkdir(mode=0o700)
            (root / 'work' / 'keep.txt').write_bytes(b'inventory-parser-sentinel\n')
            environment = {
                'HOME': str(root / 'home'),
                'XDG_CONFIG_HOME': str(root / 'config'),
                'XDG_DATA_HOME': str(root / 'data'),
                'XDG_CACHE_HOME': str(root / 'cache'),
                'TMPDIR': str(root / 'tmp'),
                'PATH': '/nonexistent', 'LANG': 'C', 'LC_ALL': 'C',
            }
            before = manifest(root)
            probe.capture('snapshot-before', 'before_manifest', before)
            probe.capture('invoke', 'invocation', {
                'argv': argv, 'cwd': str(root / 'work'),
                'uname': list(platform.uname()), 'effective_uid': os.geteuid(),
            })
            process = subprocess.Popen(
                argv, cwd=root / 'work', env=environment,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, start_new_session=True,
            )
            try:
                stdout, stderr = process.communicate(
                    input=probe.inputs['stdin'].encode('utf-8'), timeout=5,
                )
            except subprocess.TimeoutExpired as error:
                probe.capture('invoke', 'timeout', {
                    'seconds': 5,
                    'stdout_hex': (error.output or b'').hex(),
                    'stderr_hex': (error.stderr or b'').hex(),
                })
                raise AssertionError('Timeout is not parser rejection') from error
            status = process.returncode
            probe.capture('invoke', 'completion', {
                'returncode': status, 'normal_completion': status >= 0,
                'stdout_hex': stdout.hex(), 'stderr_hex': stderr.hex(),
            })
            probe.check('syntax-rejected', status, status > 0 and status != probe.expected('syntax-rejected'))
            assert status > 0, 'Signal termination or successful exit is not parser rejection'
            probe.check('no-native-response', stdout.decode('utf-8', errors='surrogateescape'))
            after = manifest(root)
            probe.capture('snapshot-after', 'difference', {'before': before, 'after': after})
            probe.check('disposable-state-unchanged', after)
            members = owned_members(process.pid)
            probe.capture('release', 'owned_group', {
                'pgid': process.pid, 'helper_reaped': process.returncode is not None,
                'live_members': members,
            })
            probe.check('processes-released', len(members))
        finally:
            try:
                probe.capture('cleanup', 'pre_cleanup_manifest', manifest(root))
                if process is not None:
                    probe.capture('cleanup', 'pre_recovery_owned_members', owned_members(process.pid))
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
