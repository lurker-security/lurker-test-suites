import errno
import fcntl
import json
import os
from pathlib import Path
import platform
import pty
import re
import select
import shutil
import stat
import subprocess
import tempfile
import termios
import time


def _controlling_terminal():
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def _inventory(root):
    result = []

    def visit(path, relative):
        st = path.lstat()
        kind = ('symlink' if stat.S_ISLNK(st.st_mode) else
                'directory' if stat.S_ISDIR(st.st_mode) else
                'regular' if stat.S_ISREG(st.st_mode) else 'other')
        row = {'name': relative, 'type': kind, 'device': st.st_dev,
               'inode': st.st_ino, 'links': st.st_nlink}
        if kind == 'regular':
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as stream:
                row['length'] = st.st_size
                row['bytes_hex'] = stream.read().hex()
        elif kind == 'symlink':
            row['link_text'] = os.readlink(path)
        result.append(row)
        if kind == 'directory':
            for child in sorted(path.iterdir(), key=lambda p: p.name):
                visit(child, child.name if relative == '.' else relative + '/' + child.name)

    visit(root, '.')
    return result


def _stop(child):
    if child is not None and child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=2)


def exercise(probe):
    executable = probe.product / 'lurker'
    if platform.system() != 'Linux' or platform.machine() != 'x86_64' or os.geteuid() == 0:
        return probe.blocked('refused', 'Requires an unprivileged Linux x86_64 worker.')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('refused', 'The authorized /product/lurker executable is unavailable.')
    if not shutil.rmtree.avoids_symlink_attacks:
        return probe.blocked('refused', 'Safe non-following disposable-tree cleanup is unavailable.')
    kind = probe.inputs['selection_kind']
    selected = probe.inputs['selected_name']
    assert (kind, selected) in {('symlink', 'selected-link'),
                                 ('hardlink', 'selected-hard'),
                                 ('directory', 'selected-dir')}
    old_umask = os.umask(0o077)
    root = None
    identity = None
    master = slave = None
    child = None
    transcript = bytearray()
    evidence = None
    try:
        evidence = Path(tempfile.mkdtemp(prefix='shred-evidence-', dir=probe.tmp))
        root = Path(tempfile.mkdtemp(prefix='selection-', dir=evidence))
        identity = (root.stat().st_dev, root.stat().st_ino)
        assert stat.S_IMODE(root.stat().st_mode) == 0o700
        (root / 'neighbor.bin').write_bytes(b'KEEP-CONTROL\n')
        if kind == 'symlink':
            (root / 'target.bin').write_bytes(b'SYMLINK-TARGET\n')
            try:
                os.symlink('target.bin', root / selected)
            except OSError as error:
                return probe.blocked('refused', 'Cannot create the required disposable symbolic link: ' + str(error))
            assert os.readlink(root / selected) == 'target.bin'
        elif kind == 'hardlink':
            (root / 'primary.bin').write_bytes(b'HARDLINK-TARGET\n')
            try:
                os.link(root / 'primary.bin', root / selected)
            except OSError as error:
                return probe.blocked('refused', 'Cannot create the required disposable hard link: ' + str(error))
            a, b = (root / 'primary.bin').stat(), (root / selected).stat()
            assert (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
            assert a.st_nlink == b.st_nlink == 2
        else:
            (root / selected).mkdir(mode=0o700)
            (root / selected / 'marker.txt').write_bytes(b'DIRECTORY-MARKER\n')
        try:
            master, slave = pty.openpty()
        except OSError as error:
            return probe.blocked('refused', 'Cannot allocate the required pseudoterminal: ' + str(error))
        env = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C', 'TERM': 'dumb'}
        for key in ('HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME', 'XDG_RUNTIME_DIR', 'TMPDIR'):
            directory = evidence / key.lower()
            directory.mkdir(mode=0o700)
            env[key] = str(directory)
        initial = _inventory(root)
        (evidence / 'before.json').write_text(json.dumps(initial), encoding='utf-8')
        probe.capture('snapshot', 'initial_state', initial)
        child = subprocess.Popen([str(executable), 'shred', selected], cwd=root,
                                 env=env, stdin=slave, stdout=slave, stderr=slave,
                                 start_new_session=True, preexec_fn=_controlling_terminal,
                                 close_fds=True)
        os.close(slave)
        slave = None
        deadline = time.monotonic() + 15
        confirmed = False
        timed_out = False
        while True:
            exited = child.poll() is not None
            if not exited and time.monotonic() >= deadline:
                timed_out = True
                _stop(child)
                exited = True
            ready, _, _ = select.select([master], [], [], 0 if exited else 0.05)
            if ready:
                try:
                    data = os.read(master, 65536)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    data = b''
                if data:
                    transcript.extend(data)
                    text = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', transcript.decode('utf-8', 'replace'))
                    if not confirmed and not exited and re.search(r'(?i)\btype\b[^\r\n]{0,240}\bshred\b', text):
                        os.write(master, b'shred\n')
                        confirmed = True
                    continue
            if exited:
                break
        status = child.wait(timeout=2)
        text = transcript.decode('utf-8', 'replace')
        after = _inventory(root)
        staging = sorted(p.name for p in root.iterdir() if p.name.startswith('.lurker-'))
        (evidence / 'terminal.txt').write_bytes(bytes(transcript))
        (evidence / 'after.json').write_text(json.dumps(after), encoding='utf-8')
        (evidence / 'process.json').write_text(json.dumps({'exit_status': status, 'timeout': timed_out, 'confirmation_sent': confirmed}), encoding='utf-8')
        probe.capture('submit', 'terminal_transcript', text)
        probe.capture('submit', 'exit_status', status)
        probe.capture('inspect', 'pre_cleanup_inventory', after)
        probe.capture('inspect', 'staging_entries', staging)
        assert not timed_out, 'CLI exceeded the 15-second submission deadline; transcript and filesystem evidence retained.'
        assert status >= 0, 'A signal termination is not a completed selection refusal.'
        probe.check('refused', status, status != probe.expected('refused'))
        probe.check('refusal-reason', text, probe.expected('refusal-reason') in text)
        probe.check('protected-state', after)
        probe.check('no-staging', staging)
    finally:
        try:
            _stop(child)
            if evidence is not None:
                (evidence / 'terminal.txt').write_bytes(bytes(transcript))
            if root is not None and root.exists():
                final_inventory = _inventory(root)
                (evidence / 'final-pre-cleanup.json').write_text(json.dumps(final_inventory), encoding='utf-8')
        finally:
            try:
                for fd in (master, slave):
                    if fd is not None:
                        os.close(fd)
                if root is not None:
                    st = root.lstat()
                    assert stat.S_ISDIR(st.st_mode) and (st.st_dev, st.st_ino) == identity and st.st_uid == os.geteuid(), 'Owned fixture root identity changed; refusing cleanup.'
                    shutil.rmtree(root)
                    probe.capture('cleanup-owned', 'fixture_root_removed', not root.exists())
            finally:
                os.umask(old_umask)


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
