import errno
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import signal
import stat
import subprocess
import tempfile
import time


def _inventory(root):
    entries = {}
    errors = []

    def visit(directory):
        try:
            children = sorted(directory.iterdir())
        except OSError as exc:
            errors.append({'path': str(directory.relative_to(root)), 'error': str(exc)})
            return
        for path in children:
            name = path.relative_to(root).as_posix()
            try:
                meta = path.lstat()
                entries[name] = {
                    'identity': [meta.st_dev, meta.st_ino],
                    'type': stat.S_IFMT(meta.st_mode),
                    'mode': stat.S_IMODE(meta.st_mode),
                    'links': meta.st_nlink,
                    'length': meta.st_size,
                    'owner': meta.st_uid,
                }
                if stat.S_ISDIR(meta.st_mode):
                    if meta.st_uid != os.geteuid():
                        errors.append({'path': name, 'error': 'Directory ownership changed; not traversed'})
                    else:
                        visit(path)
            except OSError as exc:
                errors.append({'path': name, 'error': str(exc)})

    visit(root)
    return {'entries': entries, 'errors': errors}


def _control(path):
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return None
    result = {
        'identity': [meta.st_dev, meta.st_ino],
        'type': stat.S_IFMT(meta.st_mode),
        'links': meta.st_nlink,
        'mode': stat.S_IMODE(meta.st_mode),
        'length': meta.st_size,
        'bytes': None,
    }
    if stat.S_ISREG(meta.st_mode):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            opened = os.fstat(fd)
            assert (opened.st_dev, opened.st_ino) == (meta.st_dev, meta.st_ino)
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                result['bytes'] = list(stream.read())
        finally:
            os.close(fd)
    return result


def _invoke(executable, selected, parent, env, terminals, record):
    master, slave = terminals
    process = None
    chunks = bytearray()
    sent = False
    timed_out = False
    try:
        os.set_blocking(master, False)
        process = subprocess.Popen(
            [str(executable), 'shred', str(selected)],
            cwd=parent, env=env, stdin=slave, stdout=slave, stderr=slave,
            start_new_session=True, close_fds=True,
        )
        os.close(slave)
        terminals[1] = None
        deadline = time.monotonic() + 30
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            ready, _, _ = select.select([master], [], [], min(0.1, remaining))
            if ready:
                try:
                    data = os.read(master, 65536)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        break
                    if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                        continue
                    raise
                if not data:
                    break
                chunks.extend(data)
                record['output'] = chunks.decode('utf-8', errors='replace')
                if not sent and b'Type the action name to continue: ' in chunks:
                    assert os.write(master, b'shred\n') == 6
                    sent = True
            elif process.poll() is not None:
                # A subsequent readable PTY supplies any remaining output or EIO.
                continue
        if timed_out:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)
        else:
            process.wait(timeout=max(0.01, deadline - time.monotonic()))
        # Drain output after exit, including a timeout's final diagnostics.
        end = time.monotonic() + 2
        while time.monotonic() < end:
            ready, _, _ = select.select([master], [], [], 0.05)
            if not ready:
                break
            try:
                data = os.read(master, 65536)
            except OSError as exc:
                if exc.errno == errno.EIO:
                    break
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    continue
                raise
            if not data:
                break
            chunks.extend(data)
        record.update(status=process.returncode, output=chunks.decode('utf-8', errors='replace'),
                      confirmation_sent=sent, timed_out=timed_out)
    finally:
        try:
            if process is not None and process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)
        finally:
            record['output'] = chunks.decode('utf-8', errors='replace')
            record['confirmation_sent'] = sent
            if process is not None:
                record['status'] = process.returncode
            for index, fd in enumerate(terminals):
                if fd is not None:
                    os.close(fd)
                    terminals[index] = None


def _reported_paths(output, root):
    reports = []
    for match in re.finditer(r'Deletion stopped\. Check ("(?:\\.|[^"\\])*")\.', output):
        quoted = match.group(1)
        try:
            path = Path(json.loads(quoted))
        except (ValueError, TypeError):
            reports.append({'quoted': quoted, 'inspection_error': 'Unparsed debug path'})
            continue
        normalized = Path(os.path.abspath(path))
        inside = normalized.is_relative_to(root)
        row = {'path': str(path), 'outside_owned_root': not inside}
        if inside:
            cursor = root
            unsafe = False
            for part in normalized.relative_to(root).parts[:-1]:
                cursor = cursor / part
                try:
                    if not stat.S_ISDIR(cursor.lstat().st_mode):
                        unsafe = True
                        break
                except FileNotFoundError:
                    unsafe = True
                    break
            if unsafe:
                row['inspection_error'] = 'Missing or non-directory ancestor; not followed'
            else:
                try:
                    meta = normalized.lstat()
                    row['entry'] = {'identity': [meta.st_dev, meta.st_ino],
                                    'type': stat.S_IFMT(meta.st_mode), 'length': meta.st_size}
                except FileNotFoundError:
                    row['entry'] = None
        reports.append(row)
    return reports


def exercise(probe):
    sizes = {'empty': 0, 'below-chunk': 131071, 'at-chunk': 131072, 'above-chunk': 131073}
    assert probe.variant in sizes
    assert probe.inputs['size_bytes'] == sizes[probe.variant]
    assert probe.inputs['selected_path'] == 'selected.bin'
    executable = probe.product / 'lurker'
    if os.geteuid() == 0:
        return probe.blocked('success-status', 'This case requires a nonprivileged effective user.')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('success-status', 'The supplied executable /product/lurker is unavailable.')
    try:
        terminals = list(pty.openpty())
    except OSError as exc:
        return probe.blocked('success-status', 'A synthetic terminal cannot be allocated: ' + str(exc))

    root = None
    record = {}
    post = None
    selected_ready = False
    try:
        root = Path(tempfile.mkdtemp(prefix='shred-boundary-', dir=probe.tmp)).resolve()
        root.chmod(0o700)
        parent = root / 'parent'
        parent.mkdir(mode=0o700)
        environment = root / 'environment'
        environment.mkdir(mode=0o700)
        env = {'PATH': '/nonexistent', 'LANG': 'C', 'LC_ALL': 'C', 'TERM': 'dumb'}
        for variable, name in [('HOME', 'home'), ('TMPDIR', 'tmp'),
                               ('XDG_CONFIG_HOME', 'config'), ('XDG_DATA_HOME', 'data'),
                               ('XDG_CACHE_HOME', 'cache'), ('XDG_STATE_HOME', 'state'),
                               ('XDG_RUNTIME_DIR', 'runtime')]:
            directory = environment / name
            directory.mkdir(mode=0o700)
            env[variable] = str(directory)
        selected = parent / probe.inputs['selected_path']
        control = parent / 'control.bin'
        length = probe.inputs['size_bytes']
        pattern = b'SHRED-BOUNDARY\n'
        with selected.open('xb') as stream:
            stream.write((pattern * ((length + len(pattern) - 1) // len(pattern)))[:length])
        selected.chmod(0o600)
        control.write_bytes(b'NEIGHBOR-MUST-SURVIVE\n')
        control.chmod(0o600)
        meta = selected.lstat()
        assert stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1
        assert meta.st_size == length and meta.st_uid == os.geteuid()
        selected_identity = [meta.st_dev, meta.st_ino]
        control_state = _control(control)
        assert control_state['links'] == 1 and control_state['mode'] == 0o600
        before = _inventory(parent)
        assert not before['errors']
        parent_entries = sorted(before['entries'])
        assert parent_entries == ['control.bin', 'selected.bin']
        probe.capture('record-parent', 'selected_identity', selected_identity)
        probe.capture('record-parent', 'control_state', control_state)
        probe.capture('record-parent', 'parent_entries', parent_entries)
        selected_ready = True

        _invoke(executable, selected, parent, env, terminals, record)
        # Collect every filesystem observation before any potentially stopping check.
        post = _inventory(root)
        probe.capture('inspect-deletion', 'owned_tree', post)
        probe.capture('submit-shred', 'completion', record)
        reports = _reported_paths(record['output'], root)
        probe.capture('inspect-deletion', 'reported_paths', reports)
        try:
            selected.lstat()
            selected_exists = True
        except FileNotFoundError:
            selected_exists = False
        fresh_control = _control(control)
        survivors = sorted(name for name, value in post['entries'].items()
                           if value['identity'] == selected_identity)
        newly_created = sorted(name[len('parent/'):] for name, value in post['entries'].items()
                               if name.startswith('parent/')
                               and name[len('parent/'):] not in parent_entries
                               and value['type'] != stat.S_IFDIR)
        probe.capture('inspect-deletion', 'selected_exists', selected_exists)
        probe.capture('inspect-deletion', 'survivors', survivors)
        probe.capture('inspect-deletion', 'new_non_directories', newly_created)
        probe.capture('inspect-deletion', 'control_state', fresh_control)
        probe.check('success-status', record['status'])
        probe.check('deleted-message', record['output'],
                    probe.expected('deleted-message') in record['output'])
        assert not post['errors'], 'Complete survivor inventory unavailable; see owned_tree evidence'
        probe.check('selected-absent', selected_exists)
        probe.check('no-survivor', survivors)
        probe.check('no-staged-file', newly_created)
        probe.check('control-preserved', fresh_control)
        assert fresh_control == control_state
        assert record['confirmation_sent'] and not record['timed_out']
    finally:
        try:
            # Also preserve inventory on invocation errors and interrupted assertions.
            if selected_ready and post is None:
                probe.capture('submit-shred', 'completion', record)
                probe.capture('inspect-deletion', 'owned_tree', _inventory(root))
                probe.capture('inspect-deletion', 'reported_paths',
                              _reported_paths(record.get('output', ''), root))
        finally:
            try:
                for index, fd in enumerate(terminals):
                    if fd is not None:
                        os.close(fd)
                        terminals[index] = None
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
