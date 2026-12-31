import errno
import fcntl
import os
import re
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path


def inventory(root):
    result = []
    def visit(path, relative):
        info = path.lstat()
        kind = stat.S_IFMT(info.st_mode)
        row = {'name': relative, 'type': kind, 'device': info.st_dev,
               'inode': info.st_ino, 'links': info.st_nlink}
        if stat.S_ISREG(info.st_mode):
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, 'rb') as handle:
                opened = os.fstat(handle.fileno())
                assert (opened.st_dev, opened.st_ino) == (info.st_dev, info.st_ino)
                row['length'] = info.st_size
                row['bytes_hex'] = handle.read().hex()
        elif stat.S_ISLNK(info.st_mode):
            row['link_text'] = os.readlink(path)
        elif stat.S_ISDIR(info.st_mode):
            row['children'] = sorted(os.listdir(path))
        result.append(row)
        if stat.S_ISDIR(info.st_mode):
            for name in row['children']:
                visit(path / name, name if relative == '.' else relative + '/' + name)
    visit(root, '.')
    return result


def help_request(probe, step, key, executable, arguments, root, environment):
    argv = [str(executable), *arguments]
    try:
        completed = subprocess.run(argv, cwd=root, env=environment,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=10)
    except subprocess.TimeoutExpired as error:
        probe.capture(step, key, {'argv': argv, 'stdout': (error.stdout or b'').decode('utf-8', 'replace'),
                                 'stderr': (error.stderr or b'').decode('utf-8', 'replace'),
                                 'timeout': True})
        raise
    value = {'argv': argv, 'stdout': completed.stdout.decode('utf-8', 'replace'),
             'stderr': completed.stderr.decode('utf-8', 'replace'),
             'exit_status': completed.returncode}
    probe.capture(step, key, value)
    return value


def terminal_request(probe, executable, selected, root, environment, master, slave):
    child = None
    data = bytearray()
    sent = False
    timed_out = False
    argv = [str(executable), 'shred', selected]
    def terminal_setup():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    try:
        child = subprocess.Popen(argv, cwd=root, env=environment, stdin=slave,
                                 stdout=slave, stderr=slave, close_fds=True,
                                 preexec_fn=terminal_setup)
        os.close(slave)
        slave = None
        deadline = time.monotonic() + 15
        eof = False
        while not eof:
            if time.monotonic() >= deadline:
                timed_out = True
                break
            readable, _, _ = select.select([master], [], [], min(0.1, max(0, deadline - time.monotonic())))
            if readable:
                try:
                    block = os.read(master, 65536)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    block = b''
                if not block:
                    eof = True
                else:
                    data.extend(block)
                    text = data.decode('utf-8', 'replace')
                    # Respond only to an observed action-name confirmation request.
                    request = re.search(r'type[^\r\n]*(?:shred|action name)[^\r\n]*(?:confirm|:|>)', text, re.I)
                    if request and not sent and child.poll() is None:
                        os.write(master, b'shred\n')
                        sent = True
            elif child.poll() is not None:
                break
        if not timed_out:
            child.wait(timeout=max(0.01, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        timed_out = True
    finally:
        try:
            if child is not None:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=2)
                os.set_blocking(master, False)
                while True:
                    try:
                        block = os.read(master, 65536)
                    except OSError as error:
                        if error.errno not in (errno.EIO, errno.EAGAIN, errno.EWOULDBLOCK):
                            raise
                        break
                    if not block:
                        break
                    data.extend(block)
        finally:
            try:
                probe.capture('4', 'process', {'argv': argv, 'transcript': data.decode('utf-8', 'replace'),
                              'exit_status': None if child is None else child.returncode,
                              'confirmation_sent': sent, 'timeout': timed_out})
            finally:
                if slave is not None:
                    os.close(slave)
                os.close(master)
    assert child is not None, 'CLI launch did not complete'
    assert not timed_out, 'Shred timed out; this is not a selection refusal'
    assert child.returncode >= 0, 'CLI terminated by a signal; this is not a completed refusal'
    return child.returncode, data.decode('utf-8', 'replace')


def exercise(probe):
    executable = probe.product / 'lurker'
    if not sys.platform.startswith('linux') or os.geteuid() == 0:
        return probe.blocked('1.inventory-completed', 'Requires an unprivileged Linux process and controlling pseudoterminal')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('1.inventory-completed', 'Revision-equivalent executable missing at product/lurker')
    if not shutil.rmtree.avoids_symlink_attacks:
        return probe.blocked('1.inventory-completed', 'Symlink-safe disposable-directory cleanup is unavailable')
    previous_umask = os.umask(0o077)
    master = slave = None
    try:
        with tempfile.TemporaryDirectory(prefix='lurker-journey-', dir=probe.tmp) as directory:
            base = Path(directory)
            root = base / 'working'
            root.mkdir(mode=0o700)
            environment = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C', 'TERM': 'dumb'}
            for variable, name in [('HOME', 'home'), ('XDG_CONFIG_HOME', 'config'),
                                   ('XDG_DATA_HOME', 'data'), ('XDG_CACHE_HOME', 'cache'),
                                   ('XDG_STATE_HOME', 'state'), ('XDG_RUNTIME_DIR', 'runtime'),
                                   ('TMPDIR', 'temporary')]:
                path = base / name
                path.mkdir(mode=0o700)
                environment[variable] = str(path)
            try:
                (root / 'neighbor.bin').write_bytes(b'KEEP-CONTROL\n')
                (root / 'target.bin').write_bytes(b'SYMLINK-TARGET\n')
                os.symlink('target.bin', root / 'selected-link')
                feature = base / 'link-feature'
                feature.write_bytes(b'feature\n')
                os.link(feature, base / 'hard-link-feature')
                (base / 'hard-link-feature').unlink()
                feature.unlink()
                master, slave = os.openpty()
            except OSError as error:
                return probe.blocked('1.inventory-completed', 'Required disposable filesystem links or pseudoterminal unavailable: ' + str(error))
            try:
                general = help_request(probe, '1', 'general-help', executable, ['help'], root, environment)
                probe.check('1.inventory-completed', general['exit_status'])
                names = {}
                rows = {}
                for line in general['stdout'].splitlines():
                    match = re.match(r'^\s*([A-Za-z][A-Za-z0-9_-]*)\s+\S', line)
                    if match and match.group(1).casefold() in ('scramble', 'shred'):
                        identity = match.group(1).casefold()
                        assert identity not in names, 'Ambiguous disposal action table'
                        names[identity] = match.group(1)
                        rows[identity] = line
                probe.capture('1', 'disposal_names', names)
                probe.capture('1', 'action-table-rows', rows)
                probe.check('1.disposal-actions-listed', set(names) == {'scramble', 'shred'})
                for identity in ('scramble', 'shred'):
                    output = help_request(probe, '2', identity + '-help', executable,
                                          ['help', names[identity]], root, environment)
                    probe.check('2.' + identity + '-help-completed', output['exit_status'])
                    check = '2.' + identity + '-help-confirmation'
                    probe.check(check, output['stdout'], probe.expected(check) in output['stdout'])
                initial_state = inventory(root)
                probe.capture('3', 'initial_state', initial_state)
                owned_master, owned_slave = master, slave
                master = slave = None
                status, transcript = terminal_request(probe, executable, probe.inputs['4.selected_name'],
                                                       root, environment, owned_master, owned_slave)
                probe.check('4.refused', status, status != probe.expected('4.refused'))
                probe.check('4.refusal-reason', transcript, probe.expected('4.refusal-reason') in transcript)
                final_state = inventory(root)
                staging = sorted(name for name in os.listdir(root) if name.startswith('.lurker-'))
                probe.capture('5', 'pre-cleanup-inventory', final_state)
                probe.capture('5', 'parent-entries', sorted(os.listdir(root)))
                probe.check('5.protected-state', final_state)
                probe.check('5.no-staging', staging)
            finally:
                probe.capture('5', 'exit-inventory', inventory(root))
    finally:
        try:
            if slave is not None:
                os.close(slave)
            if master is not None:
                os.close(master)
        finally:
            os.umask(previous_umask)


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
