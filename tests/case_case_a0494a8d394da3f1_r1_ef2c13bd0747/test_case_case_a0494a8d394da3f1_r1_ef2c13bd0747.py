import os
import shutil
import signal
import stat
import subprocess
import tempfile
from pathlib import Path


def _output_state(path):
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return 'absent'
    if not stat.S_ISREG(metadata.st_mode):
        return 'other'
    return 'nonempty-regular-file' if path.read_bytes() else 'empty-regular-file'


def _stop_group(child):
    if child is None:
        return
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    child.wait(timeout=10)


def exercise(probe):
    if probe.variant not in ('empty-supplied', 'nul-supplied'):
        raise AssertionError('Unbound passphrase-channel variant')
    executable = probe.product / 'lurker'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('checkpoint-output-absent', 'Assigned built lurker executable is unavailable')
    gpg = shutil.which('gpg')
    gpgconf = shutil.which('gpgconf')
    if gpg is None or gpgconf is None:
        return probe.blocked('checkpoint-output-absent', 'GnuPG and gpgconf are required for an isolated backend and agent cleanup')

    with tempfile.TemporaryDirectory(prefix='validation-', dir=probe.tmp) as directory:
        root = Path(directory)
        home = root / 'home'
        backend_home = root / 'backend'
        home.mkdir(mode=0o700)
        backend_home.mkdir(mode=0o700)
        env = {
            'HOME': str(home),
            'GNUPGHOME': str(backend_home),
            'PATH': str(Path(gpg).parent) + os.pathsep + os.defpath,
            'LANG': 'C',
            'LC_ALL': 'C',
            'TMPDIR': str(root),
        }
        for tool in (gpg, gpgconf):
            try:
                version = subprocess.run([tool, '--version'], cwd=root, env=env,
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, timeout=10, check=False)
            except (OSError, subprocess.TimeoutExpired):
                return probe.blocked('checkpoint-output-absent', 'GnuPG prerequisite version check could not complete')
            if version.returncode != 0:
                return probe.blocked('checkpoint-output-absent', 'Installed GnuPG prerequisite is not executable successfully')

        child = None
        supplied = bytearray()
        valid = bytearray()
        try:
            source = root / 'input.bin'
            destination = root / 'output.bin'
            channel_file = root / 'payload.dat'
            original = bytes([0, 76, 117, 114, 107, 101, 114, 255, 10])
            source.write_bytes(original)
            assert not destination.exists(), 'Destination must start absent'
            if probe.variant == 'nul-supplied':
                valid.extend(os.urandom(32).hex().encode('ascii'))
                supplied.extend(valid[:32])
                supplied.append(0)
                supplied.extend(valid[32:])
            with channel_file.open('xb') as handle:
                os.chmod(channel_file, 0o600)
                handle.write(supplied)

            child = subprocess.Popen([
                str(executable), 'encrypt', '--method', 'gnupg',
                '--passphrase-file', str(channel_file), 'input.bin', 'output.bin'
            ], cwd=root, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
            try:
                stdout, stderr = child.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                raise AssertionError('Encryption did not complete within the refusal deadline') from None

            public = stdout + b'\n' + stderr
            disclosed = bool(supplied) and bytes(supplied) in public
            sanitized = public
            if supplied:
                for fragment in (bytes(supplied), bytes(valid), bytes(valid[:32]), bytes(valid[32:])):
                    if fragment:
                        sanitized = sanitized.replace(fragment, b'[redacted]')
            probe.capture('start-and-check-unconfirmed-state', 'process-result', {
                'exit_status': child.returncode,
                'diagnostics': sanitized.decode('utf-8', errors='replace'),
            })
            probe.check('checkpoint-output-absent', os.path.lexists(destination))
            probe.check('checkpoint-input-preserved', list(source.read_bytes()))

            probe.check('completion-status', child.returncode == 0)
            probe.check('final-output-state', _output_state(destination))
            probe.check('final-input-preserved', list(source.read_bytes()))
            probe.check('no-secret-disclosure', disclosed)
        finally:
            try:
                _stop_group(child)
            finally:
                try:
                    stopped = subprocess.run([
                        gpgconf, '--homedir', str(backend_home), '--kill', 'all'
                    ], cwd=root, env=env, stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        timeout=10, check=False)
                    if stopped.returncode != 0:
                        raise AssertionError('Failed to stop isolated GnuPG agents')
                finally:
                    supplied[:] = b'\x00' * len(supplied)
                    valid[:] = b'\x00' * len(valid)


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
