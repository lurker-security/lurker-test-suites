import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


_OBSERVER = r'''
import ctypes as C
import ctypes.util
import json
import sys


def observe():
    lib = C.CDLL(ctypes.util.find_library('crypto') or 'libcrypto.so.3')
    def bind(name, result, args):
        f = getattr(lib, name)
        f.restype = result
        f.argtypes = args
        return f
    p = C.c_void_p
    version = bind('OpenSSL_version', C.c_char_p, [C.c_int])
    number = bind('OpenSSL_version_num', C.c_ulong, [])
    new_mem = bind('BIO_new_mem_buf', p, [p, C.c_int])
    mem_method = bind('BIO_s_mem', p, [])
    bio_new = bind('BIO_new', p, [p])
    bio_free = bind('BIO_free', C.c_int, [p])
    pending = bind('BIO_ctrl_pending', C.c_size_t, [p])
    bio_read = bind('BIO_read', C.c_int, [p, p, C.c_int])
    decode = bind('d2i_CMS_bio', p, [p, p])
    free_cms = bind('CMS_ContentInfo_free', None, [p])
    set_key = bind('CMS_decrypt_set1_key', C.c_int,
                   [p, p, C.c_size_t, p, C.c_size_t])
    decrypt = bind('CMS_decrypt', C.c_int, [p, p, p, p, p, C.c_uint])
    if sys.argv[1] == 'preflight':
        return {'ready': number() >= 0x30000000,
                'version': version(0).decode('ascii', 'replace')}
    key = bytearray(sys.stdin.buffer.read())
    key_buffer = None
    source = cms = output = None
    try:
        if len(key) != 32:
            return {'completed': False, 'plaintext_matches': False}
        key_buffer = (C.c_ubyte * 32).from_buffer(key)
        data = open(sys.argv[2], 'rb').read()
        storage = C.create_string_buffer(data)
        source = new_mem(storage, len(data))
        if not source:
            return {'completed': False, 'plaintext_matches': False}
        cms = decode(source, None)
        if not cms or set_key(cms, key_buffer, 32, None, 0) != 1:
            return {'completed': False, 'plaintext_matches': False}
        output = bio_new(mem_method())
        if not output or decrypt(cms, None, None, None, output, 0x80) != 1:
            return {'completed': False, 'plaintext_matches': False}
        length = pending(output)
        expected = bytes(range(256)) + b'CMS fixture\n'
        if length != len(expected):
            return {'completed': True, 'plaintext_matches': False}
        recovered = C.create_string_buffer(length)
        count = bio_read(output, recovered, length)
        return {'completed': True,
                'plaintext_matches': count == length and recovered.raw == expected}
    finally:
        if output:
            bio_free(output)
        if cms:
            free_cms(cms)
        if source:
            bio_free(source)
        if key_buffer is not None:
            C.memset(key_buffer, 0, 32)
        key[:] = b'\0' * len(key)

try:
    result = observe()
except Exception:
    result = ({'ready': False} if sys.argv[1] == 'preflight'
              else {'completed': False, 'plaintext_matches': False})
print(json.dumps(result))
'''


def _run(argv, cwd, env, timeout, payload=None):
    child = subprocess.Popen(argv, cwd=cwd, env=env,
                             stdin=subprocess.PIPE if payload is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True)
    try:
        try:
            stdout, stderr = child.communicate(payload, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise AssertionError('Owned command exceeded its completion deadline') from None
        return child.returncode, stdout, stderr
    finally:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if child.poll() is None:
            child.communicate(timeout=5)
        for stream in (child.stdin, child.stdout, child.stderr):
            if stream is not None:
                stream.close()


def _regular_bytes(path):
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(metadata.st_mode):
        return None
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, 'rb') as stream:
        return stream.read()


def _inventory(root):
    return [{'name': str(p.relative_to(root)), 'mode': stat.S_IFMT(p.lstat().st_mode),
             'size': p.lstat().st_size}
            for p in sorted(root.rglob('*'))]


def exercise(probe):
    executable = probe.product / 'lurker'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('command-success', 'Assigned Linux executable is unavailable at the supplied product path')
    key = bytearray()
    representation = hexadecimal = b''
    with tempfile.TemporaryDirectory(prefix='cms-row-', dir=probe.tmp) as directory:
        root = Path(directory)
        os.chmod(root, 0o700)
        env = {'PATH': '/usr/local/bin:' + os.defpath, 'LANG': 'C', 'LC_ALL': 'C'}
        for variable, name in [('HOME', 'home'), ('TMPDIR', 'tmp'),
                               ('XDG_CONFIG_HOME', 'config'), ('XDG_DATA_HOME', 'data'),
                               ('XDG_CACHE_HOME', 'cache'), ('XDG_STATE_HOME', 'state'),
                               ('XDG_RUNTIME_DIR', 'runtime'), ('GNUPGHOME', 'provider')]:
            path = root / name
            path.mkdir(mode=0o700)
            env[variable] = str(path)
        configuration = root / 'openssl.cnf'
        configuration.write_text('', encoding='ascii')
        env['OPENSSL_CONF'] = str(configuration)
        try:
            openssl = shutil.which('openssl', path=env['PATH'])
            if openssl is None:
                return probe.blocked('command-success', 'OpenSSL executable is not locally provisioned')
            rc, stdout, _ = _run([openssl, 'version'], root, env, 10)
            observer_rc, observer_stdout, _ = _run(
                [sys.executable, '-I', '-c', _OBSERVER, 'preflight'], root, env, 10)
            try:
                readiness = json.loads(observer_stdout)
            except (ValueError, UnicodeError):
                readiness = {}
            cli_version = stdout.decode('ascii', 'replace').strip()
            library_version = readiness.get('version', '')
            if (rc != 0 or observer_rc != 0 or not readiness.get('ready')
                    or not library_version or not cli_version.startswith(library_version)):
                return probe.blocked('command-success', 'Independent CMS observer requires OpenSSL 3+ and a version-matching local libcrypto with the CMS APIs')
            probe.capture('prepare-key-representation', 'provider-versions',
                          {'openssl': cli_version, 'observer': library_version})
            expected_input = bytes(range(256)) + b'CMS fixture\n'
            (root / 'input.bin').write_bytes(expected_input)
            key.extend(os.urandom(32))
            key[0] |= 0x80
            hexadecimal = bytes(key).hex().encode('ascii')
            variant = probe.variant
            representations = {
                'raw-31': bytes(key[:31]), 'raw-32': bytes(key),
                'raw-33': bytes(key) + os.urandom(1),
                'hex-63': hexadecimal[:63], 'hex-64': hexadecimal,
                'hex-65': hexadecimal + b'0', 'hex-64-lf': hexadecimal + b'\n',
                'hex-64-crlf': hexadecimal + b'\r\n',
                'hex-nonhex': b'G' + hexadecimal[1:]}
            lengths = {'raw-31': 31, 'raw-32': 32, 'raw-33': 33,
                       'hex-63': 63, 'hex-64': 64, 'hex-65': 65,
                       'hex-64-lf': 65, 'hex-64-crlf': 66, 'hex-nonhex': 64}
            representation = representations[variant]
            fixture = root / 'key.bin'
            descriptor = os.open(fixture, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write(representation)
            if (len(key) != 32 or key[0] < 128 or len(hexadecimal) != 64
                    or len(representation) != lengths[variant]
                    or fixture.read_bytes() != representation
                    or bytes.fromhex(hexadecimal.decode('ascii')) != bytes(key)):
                return probe.blocked('command-success', 'Runtime key representation fixture failed independent construction checks')
            accepted = variant in {'raw-32', 'hex-64', 'hex-64-lf', 'hex-64-crlf'}
            rc, stdout, stderr = _run(
                [str(executable), 'encrypt', '--method', 'openssl', '--key-file',
                 'key.bin', 'input.bin', 'encrypted.der'], root, env, 60)
            def redact(data):
                for private in sorted({bytes(key), hexadecimal, hexadecimal.upper(), representation}, key=len, reverse=True):
                    if private:
                        data = data.replace(private, b'[redacted]')
                return data.decode('utf-8', 'replace')
            probe.capture('encrypt-key-file', 'process',
                          {'exit_status': rc, 'stdout': redact(stdout), 'stderr': redact(stderr)})
            probe.capture('fresh-file-state', 'inventory', _inventory(root))
            if rc < 0:
                raise AssertionError('Encryption terminated by signal; this is not a malformed-key refusal')
            probe.check('command-success', rc == 0)
            probe.check('input-preserved', _regular_bytes(root / 'input.bin') == expected_input)
            destination = root / 'encrypted.der'
            try:
                regular = stat.S_ISREG(destination.lstat().st_mode)
            except FileNotFoundError:
                regular = False
            probe.check('output-presence', regular)
            if accepted:
                # The separate consumer uses only OpenSSL's public CMS API, not Lurker.
                result_rc, result_stdout, _ = _run(
                    [sys.executable, '-I', '-c', _OBSERVER, 'decrypt', str(destination)],
                    root, env, 60, bytes(key))
                try:
                    observed = json.loads(result_stdout)
                except (ValueError, UnicodeError):
                    observed = {'completed': False, 'plaintext_matches': False}
                if result_rc != 0:
                    observed = {'completed': False, 'plaintext_matches': False}
                probe.check('independent-decryption', observed)
            else:
                probe.check('independent-decryption', None)
        finally:
            probe.capture('release-and-remove', 'final-inventory', _inventory(root))
            key[:] = b'\0' * len(key)
            representation = hexadecimal = b''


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
