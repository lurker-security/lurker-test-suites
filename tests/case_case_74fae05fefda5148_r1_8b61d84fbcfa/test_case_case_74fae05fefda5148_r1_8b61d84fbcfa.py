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
        s = path.lstat()
        item = {
            'mode': s.st_mode, 'uid': s.st_uid, 'gid': s.st_gid,
            'size': s.st_size, 'mtime_ns': s.st_mtime_ns,
            'ctime_ns': s.st_ctime_ns, 'inode': s.st_ino,
            'device': s.st_dev, 'links': s.st_nlink, 'rdev': s.st_rdev,
        }
        if stat.S_ISLNK(s.st_mode):
            item['link'] = os.readlink(path)
        elif stat.S_ISREG(s.st_mode):
            digest = hashlib.sha256()
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, 'rb') as f:
                for block in iter(lambda: f.read(65536), b''):
                    digest.update(block)
            item['content_sha256'] = digest.hexdigest()
        result[path.relative_to(root).as_posix()] = item
        if stat.S_ISDIR(s.st_mode):
            for child in sorted(path.iterdir()):
                visit(child)
    visit(root)
    return result


def _invoke(argv, cwd, env):
    child = subprocess.Popen(argv, cwd=cwd, env=env,
                             stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        try:
            out, err = child.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            child.kill()
            out, err = child.communicate(timeout=5)
            out = err = None
            raise AssertionError('Owned CLI process exceeded its completion deadline') from None
        return child.returncode, out, err
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)
        child.stdout.close()
        child.stderr.close()


def _diagnostic(raw):
    # Only recognized non-secret diagnostics enter evidence. Never publish raw
    # stderr, including unexpected text that could contain generated material.
    if not raw:
        return ''
    pattern = (rb'(?:lurker: )?(?:'
               rb'Select another character set with spaces\.|'
               rb'Allow at least one character per selected set\.|'
               rb'Choose a length from 1 to 4096 characters\.|'
               rb'--length needs a value\.)')
    matches = list(re.finditer(pattern, raw))
    return '\n'.join(m.group(0).decode('ascii') for m in matches) if matches else '[unrecognized diagnostic redacted]'


def _derive(out, err, sets, admitted):
    text = None
    framed = None
    try:
        # cli.rs line! uses writeln!: remove exactly one LF, not whitespace.
        framed = out[:-1] if out.endswith(b'\n') else out
        text = framed.decode('utf-8', errors='replace')
        present = bool(text)
        alphabets = {
            'uppercase': set(map(chr, range(65, 91))),
            'lowercase': set(map(chr, range(97, 123))),
            'numbers': set(map(chr, range(48, 58))),
            'special-characters': set(map(chr, list(range(33, 48)) + list(range(58, 65)) + list(range(91, 97)) + list(range(123, 127)))),
            'space': {' '},
        }
        selected = [alphabets[name] for name in sets]
        union = set().union(*selected)
        if admitted:
            membership = all(c in union for c in text)
            inclusion = all(any(c in alphabet for c in text) for alphabet in selected)
        else:
            membership = inclusion = not present
        return (present, len(text) if present else None,
                membership, inclusion, _diagnostic(err))
    finally:
        text = framed = out = err = None


def exercise(probe):
    executable = probe.product / 'lurker'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('status', 'Required revision-matched executable /product/lurker is unavailable')
    if os.geteuid() == 0:
        return probe.blocked('status', 'This procedure requires an unprivileged worker account')
    if not os.access('/dev/urandom', os.R_OK):
        return probe.blocked('status', 'Readable system randomness /dev/urandom is required')

    inputs = probe.inputs
    with tempfile.TemporaryDirectory(prefix='policy-', dir=probe.tmp) as temporary:
        root = Path(temporary)
        names = ['working', 'home', 'runtime', 'preferences', 'temporary', 'data', 'cache', 'state']
        directories = {name: root / name for name in names}
        for directory in directories.values():
            directory.mkdir(mode=0o700)
        env = {
            'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C',
            'HOME': str(directories['home']),
            'XDG_RUNTIME_DIR': str(directories['runtime']),
            'XDG_CONFIG_HOME': str(directories['preferences']),
            'XDG_DATA_HOME': str(directories['data']),
            'XDG_CACHE_HOME': str(directories['cache']),
            'XDG_STATE_HOME': str(directories['state']),
            'TMPDIR': str(directories['temporary']),
            'TMP': str(directories['temporary']),
            'TEMP': str(directories['temporary']),
        }
        cwd = directories['working']
        # Resolve flag/value spelling through the actual public help interface
        # before establishing the generation baseline.
        help_status, help_out, help_err = _invoke(
            [str(executable), 'help', 'generatePassphrase'], cwd, env)
        help_text = help_out.decode('utf-8', errors='replace')
        try:
            if help_status != 0:
                raise AssertionError('Public generatePassphrase help failed')
            for name in inputs['sets']:
                if not re.search(r'^  --' + re.escape(name) + r'\s*$', help_text, re.MULTILINE):
                    raise AssertionError('Public help does not expose the required valueless character-set option')
            if inputs['length_text'] is not None and not re.search(r'^  --length N', help_text, re.MULTILINE):
                raise AssertionError('Public help does not expose the required length argument')
        finally:
            help_out = help_err = help_text = None

        (cwd / 'sentinel.txt').write_bytes(b'policy-sentinel-v1')
        baseline = _manifest(root)
        probe.capture('baseline', 'manifest', baseline)
        argv = [str(executable), 'generatePassphrase']
        argv.extend('--' + name for name in inputs['sets'])
        if inputs['length_text'] is not None:
            # Request::parse explicitly accepts --name=value; this preserves
            # signs and non-ASCII text without interpreting them as options.
            argv.append('--length=' + inputs['length_text'])
        out = err = None
        try:
            status, out, err = _invoke(argv, cwd, env)
            observations = _derive(out, err, inputs['sets'], inputs['accepted'])
        finally:
            out = err = None
        present, count, membership, inclusion, diagnostic = observations
        probe.check('status', status == 0)
        probe.check('credential', present)
        probe.check('count', count)
        probe.check('alphabet', membership)
        probe.check('inclusion', inclusion)
        probe.check('diagnostic', diagnostic, probe.expected('diagnostic') in diagnostic)
        probe.check('unchanged', _manifest(root))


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
