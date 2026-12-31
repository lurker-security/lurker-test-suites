import os
import subprocess
import tempfile
from pathlib import Path


def _invoke(exe, args, root, timeout):
    env = {
        'PATH': '/usr/bin:/bin', 'HOME': str(root / 'home'),
        'XDG_CONFIG_HOME': str(root / 'config'),
        'XDG_DATA_HOME': str(root / 'data'),
        'XDG_CACHE_HOME': str(root / 'cache'),
        'XDG_STATE_HOME': str(root / 'state'),
        'XDG_RUNTIME_DIR': str(root / 'runtime'),
        'TMPDIR': str(root / 'tmp'), 'LANG': 'C.UTF-8',
    }
    child = subprocess.Popen([str(exe), *args], cwd=root, env=env,
                             stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        try:
            stdout, stderr = child.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate()
            raise AssertionError('CLI did not terminate within the step deadline') from None
        return child.returncode, stdout, stderr
    finally:
        if child.poll() is None:
            child.kill()
            child.communicate()
        child.stdout.close()
        child.stderr.close()


def exercise(probe):
    exe = probe.product / 'lurker'
    if not exe.is_file() or not os.access(exe, os.X_OK):
        return probe.blocked('accepted', 'Required matching executable /product/lurker is unavailable')
    stdout = stderr = b''
    text = payload = ''
    values = []
    try:
        with tempfile.TemporaryDirectory(dir=probe.tmp, prefix='length-') as directory:
            root = Path(directory)
            for name in ('home', 'config', 'data', 'cache', 'state', 'runtime', 'tmp'):
                (root / name).mkdir(mode=0o700)
            status, help_out, help_err = _invoke(exe, ['help', 'generatePassphrase'], root, 15)
            assert status == 0 and help_err == b'', 'Public action help failed'
            help_lines = {line.strip() for line in help_out.decode('utf-8').splitlines()}
            assert any(line.startswith('--length N ') for line in help_lines), 'Public length binding is absent'
            selected = probe.inputs['sets']
            for name in selected:
                assert '--' + name in help_lines, 'Selected set is not documented as a flag'
            args = ['generatePassphrase', '--length', probe.inputs['length_text']]
            args.extend('--' + name for name in selected)
            status, stdout, stderr = _invoke(exe, args, root, 15)
            assert status >= 0, 'CLI terminated by signal rather than completing'
            probe.check('accepted', status == 0)
            try:
                text = stdout.decode('utf-8')
            except UnicodeDecodeError:
                raise AssertionError('Result is not valid UTF-8') from None
            payload = text[:-1] if text.endswith('\n') else text
            values = payload.split('\n') if text else []
            count = len(values)
            length = len(values[0]) if count == 1 else None
            known_messages = (
                'Choose a length from 1 to 4096 characters.',
                'Allow at least one character per selected set.',
            )
            diagnostic = None if not stderr else '[unexpected diagnostic redacted]'
            for message in known_messages:
                if stderr == ('lurker: ' + message + '\n').encode('utf-8'):
                    diagnostic = message
                    break
            probe.check('credential-count', count)
            probe.check('returned-length', length)
            probe.check('validation-message', diagnostic)
            assert not text or text.endswith('\n'), 'Missing documented result terminator'
    finally:
        stdout = stderr = b''
        text = payload = ''
        values.clear()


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
