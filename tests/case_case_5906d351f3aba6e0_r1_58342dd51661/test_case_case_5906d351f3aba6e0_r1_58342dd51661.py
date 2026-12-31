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
    assert probe.variant == 'spaces-only', 'Unimplemented variant'
    exe = probe.product / 'lurker'
    if not exe.is_file() or not os.access(exe, os.X_OK):
        return probe.blocked('refusal-status', 'Required matching executable /product/lurker is unavailable')
    stdout = stderr = b''
    try:
        with tempfile.TemporaryDirectory(dir=probe.tmp, prefix='invalid-policy-') as directory:
            root = Path(directory)
            for name in ('home', 'config', 'data', 'cache', 'state', 'runtime', 'tmp'):
                (root / name).mkdir(mode=0o700)
            status, help_out, help_err = _invoke(exe, ['help', 'generatePassphrase'], root, 5)
            assert status == 0 and help_err == b'', 'Public action help failed'
            help_lines = {line.strip() for line in help_out.decode('utf-8').splitlines()}
            assert any(line.startswith('--length N ') for line in help_lines), 'Public length binding is absent'
            assert '--space' in help_lines, 'Public space flag binding is absent'
            args = ['generatePassphrase', '--length', probe.inputs['length']]
            args.extend('--' + name for name in probe.inputs['sets'])
            status, stdout, stderr = _invoke(exe, args, root, 5)
            assert status >= 0, 'CLI terminated by signal rather than completing'
            policy_error = (
                'explicit-policy-refusal'
                if stderr == b'lurker: Select another character set with spaces.\n'
                else 'unclassified-result'
            )
            delivered = bool(stdout)
            reply = {'exit_status': status, 'policy_error': policy_error,
                     'contains_generated_value': delivered}
            probe.capture('submit-invalid-policy', 'reply', reply)
            probe.check('refusal-status', status, status != probe.expected('refusal-status'))
            probe.check('policy-error', policy_error)
            probe.check('no-generated-value', delivered)
    finally:
        stdout = stderr = b''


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
