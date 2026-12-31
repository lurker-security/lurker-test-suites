import base64
import os
from pathlib import Path
import signal
import subprocess
import tempfile


def _run(argv, cwd, env):
    child = subprocess.Popen(
        argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        stdout, stderr = child.communicate(timeout=30)
        return child.returncode, stdout, stderr
    except BaseException:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.communicate(timeout=5)
        raise


def _representation(data):
    return base64.b64encode(data).decode('ascii')


def exercise(probe):
    if probe.variant != 'ordinary-file':
        raise ValueError('Unimplemented variant: ' + probe.variant)
    executable = Path('/product/lurker')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('refusal-status', 'Required authorized executable /product/lurker is unavailable or not executable.')

    with tempfile.TemporaryDirectory(prefix='metadata-refusal-', dir=probe.tmp) as directory:
        root = Path(directory)
        root.chmod(0o700)
        locations = {}
        for name in ('home', 'tmp', 'config', 'cache', 'data', 'runtime'):
            location = root / name
            location.mkdir(mode=0o700)
            locations[name] = str(location)
        env = {
            'PATH': os.defpath,
            'HOME': locations['home'],
            'TMPDIR': locations['tmp'],
            'XDG_CONFIG_HOME': locations['config'],
            'XDG_CACHE_HOME': locations['cache'],
            'XDG_DATA_HOME': locations['data'],
            'XDG_RUNTIME_DIR': locations['runtime'],
            'LANG': 'C', 'LC_ALL': 'C', 'TERM': 'dumb',
        }
        # These environment directories are disposable; HOME is not assumed
        # to override Lurker's account-based session-directory policy.
        source = root / probe.inputs['source_name']
        assert source.parent == root
        source.write_bytes(b'Lurker ordinary metadata fixture 01\n')
        source.chmod(0o600)
        baseline = source.read_bytes()
        initial_stat = source.lstat()
        probe.capture('prepare-source', 'source_bytes', _representation(baseline))

        help_argv = [str(executable), 'help', 'metadataDump']
        help_status, help_stdout, help_stderr = _run(help_argv, root, env)
        probe.capture('inspect', 'help', {
            'argv': help_argv, 'status': help_status,
            'stdout': help_stdout.decode('utf-8', errors='replace'),
            'stderr': help_stderr.decode('utf-8', errors='replace'),
        })
        assert help_status == 0, 'Documented action-specific help failed'
        help_text = help_stdout.decode('utf-8', errors='strict')
        for token in ('metadataDump', 'SOURCE', '--method', 'age'):
            assert token in help_text, 'Public help does not confirm ' + token

        argv = [str(executable), 'metadataDump', '--method',
                probe.inputs['selected_method'], str(source)]
        try:
            status, stdout, stderr = _run(argv, root, env)
            diagnostic = stderr.decode('utf-8', errors='replace')
            probe.capture('inspect', 'process', {
                'argv': argv, 'environment': env, 'status': status,
                'stdout': stdout.decode('utf-8', errors='replace'),
                'stderr': diagnostic,
            })
            probe.check('refusal-status', status,
                        status != probe.expected('refusal-status'))
            probe.check('reader-refusal', diagnostic,
                        probe.expected('reader-refusal') in diagnostic)
        finally:
            # Preserve the fresh-read evidence even if an inspection check fails.
            current_stat = source.lstat()
            fresh = source.read_bytes()
            probe.capture('reread-source', 'file_identity_preserved',
                          (current_stat.st_dev, current_stat.st_ino) ==
                          (initial_stat.st_dev, initial_stat.st_ino))
            probe.capture('reread-source', 'source_bytes', _representation(fresh))
            assert (current_stat.st_dev, current_stat.st_ino) == (initial_stat.st_dev, initial_stat.st_ino), 'Selected source was replaced'
            probe.check('source-unchanged', _representation(fresh))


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
