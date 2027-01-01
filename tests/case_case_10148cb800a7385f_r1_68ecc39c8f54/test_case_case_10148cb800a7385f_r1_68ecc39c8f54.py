import os
import pwd
import signal
import subprocess
import sys
import tempfile
from pathlib import Path


def _invoke(argv, cwd, env):
    child = subprocess.Popen(
        argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True,
    )
    timed_out = False
    try:
        try:
            stdout, stderr = child.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(child.pid, signal.SIGKILL)
            stdout, stderr = child.communicate(timeout=5)
        return child.returncode, stdout, stderr, timed_out
    finally:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if child.poll() is None:
            child.wait(timeout=5)
        child.stdout.close()
        child.stderr.close()


def exercise(probe):
    supported = {
        'open-zero', 'open-one', 'open-three', 'open-readonly',
        'mount-zero', 'mount-one', 'mount-three', 'mount-readonly',
    }
    if probe.variant not in supported:
        raise AssertionError('Unbound variant')
    executable = Path('/product/lurker')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('grammar', 'Required built executable /product/lurker is unavailable')
    if sys.platform != 'linux' or os.getuid() != 1000 or os.geteuid() != 1000 or os.getgid() != 1000:
        return probe.blocked('grammar', 'Requires the isolated Linux worker synthetic UID/GID 1000 account')
    account_home = Path(pwd.getpwuid(1000).pw_dir)
    if account_home != Path('/tmp/home') or not account_home.is_dir():
        return probe.blocked('grammar', 'Synthetic account home must be the disposable /tmp/home directory')
    if os.path.lexists(account_home / '.lurker'):
        return probe.blocked('grammar', 'Required fresh account has existing .lurker state; shared account runtime directories will not be modified')

    inputs = probe.inputs
    with tempfile.TemporaryDirectory(prefix='open-grammar-', dir=probe.tmp) as directory:
        root = Path(directory)
        (root / 'empty-mount').mkdir(mode=0o700)
        assert not (root / 'absent-vault.img').exists()
        directories = {}
        for key in ('config', 'data', 'state', 'cache', 'runtime', 'temporary', 'no-programs'):
            path = root / key
            path.mkdir(mode=0o700)
            directories[key] = path
        env = {
            'HOME': str(account_home),
            'USER': pwd.getpwuid(1000).pw_name,
            'LOGNAME': pwd.getpwuid(1000).pw_name,
            'PATH': str(directories['no-programs']),
            'LANG': 'C',
            'LC_ALL': 'C',
            'TERM': 'dumb',
            'XDG_CONFIG_HOME': str(directories['config']),
            'XDG_DATA_HOME': str(directories['data']),
            'XDG_STATE_HOME': str(directories['state']),
            'XDG_CACHE_HOME': str(directories['cache']),
            'XDG_RUNTIME_DIR': str(directories['runtime']),
            'TMPDIR': str(directories['temporary']),
        }
        argv = [str(executable), inputs['command']]
        if inputs['no_mount']:
            argv.append('--no-mount')
        if inputs['readonly']:
            argv.append('--readonly')
        argv.extend(inputs['operands'])
        status, stdout, stderr, timed_out = _invoke(argv, root, env)
        probe.capture('validate', 'argv', argv)
        probe.capture('validate', 'stdout', stdout.decode('utf-8', errors='replace'))
        probe.capture('validate', 'stderr', stderr.decode('utf-8', errors='replace'))
        probe.capture('validate', 'process-status', status)
        probe.capture('validate', 'timed-out', timed_out)
        probe.capture('validate', 'unexpected-account-state', os.path.lexists(account_home / '.lurker'))
        if timed_out:
            raise AssertionError('Argument validation exceeded its five-second deadline; timeout is not refusal evidence')
        # These diagnostics originate in Request::parse / Request::validate,
        # before cli::run calls Request::route. Downstream errors are unclassified.
        if inputs['readonly']:
            diagnostic = b'lurker: Option --readonly was removed. Mount access follows filesystem and driver capabilities.\n'
        else:
            diagnostic = b'lurker: Invalid arguments for open. Run lurker open --help.\n'
        grammar = 'refuse' if stderr == diagnostic else 'unidentified'
        probe.check('grammar', grammar)
        probe.check('refusal-status', status != 0)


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
