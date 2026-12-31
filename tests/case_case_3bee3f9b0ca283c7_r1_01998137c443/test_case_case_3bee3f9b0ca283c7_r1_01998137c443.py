import os
import re
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path


def _inventory(root):
    entries = {}
    for directory, directories, files in os.walk(root, followlinks=False):
        for name in sorted(directories + files):
            path = Path(directory) / name
            mode = path.lstat().st_mode
            relative = str(path.relative_to(root))
            if stat.S_ISLNK(mode):
                entries[relative] = ('symlink', os.readlink(path))
            elif stat.S_ISDIR(mode):
                entries[relative] = ('directory',)
            elif stat.S_ISREG(mode):
                entries[relative] = ('file', path.read_bytes())
            else:
                entries[relative] = ('other', stat.S_IFMT(mode))
    return entries


def exercise(probe):
    executable = probe.product / 'lurker'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('refused', 'Revision-matched executable is unavailable at probe.product/lurker.')
    if os.getuid() == 0 or os.geteuid() == 0:
        return probe.blocked('refused', 'This procedure requires an unprivileged non-root account.')
    if not hasattr(os, 'waitid') or not hasattr(os, 'WNOWAIT'):
        return probe.blocked('refused', 'Linux waitid with WNOWAIT is required for bounded observation before child reaping.')

    with tempfile.TemporaryDirectory(prefix='parser-', dir=probe.tmp) as temporary:
        root = Path(temporary)
        root.chmod(0o700)
        locations = {}
        for name in ('work', 'home', 'config', 'data', 'state', 'cache', 'runtime', 'temp'):
            locations[name] = root / name
            locations[name].mkdir(mode=0o700)
        (locations['work'] / 'sentinel.txt').write_bytes(b'parser sentinel\n')
        env = {
            'HOME': str(locations['home']),
            'XDG_CONFIG_HOME': str(locations['config']),
            'XDG_DATA_HOME': str(locations['data']),
            'XDG_STATE_HOME': str(locations['state']),
            'XDG_CACHE_HOME': str(locations['cache']),
            'XDG_RUNTIME_DIR': str(locations['runtime']),
            'TMPDIR': str(locations['temp']),
            'LC_ALL': 'C',
            'PATH': '/usr/bin:/bin',
        }
        argv = [str(executable), *probe.inputs['argv']]
        before = _inventory(root)
        child = None
        observed = False
        with tempfile.TemporaryFile(dir=probe.tmp) as stdout_file, tempfile.TemporaryFile(dir=probe.tmp) as stderr_file:
            try:
                child = subprocess.Popen(
                    argv, cwd=locations['work'], env=env,
                    stdin=subprocess.DEVNULL, stdout=stdout_file,
                    stderr=stderr_file, start_new_session=True,
                    close_fds=True,
                )
                deadline = time.monotonic() + 5.0
                completion = None
                while time.monotonic() < deadline:
                    completion = os.waitid(
                        os.P_PID, child.pid,
                        os.WEXITED | os.WNOHANG | os.WNOWAIT,
                    )
                    if completion is not None:
                        break
                    time.sleep(0.01)

                stdout_file.seek(0)
                stdout_bytes = stdout_file.read()
                stderr_file.seek(0)
                stderr_text = stderr_file.read().decode('utf-8', errors='replace')
                after = _inventory(root)
                observed = True
                changed = before != after
                kind = 'timeout' if completion is None else (
                    'normal' if completion.si_code == os.CLD_EXITED else 'signal'
                )
                status = None if completion is None else completion.si_status
                probe.capture('invoke', 'argv', argv)
                probe.capture('invoke', 'completion', kind)
                probe.capture('invoke', 'status', status)
                probe.capture('invoke', 'stderr', stderr_text)
                # Do not publish a password if a regression dispatches generation.
                probe.capture('invoke', 'stdout_byte_count', len(stdout_bytes))
                probe.capture('inspect-state', 'persistent_state_changed', changed)
                assert kind == 'normal', 'Timeout or signal is not a parser refusal.'
                probe.check('refused', status, status != probe.expected('refused'))
                probe.check('diagnostic', stderr_text, re.fullmatch(probe.expected('diagnostic'), stderr_text) is not None)
                probe.check('unchanged', changed)
            finally:
                try:
                    if child is not None and not observed:
                        probe.capture('inspect-state', 'persistent_state_changed', before != _inventory(root))
                finally:
                    if child is not None:
                        # WNOWAIT keeps the leader identity reserved until containment.
                        try:
                            os.killpg(child.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        finally:
                            child.wait(timeout=5)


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
