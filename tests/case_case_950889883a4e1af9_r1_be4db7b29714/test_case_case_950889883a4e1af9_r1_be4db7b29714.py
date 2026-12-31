import os
import re
import signal
import stat
import subprocess
import tempfile
from pathlib import Path


def _run(argv, cwd, env):
    child = subprocess.Popen(
        argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
    )
    timed_out = False
    try:
        try:
            stdout, stderr = child.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(child.pid, signal.SIGKILL)
            stdout, stderr = child.communicate(timeout=5)
        return {
            'argv': argv,
            'exit_status': child.returncode,
            'stdout': stdout.decode('utf-8', errors='backslashreplace'),
            'stderr': stderr.decode('utf-8', errors='backslashreplace'),
            'timed_out': timed_out,
        }
    finally:
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
            child.communicate(timeout=5)


def _read_source(path):
    evidence = {}
    observed = None
    try:
        info = path.lstat()
        evidence['file_type'] = stat.S_IFMT(info.st_mode)
        if not stat.S_ISREG(info.st_mode):
            evidence['error'] = 'Source is not a regular file'
            return observed, evidence
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                evidence['error'] = 'Opened source is not a regular file'
                return observed, evidence
            data = stream.read()
        evidence['bytes_hex'] = data.hex()
        observed = data.decode('utf-8')
    except (OSError, UnicodeError) as error:
        evidence['error'] = str(error)
    return observed, evidence


def _classify(result):
    # Diagnose the observed refusal, never infer parsing from exit status.
    diagnostics = result['stdout'] + '\n' + result['stderr']
    normalized = diagnostics.lower().replace('–', '-').replace('—', '-')
    slot_lines = [
        line for line in normalized.splitlines()
        if re.search(r'key[ _-]*slot', line)
    ]
    for line in slot_lines:
        integer_refusal = (
            re.search(r'invalid|must|expected|requires|not|outside|between|range', line)
            and re.search(r'unsigned|integer|u32|u64|usize', line)
        )
        bounded_refusal = (
            re.search(r'\b0\s*(?:-|\.\.=|\.\.|to|through|and)\s*31\b', line)
            and re.search(r'must|between|range|outside|invalid|allowed|expected', line)
        )
        if integer_refusal or bounded_refusal:
            return True, 'explicit slot integer/range diagnostic'
    if 'This operation requires confirmation at a terminal.' in diagnostics:
        return False, 'subsequent terminal-confirmation refusal'
    return None, 'No explicit slot parsing diagnostic or evidenced subsequent refusal'


def exercise(probe):
    executable = probe.product / 'lurker'
    if os.getuid() == 0 or os.geteuid() == 0:
        return probe.blocked('slot-range', 'Requires a non-root account; elevation is prohibited.')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('slot-range', 'The supplied executable /product/lurker is unavailable.')
    if stat.S_IMODE(executable.stat().st_mode) & (stat.S_ISUID | stat.S_ISGID):
        return probe.blocked('slot-range', 'The executable must not change execution identity.')

    with tempfile.TemporaryDirectory(prefix='slot-boundary-', dir=probe.tmp) as directory:
        root = Path(directory)
        home = root / 'home'
        work = root / 'work'
        empty_path = root / 'bin'
        scratch = root / 'tmp'
        for path in (home, work, empty_path, scratch):
            path.mkdir(mode=0o700)
        source = work / 'parser-source.bin'
        source.write_bytes(probe.inputs['source_content'].encode('utf-8'))
        source.chmod(0o600)
        env = {
            'HOME': str(home), 'LC_ALL': 'C',
            'PATH': str(empty_path), 'TMPDIR': str(scratch),
        }

        general = _run([str(executable), '--help'], root, env)
        probe.capture('discover-syntax', 'general-help-result', general)
        assert not general['timed_out'], 'Public help timed out'
        assert general['exit_status'] == 0, general
        general_text = general['stdout']
        if not re.search(r'lurker\s+ACTION\s+--help', general_text):
            probe.capture('discover-syntax', 'help_text', general_text)
            return probe.blocked('slot-range', 'Public help does not advertise the required further-help syntax.')

        detail = _run([str(executable), 'removeKey', '--help'], root, env)
        probe.capture('discover-syntax', 'action-help-result', detail)
        help_text = general_text + '\n' + detail['stdout']
        probe.capture('discover-syntax', 'help_text', help_text)
        assert not detail['timed_out'], 'Action help timed out'
        assert detail['exit_status'] == 0, detail
        required_grammar = (
            re.search(r'lurker\s+removeKey\s+\[OPTIONS\]\s+SOURCE', detail['stdout'])
            and re.search(r'^\s*--key-slot\s+N\s*$', detail['stdout'], re.MULTILINE)
            and re.search(r'^\s*--method\s+METHOD\s*$', detail['stdout'], re.MULTILINE)
            and re.search(r'\bluks2\b', detail['stdout'])
        )
        if not required_grammar:
            return probe.blocked('slot-range', 'Public help does not establish removeKey SOURCE with --method METHOD and --key-slot N value placement.')

        # The evidenced parser consumes the next token as the option value,
        # including -1; no inline-value syntax is assumed from help.
        argv = [str(executable), 'removeKey', '--method', 'luks2',
                '--key-slot', probe.inputs['slot_text'], str(source)]
        try:
            result = _run(argv, root, env)
        finally:
            # Preserve independent post-command state even on runner failure.
            observed_source, source_evidence = _read_source(source)
            probe.capture('reread-source', 'source-observation', source_evidence)
            probe.capture('reread-source', 'source-content', observed_source)

        probe.capture('invoke-removal', 'command-result', result)
        assert not result['timed_out'], 'Removal invocation timed out; not parsing evidence'
        refused, basis = _classify(result)
        probe.capture('invoke-removal', 'classification-basis', basis)
        assert refused is not None, result
        probe.check('slot-range', refused)
        probe.check('command-refused', result['exit_status'],
                    result['exit_status'] != probe.expected('command-refused'))
        probe.check('source-unchanged', observed_source)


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
