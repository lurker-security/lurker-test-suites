import json
import os
import platform
import re
import shutil
import signal
import subprocess
import tempfile
import time
from decimal import Decimal
from fractions import Fraction
from pathlib import Path


class NumberToken(str):
    pass


def reject_constant(value):
    raise ValueError('Non-JSON numeric constant: ' + value)


def decode_report(raw):
    return json.loads(raw.decode('utf-8'), parse_int=NumberToken,
                      parse_float=NumberToken, parse_constant=reject_constant)


def group_members(group):
    members = []
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            text = (entry / 'stat').read_text()
            fields = text[text.rfind(')') + 2:].split()
            if int(fields[2]) == group:
                members.append(int(entry.name))
        except (OSError, ValueError, IndexError):
            continue
    return sorted(members)


def release_group(process):
    def send(sig):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            pass
    send(signal.SIGTERM)
    deadline = time.monotonic() + 2
    while group_members(process.pid) and time.monotonic() < deadline:
        process.poll()
        time.sleep(0.05)
    if group_members(process.pid):
        send(signal.SIGKILL)
    if process.poll() is None:
        process.wait(timeout=5)
    deadline = time.monotonic() + 5
    while group_members(process.pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    if group_members(process.pid):
        raise AssertionError('Owned process group was not released')
    for stream in (process.stdout, process.stderr):
        if stream is not None:
            stream.close()


def invoke(probe, executable, argv, cwd, env, children, label, timeout):
    process = subprocess.Popen([str(executable), *argv], cwd=cwd, env=env,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, start_new_session=True)
    children.append(process)
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=timeout)
        status = process.returncode
    except subprocess.TimeoutExpired as error:
        stdout = error.output or b''
        stderr = error.stderr or b''
        status = None
        timed_out = True
    probe.capture(label, 'process', {
        'executable': str(executable), 'argv': argv, 'pid': process.pid,
        'exit_status': status, 'timed_out': timed_out,
        'stdout_hex': stdout.hex(), 'stderr_hex': stderr.hex(),
        'group_members_before_cleanup': group_members(process.pid)
    })
    return status, stdout, stderr


def interval(token):
    decimal = Decimal(token)
    midpoint = Fraction(decimal)
    half_unit = Fraction(10) ** decimal.as_tuple().exponent / 2
    return max(Fraction(0), midpoint - half_unit), midpoint + half_unit


def inventory(root):
    result = []
    for path in sorted(root.rglob('*')):
        info = path.lstat()
        result.append({'path': path.relative_to(root).as_posix(),
                       'mode': info.st_mode, 'size': info.st_size})
    return result


def exercise(probe):
    variants = {
        'age-json': (['benchmark', '--method', 'age', '--json'], 'json-array'),
        'age-text': (['benchmark', '--method', 'age'], 'text-row')
    }
    if probe.variant not in variants:
        raise AssertionError('Unassigned variant')
    argv, report_format = variants[probe.variant]
    assert probe.inputs['argv'] == argv
    assert probe.inputs['report_format'] == report_format
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        return probe.blocked('completed', 'Requires the supplied Linux x86_64 build')
    if os.geteuid() == 0:
        return probe.blocked('completed', 'Requires an ordinary nonprivileged execution identity')
    executable = probe.product / 'lurker'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('completed', 'Supplied lurker executable is absent or not executable')
    root = Path(tempfile.mkdtemp(prefix='age-benchmark-', dir=probe.tmp))
    children = []
    try:
        directories = {}
        for name in ('work', 'home', 'tmp', 'config', 'data', 'cache', 'runtime'):
            directory = root / name
            directory.mkdir(mode=0o700)
            directories[name] = directory
        env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
               'HOME': str(directories['home']), 'TMPDIR': str(directories['tmp']),
               'XDG_CONFIG_HOME': str(directories['config']),
               'XDG_DATA_HOME': str(directories['data']),
               'XDG_CACHE_HOME': str(directories['cache']),
               'XDG_RUNTIME_DIR': str(directories['runtime'])}
        sentinel = root / 'sentinel.bin'
        baseline = bytes.fromhex(probe.inputs['sentinel_hex'])
        sentinel.write_bytes(baseline)
        assert sentinel.read_bytes() == baseline
        probe.capture('confirm_interface', 'identity', {
            'host': list(platform.uname()), 'executable': str(executable),
            'source_revision': '9f4ef2ce8a03875d8ae64d88ee6fd5c30cde7165',
            'sentinel_baseline': baseline.hex()
        })
        status, output, _ = invoke(probe, executable, ['--help'], directories['work'],
                                  env, children, 'general_help', 15)
        if status is None:
            raise AssertionError('General help did not terminate')
        general = output.decode('utf-8', errors='replace')
        if status != 0 or not re.search(r'\bbenchmark\b', general):
            return probe.blocked('completed', 'Public help does not advertise benchmark')
        status, output, _ = invoke(probe, executable, ['benchmark', '--help'],
                                  directories['work'], env, children, 'benchmark_help', 15)
        if status is None:
            raise AssertionError('Benchmark help did not terminate')
        help_text = output.decode('utf-8', errors='replace')
        if (status != 0 or not re.search(r'lurker\s+benchmark\s+\[OPTIONS\]', help_text)
                or not re.search(r'\bage\b', help_text)
                or not re.search(r'--method\b', help_text)
                or not re.search(r'--json\b', help_text)):
            return probe.blocked('completed', 'Benchmark help does not confirm the required explicit method and JSON invocation forms')
        status, stdout, _ = invoke(probe, executable, argv, directories['work'], env,
                                   children, 'run_benchmark', 240)
        probe.check('completed', status)
        try:
            decoded = decode_report(stdout)
        except (ValueError, UnicodeError):
            decoded = None
        row = None
        shape = 'invalid-report'
        if report_format == 'json-array':
            if type(decoded) is list and len(decoded) == 1 and type(decoded[0]) is dict:
                row = decoded[0]
                shape = 'one-element-array'
        elif type(decoded) is dict:
            # Text output is one serialized object row, not a pretty-printed object.
            if len(stdout.decode('utf-8').strip().splitlines()) == 1:
                row = decoded
                shape = 'one-serialized-object-row'
        probe.check('report_shape', shape)
        if row is None:
            raise AssertionError('No sole report object')
        probe.check('selected_method', row.get('method'))
        probe.check('reported_host', row.get('host'))
        probe.check('workload_label', row.get('workload'))
        seconds = row.get('seconds')
        rate = row.get('MiB_per_second')
        numeric = all(type(value) is NumberToken for value in (seconds, rate))
        finite_positive = numeric and all(Decimal(value).is_finite() and Decimal(value) > 0
                                          for value in (seconds, rate))
        probe.capture('inspect_report', 'metric_tokens', {
            'seconds': str(seconds), 'MiB_per_second': str(rate),
            'numeric': numeric, 'finite_positive': finite_positive
        })
        probe.check('finite_positive_metrics', finite_positive)
        consistent = False
        if finite_positive:
            elapsed_interval = interval(seconds)
            rate_interval = interval(rate)
            product_low = elapsed_interval[0] * rate_interval[0]
            product_high = elapsed_interval[1] * rate_interval[1]
            consistent = product_low <= Fraction(8) <= product_high
            probe.capture('inspect_report', 'exact_rounding_intervals', {
                'seconds': [str(value) for value in elapsed_interval],
                'MiB_per_second': [str(value) for value in rate_interval],
                'product': [str(product_low), str(product_high)], 'numerator': 8
            })
        probe.check('rate_consistent', consistent)
        try:
            fresh = sentinel.read_bytes().hex()
        except OSError as error:
            fresh = {'read_error': type(error).__name__}
        probe.check('sentinel_preserved', fresh)
    finally:
        try:
            try:
                fresh_evidence = (root / 'sentinel.bin').read_bytes().hex()
            except OSError as error:
                fresh_evidence = {'read_error': type(error).__name__}
            probe.capture('cleanup_owned_state', 'before_cleanup', {
                'sentinel': fresh_evidence, 'inventory': inventory(root),
                'owned_groups': [{'group': child.pid, 'members': group_members(child.pid)}
                                 for child in children]
            })
        finally:
            errors = []
            for child in reversed(children):
                try:
                    release_group(child)
                except BaseException as error:
                    errors.append(error)
            if errors:
                raise AssertionError('Owned process cleanup failed; disposable root retained') from errors[0]
            shutil.rmtree(root)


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
