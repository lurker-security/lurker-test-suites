import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path


def exercise(probe):
    executable = probe.product / 'lurker'
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('2.publication-outcomes', 'Matching executable product/lurker is missing or not executable.')
    root = Path(tempfile.mkdtemp(prefix='publication-', dir=probe.tmp))
    children = []
    records = {}
    output = root / 'output'
    try:
        output.mkdir()
        env = {'LC_ALL': 'C'}
        for key in ('HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME', 'TMPDIR'):
            directory = root / key.lower()
            directory.mkdir()
            env[key] = str(directory)
        destination = probe.inputs['1.destination']
        try:
            (output / destination).lstat()
        except FileNotFoundError:
            pass
        else:
            raise AssertionError('Destination was not initially absent')

        def launch(name, target):
            child = subprocess.Popen(
                [str(executable), 'generateKeyFile', target], cwd=output,
                env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE)
            children.append((name, child))
            return child

        def collect(name, child, deadline):
            stdout, stderr = child.communicate(timeout=max(0.001, deadline - time.monotonic()))
            record = {'name': name, 'pid': child.pid, 'returncode': child.returncode,
                      'stdout': stdout.decode('utf-8', errors='replace'),
                      'stderr': stderr.decode('utf-8', errors='replace')}
            records[name] = record
            return record

        a = launch('A', destination)
        b = launch('B', destination)
        publishers = (a, b)
        probe.capture('1', 'publishers', [{'name': name, 'pid': child.pid}
                                         for name, child in zip(('A', 'B'), publishers)])
        deadline = time.monotonic() + 20
        completions = [collect(name, child, deadline)
                       for name, child in zip(('A', 'B'), publishers)]
        probe.capture('2', 'completions', completions)
        probe.check('2.publication-outcomes', sorted(r['returncode'] == 0 for r in completions))
        loser = next(r for r in completions if r['returncode'] != 0)
        diagnostic = loser['stdout'] + '\n' + loser['stderr']
        probe.check('2.loser-refusal', diagnostic,
                    re.fullmatch(probe.expected('2.loser-refusal'), diagnostic) is not None)

        complete = False
        read_observation = {'opened': False}
        try:
            with (output / probe.inputs['3.destination']).open('rb') as reader:
                metadata = os.fstat(reader.fileno())
                byte_count = 0
                while True:
                    block = reader.read(4096)
                    if not block:
                        break
                    byte_count += len(block)
                del block
                regular = stat.S_ISREG(metadata.st_mode)
                complete = regular and byte_count == 32
                read_observation = {'opened': True, 'regular': regular, 'byte_count': byte_count}
        except OSError as error:
            read_observation = {'opened': False, 'errno': error.errno}
        staging = sorted(p.name for p in output.iterdir() if p.name.startswith('.lurker-key-'))
        probe.capture('3', 'fresh-reader', read_observation)
        probe.check('3.complete-file', complete)
        probe.check('3.staging-released', staging)

        replay = launch('replay', probe.inputs['4.destination'])
        result = collect('replay', replay, time.monotonic() + 15)
        probe.capture('4', 'completion', result)
        probe.check('4.replay-refused', result['returncode'] == 0)
        diagnostic = result['stdout'] + '\n' + result['stderr']
        probe.check('4.refusal-reason', diagnostic,
                    probe.expected('4.refusal-reason') in diagnostic)
    finally:
        try:
            observations = []
            if output.exists():
                for entry in sorted(output.iterdir()):
                    metadata = entry.lstat()
                    observations.append({'name': entry.name, 'type': stat.S_IFMT(metadata.st_mode),
                                         'size': metadata.st_size})
            probe.capture('cleanup', 'pre-cleanup-directory', observations)
        finally:
            try:
                for name, child in children:
                    if child.poll() is None:
                        child.terminate()
                for name, child in children:
                    try:
                        stdout, stderr = child.communicate(timeout=2)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        stdout, stderr = child.communicate(timeout=5)
                    if name not in records:
                        records[name] = {'name': name, 'pid': child.pid, 'returncode': child.returncode,
                                         'stdout': stdout.decode('utf-8', errors='replace'),
                                         'stderr': stderr.decode('utf-8', errors='replace')}
                    if child.stdout:
                        child.stdout.close()
                    if child.stderr:
                        child.stderr.close()
                probe.capture('cleanup', 'completion-records', list(records.values()))
            finally:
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
