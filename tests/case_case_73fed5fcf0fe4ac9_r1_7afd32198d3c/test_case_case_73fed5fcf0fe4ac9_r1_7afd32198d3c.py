import os
import stat
import subprocess
import tempfile
from pathlib import Path


def _write(path, content):
    with path.open('xb') as handle:
        handle.write(content)
    path.chmod(0o600)


def _snapshot(root):
    entries = {}

    def visit(path):
        metadata = path.lstat()
        relative = path.relative_to(root).as_posix()
        item = {
            'type': stat.S_IFMT(metadata.st_mode),
            'device': metadata.st_dev,
            'inode': metadata.st_ino,
            'mode': stat.S_IMODE(metadata.st_mode),
            'links': metadata.st_nlink,
        }
        if stat.S_ISLNK(metadata.st_mode):
            item['link_text'] = os.readlink(path)
        elif stat.S_ISREG(metadata.st_mode):
            content = path.read_bytes()
            item['length'] = metadata.st_size
            item['bytes_hex'] = content.hex()
        entries[relative] = item
        if stat.S_ISDIR(metadata.st_mode):
            for child in sorted(path.iterdir(), key=lambda entry: entry.name):
                visit(child)

    visit(root)
    return entries


def exercise(probe):
    executable = Path('/product/lurker')
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked('selection-refused', 'The supplied executable /product/lurker is unavailable or not executable.')
    if os.name != 'posix' or os.geteuid() == 0:
        return probe.blocked('selection-refused', 'This case requires a nonprivileged Unix effective user.')

    selection = probe.inputs['selection']
    assert selection == probe.variant
    assert selection in ('symlink', 'hardlink', 'directory')
    assert probe.inputs['selected_path'] == 'selection'

    with tempfile.TemporaryDirectory(prefix='selection-refusal-', dir=probe.tmp) as temporary:
        root = Path(temporary)
        root.chmod(0o700)
        tree = root / 'tree'
        tree.mkdir(mode=0o700)
        tree.chmod(0o700)
        environment_root = root / 'environment'
        environment_root.mkdir(mode=0o700)
        environment = {'LANG': 'C', 'LC_ALL': 'C', 'TERM': 'dumb'}
        for variable, name in (
            ('HOME', 'home'),
            ('XDG_CONFIG_HOME', 'config'),
            ('XDG_DATA_HOME', 'data'),
            ('XDG_CACHE_HOME', 'cache'),
            ('XDG_STATE_HOME', 'state'),
            ('XDG_RUNTIME_DIR', 'runtime'),
            ('TMPDIR', 'temporary'),
        ):
            directory = environment_root / name
            directory.mkdir(mode=0o700)
            directory.chmod(0o700)
            environment[variable] = str(directory)

        selected = tree / 'selection'
        data = b'SYNTHETIC-LINK-DATA\n'
        if selection == 'symlink':
            target = tree / 'target.bin'
            _write(target, data)
            try:
                selected.symlink_to('target.bin')
            except OSError as error:
                return probe.blocked('selection-refused', 'Disposable filesystem cannot create the required symlink: ' + str(error))
            assert target.lstat().st_nlink == 1
            assert os.readlink(selected) == 'target.bin'
        elif selection == 'hardlink':
            _write(selected, data)
            alias = tree / 'alias.bin'
            try:
                os.link(selected, alias)
            except OSError as error:
                return probe.blocked('selection-refused', 'Disposable filesystem cannot create the required hard link: ' + str(error))
            first, second = selected.lstat(), alias.lstat()
            assert (first.st_dev, first.st_ino) == (second.st_dev, second.st_ino)
            assert first.st_nlink == second.st_nlink == 2
        else:
            selected.mkdir(mode=0o700)
            selected.chmod(0o700)
            _write(selected / 'marker.bin', b'DIRECTORY-MARKER\n')

        before = _snapshot(tree)
        probe.capture('record-selection', 'selection_state', before)

        # Supplied cli.rs:248-252 calls Target::open before confirm().
        # Every assigned selection must be refused there, before any terminal
        # exchange. DEVNULL supplies no confirmation and is not a bypass.
        try:
            completed = subprocess.run(
                [str(executable), 'scramble', str(selected)],
                cwd=root,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=30,
                check=False,
            )
        finally:
            # Preserve fresh filesystem evidence even if invocation fails.
            after = _snapshot(tree)
            probe.capture('inspect-selection', 'selection_state', after)

        output = completed.stdout.decode('utf-8', errors='replace')
        reports_success = any(message in output for message in (
            'File overwritten and verified.',
            'File overwritten, verified and deleted.',
        ))
        probe.check('selection-refused', output, probe.expected('selection-refused') in output)
        probe.check('failure-status', completed.returncode, completed.returncode != probe.expected('failure-status'))
        probe.check('no-success', reports_success)
        probe.check('selection-preserved', after)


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
