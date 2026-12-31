import hashlib
import json
import os
import platform
import re
import shutil
import signal
import stat
import subprocess
import tempfile
from pathlib import Path


COMMAND = ['cargo', 'build', '--offline', '-p', 'lurker-desktop', '--message-format=json-render-diagnostics', '-vv']
ICON = 'assets/branding/generated/lurker-128.png'
ASSETS = {'manifest': 'assets/branding/generated/manifest.json', 'master': 'assets/branding/lurker.svg', 'png': ICON}


def _run(probe, step, args, cwd, env, timeout):
    with tempfile.TemporaryFile() as output:
        process = subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            process.wait(timeout=timeout)
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=30)
            output.seek(0)
            text = output.read().decode('utf-8', errors='replace')
            probe.capture(step, 'process', {'command': args, 'cwd': str(cwd), 'status': process.returncode, 'output': text, 'environment': {k: env[k] for k in ('HOME', 'CARGO_HOME', 'CARGO_TARGET_DIR', 'CARGO_BUILD_TARGET', 'CARGO_NET_OFFLINE') if k in env}})
        records = []
        rendered = []
        for line in text.splitlines():
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if isinstance(record, dict):
                records.append(record)
                message = record.get('message')
                if isinstance(message, dict) and isinstance(message.get('rendered'), str):
                    rendered.append(message['rendered'])
        return process.returncode, text + '\n' + '\n'.join(rendered), records


def _copy_tree(source, destination):
    for directory, dirs, files in os.walk(source, followlinks=False):
        for name in dirs + files:
            item = Path(directory) / name
            if item.is_symlink():
                raise ValueError('Source copy requires a regular-file snapshot; symlink encountered: ' + str(item))
    shutil.copytree(source, destination, copy_function=shutil.copyfile, ignore=shutil.ignore_patterns('.git', 'target', 'tests', 'test_*', '*_tests.rs', 'tests.rs', 'testdata', 'fixtures', '*.patch'))
    for directory, dirs, files in os.walk(destination):
        os.chmod(directory, stat.S_IMODE(os.stat(directory).st_mode) | 0o700)
        for name in files:
            path = Path(directory) / name
            os.chmod(path, stat.S_IMODE(path.stat().st_mode) | 0o600)


def _emitted(target, records):
    artifacts = [r for r in records if r.get('reason') == 'compiler-artifact' and r.get('target', {}).get('name') == 'lurker-desktop' and 'bin' in r.get('target', {}).get('kind', []) and r.get('executable')]
    listing = []
    executables = []
    for directory, dirs, files in os.walk(target):
        for name in files:
            if name == 'lurker-desktop' or name.startswith(('lurker-desktop-', 'lurker_desktop-')):
                path = Path(directory) / name
                listing.append(str(path.relative_to(target)))
                with path.open('rb') as stream:
                    magic = stream.read(4)
                if name == 'lurker-desktop' or (magic == b'\x7fELF' and path.stat().st_mode & 0o111):
                    executables.append(str(path.relative_to(target)))
    return bool(artifacts or executables), {'artifacts': artifacts, 'listing': listing, 'executables': executables}


def exercise(probe):
    if platform.system() != 'Linux' or platform.machine() != 'x86_64' or os.geteuid() == 0:
        return probe.blocked('baseline_ok', 'Requires a native Linux x86_64 unprivileged process.')
    cargo = shutil.which('cargo')
    rustc = shutil.which('rustc')
    cache_setting = os.environ.get('CARGO_HOME')
    if not cargo or not rustc or not cache_setting:
        return probe.blocked('baseline_ok', 'Provision Cargo, rustc and an explicit CARGO_HOME containing the authorized offline dependency cache.')
    cache = Path(cache_setting)
    if not cache.is_absolute() or not cache.is_dir():
        return probe.blocked('baseline_ok', 'The provisioned CARGO_HOME must identify an existing absolute offline-cache directory.')
    source = probe.source
    required = ['lurker/Cargo.toml', 'lurker/crates/lurker-desktop/Cargo.toml', 'lurker/crates/lurker-desktop/build.rs', 'lurker/crates/lurker-desktop/ui/app-window.slint'] + list(ASSETS.values())
    if any(not (source / name).is_file() for name in required):
        return probe.blocked('baseline_ok', 'The complete authorized workspace, UI and valid branding files are required, not excerpts or prebuilt executables.')
    with tempfile.TemporaryDirectory(prefix='branding-refusal-', dir=probe.tmp) as scratch:
        root = Path(scratch)
        home = root / 'home'
        home.mkdir()
        cargo_home = home / 'cargo'
        cargo_home.mkdir()
        env = {'PATH': os.environ.get('PATH', ''), 'HOME': str(home), 'CARGO_HOME': str(cargo_home), 'CARGO_NET_OFFLINE': 'true', 'RUSTUP_AUTO_INSTALL': '0', 'CARGO_TERM_COLOR': 'never', 'LC_ALL': 'C'}
        for key in ('RUSTUP_HOME', 'RUSTUP_TOOLCHAIN', 'PKG_CONFIG_PATH', 'PKG_CONFIG_LIBDIR'):
            if key in os.environ:
                env[key] = os.environ[key]
        for name in ('registry', 'git'):
            if (cache / name).is_dir():
                shutil.copytree(cache / name, cargo_home / name, symlinks=False)
        project = root / 'project'
        project.mkdir()
        try:
            _copy_tree(source / 'lurker', project / 'lurker')
            (project / 'assets').mkdir()
            _copy_tree(source / 'assets/branding', project / 'assets/branding')
        except ValueError as error:
            return probe.blocked('baseline_ok', str(error))
        if (source / 'rust-toolchain.toml').is_file():
            shutil.copyfile(source / 'rust-toolchain.toml', project / 'rust-toolchain.toml')
        cwd = project / 'lurker'
        permissions = []
        try:
            if probe.inputs['mutation'] == 'deny_read':
                trial = root / 'permission-trial.dat'
                trial.write_bytes(b'isolated permission prerequisite\n')
                trial.chmod(0)
                try:
                    try:
                        trial.read_bytes()
                    except PermissionError:
                        pass
                    else:
                        return probe.blocked('baseline_ok', 'This process can read owner mode-000 files; unreadability cannot be exercised.')
                finally:
                    trial.chmod(0o600)
            status, identity, _ = _run(probe, 'baseline', [rustc, '-vV'], cwd, env, 60)
            host = re.search(r'^host: (\S+)$', identity, re.MULTILINE)
            if status != 0 or not host or not host.group(1).startswith('x86_64-') or 'linux' not in host.group(1):
                return probe.blocked('baseline_ok', 'The provisioned offline toolchain cannot identify a native x86_64 Linux Rust host.')
            env['CARGO_BUILD_TARGET'] = host.group(1)
            baseline = root / 'baseline'
            invalid = root / 'invalid-build'
            baseline.mkdir()
            invalid.mkdir()
            args = [cargo] + COMMAND[1:]
            env['CARGO_TARGET_DIR'] = str(baseline)
            status, output, records = _run(probe, 'baseline', args, cwd, env, 2400)
            if status != 0:
                return probe.blocked('baseline_ok', 'Unchanged offline baseline failed; retained transcript identifies the unavailable build prerequisite. No asset-refusal result is inferred.')
            probe.check('baseline_ok', status)
            assert any(r.get('reason') == 'compiler-artifact' and r.get('target', {}).get('name') == 'lurker-desktop' and 'bin' in r.get('target', {}).get('kind', []) and r.get('executable') for r in records), 'Successful baseline did not report its desktop binary'
            mutation = probe.inputs['mutation']
            asset = probe.inputs['asset']
            selected = project / ASSETS[asset]
            manifest_path = project / ASSETS['manifest']
            mutation_evidence = {'mutation': mutation, 'asset': ASSETS[asset]}
            if mutation == 'remove':
                selected.unlink()
            elif mutation == 'deny_read':
                permissions.append((selected, stat.S_IMODE(selected.stat().st_mode)))
                selected.chmod(0)
                try:
                    selected.read_bytes()
                except PermissionError:
                    mutation_evidence['reader_result'] = 'permission denied'
                else:
                    raise AssertionError('Selected owner mode-000 input remained readable')
            elif mutation == 'invalid_json':
                manifest_path.write_bytes(b'{')
                mutation_evidence['replacement'] = '{'
            else:
                document = json.loads(manifest_path.read_bytes())
                if mutation == 'nonexact_source':
                    document['source'] = 'assets/branding/./lurker.svg'
                elif mutation == 'missing_source_digest':
                    del document['source_sha256']
                elif mutation == 'nonstring_source_digest':
                    document['source_sha256'] = 7
                elif mutation == 'missing_icon_digest':
                    del document['icons'][ICON]
                elif mutation == 'nonstring_icon_digest':
                    document['icons'][ICON] = 7
                elif mutation in ('source_digest_mismatch', 'icon_digest_mismatch'):
                    original_path = project / ASSETS['master' if mutation == 'source_digest_mismatch' else 'png']
                    actual_digest = hashlib.sha256(original_path.read_bytes()).hexdigest()
                    replacement = '0' * 64 if actual_digest != '0' * 64 else '1' * 64
                    assert replacement != actual_digest
                    if mutation == 'source_digest_mismatch':
                        document['source_sha256'] = replacement
                    else:
                        document['icons'][ICON] = replacement
                    mutation_evidence['replacement_digest'] = replacement
                elif mutation == 'invalid_png':
                    payload = b'not a png\n'
                    (project / ICON).write_bytes(payload)
                    document['icons'][ICON] = hashlib.sha256(payload).hexdigest()
                    mutation_evidence['replacement_png'] = payload.decode('utf-8')
                else:
                    raise AssertionError('Unassigned mutation: ' + mutation)
                manifest_path.write_text(json.dumps(document, indent=2) + '\n', encoding='utf-8')
                mutation_evidence['manifest_after'] = document
            probe.capture('mutate', 'mutation', mutation_evidence)
            env['CARGO_TARGET_DIR'] = str(invalid)
            status, output, records = _run(probe, 'invalid_build', args, cwd, env, 2400)
            emitted, inspection = _emitted(invalid, records)
            probe.capture('invalid_build', 'output_directory', inspection)
            probe.check('refused', status, status != probe.expected('refused'))
            relevant = 'failed to run custom build command for `lurker-desktop' in output
            probe.check('failure_output', output, relevant and re.search(probe.expected('failure_output'), output) is not None)
            probe.check('no_deliverable', emitted)
        finally:
            for path, mode in permissions:
                if path.exists():
                    path.chmod(mode)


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
