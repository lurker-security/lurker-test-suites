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


ASSETS = ['assets/branding/generated/manifest.json', 'assets/branding/lurker.svg', 'assets/branding/generated/lurker-128.png']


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


def _binary_artifacts(records):
    return [r for r in records if r.get('reason') == 'compiler-artifact' and r.get('target', {}).get('name') == 'lurker-desktop' and 'bin' in r.get('target', {}).get('kind', []) and r.get('executable')]


def _inspect_deliverable(target, records):
    artifacts = _binary_artifacts(records)
    listing = []
    binaries = []
    for directory, dirs, files in os.walk(target):
        for name in files:
            if name == 'lurker-desktop' or name.startswith(('lurker-desktop-', 'lurker_desktop-')):
                path = Path(directory) / name
                listing.append(str(path.relative_to(target)))
                with path.open('rb') as stream:
                    magic = stream.read(4)
                if name == 'lurker-desktop' or (magic == b'\x7fELF' and path.stat().st_mode & 0o111):
                    binaries.append(str(path.relative_to(target)))
    return bool(artifacts or binaries), {'artifacts': artifacts, 'listing': listing, 'executables': binaries}


def exercise(probe):
    supported = {'archlinux': {'arch'}, 'debian': {'debian'}, 'ubuntu': {'ubuntu'}, 'fedora': {'fedora'}, 'opensuse': {'opensuse', 'opensuse-tumbleweed', 'opensuse-leap'}, 'gentoo': {'gentoo'}}
    if probe.variant not in supported:
        raise AssertionError('Variant requires a separately provisioned native runner')
    if platform.system() != 'Linux' or platform.machine() != 'x86_64' or os.geteuid() == 0:
        return probe.blocked('baseline_ok', 'Requires the selected native Linux x86_64 host and an unprivileged process.')
    try:
        distribution = platform.freedesktop_os_release()
    except OSError:
        return probe.blocked('baseline_ok', 'Native distribution identity is unavailable.')
    if distribution.get('ID') not in supported[probe.variant]:
        return probe.blocked('baseline_ok', 'The worker distribution does not match the assigned native host row.')
    assert probe.inputs['host'] == probe.variant
    assert probe.inputs['architecture'] == 'x86_64' and probe.inputs['target_os'] == 'linux'
    probe.capture('baseline', 'native_host', {'uname': list(platform.uname()), 'distribution': {k: distribution.get(k) for k in ('ID', 'VERSION_ID', 'PRETTY_NAME')}})
    cargo = shutil.which('cargo')
    rustc = shutil.which('rustc')
    setting = os.environ.get('CARGO_HOME')
    if not cargo or not rustc or not setting:
        return probe.blocked('baseline_ok', 'Provision Cargo, rustc and an explicit CARGO_HOME containing the authorized offline dependency cache.')
    cache = Path(setting)
    if not cache.is_absolute() or not cache.is_dir():
        return probe.blocked('baseline_ok', 'The provisioned CARGO_HOME must identify an existing absolute offline-cache directory.')
    source = probe.source
    required = ASSETS + ['lurker/Cargo.toml', 'lurker/crates/lurker-desktop/Cargo.toml', 'lurker/crates/lurker-desktop/build.rs', 'lurker/crates/lurker-desktop/ui/app-window.slint']
    if any(not (source / name).is_file() for name in required):
        return probe.blocked('baseline_ok', 'The complete authorized workspace, valid branding and UI inputs are required.')
    with tempfile.TemporaryDirectory(prefix='desktop-branches-', dir=probe.tmp) as scratch:
        root = Path(scratch)
        home = root / 'home'
        home.mkdir()
        cargo_home = home / 'cargo'
        cargo_home.mkdir()
        for name in ('registry', 'git'):
            if (cache / name).is_dir():
                shutil.copytree(cache / name, cargo_home / name, symlinks=False)
        env = {'PATH': os.environ.get('PATH', ''), 'HOME': str(home), 'CARGO_HOME': str(cargo_home), 'CARGO_NET_OFFLINE': 'true', 'RUSTUP_AUTO_INSTALL': '0', 'CARGO_TERM_COLOR': 'never', 'LC_ALL': 'C'}
        for key in ('RUSTUP_HOME', 'RUSTUP_TOOLCHAIN', 'PKG_CONFIG_PATH', 'PKG_CONFIG_LIBDIR'):
            if key in os.environ:
                env[key] = os.environ[key]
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
        targets = {name: root / name for name in ('baseline', 'missing-icons', 'broken-ui')}
        for target in targets.values():
            target.mkdir()
        status, identity, _ = _run(probe, 'baseline', [rustc, '-vV'], cwd, env, 60)
        host = re.search(r'^host: (\S+)$', identity, re.MULTILINE)
        if status != 0 or not host or not host.group(1).startswith('x86_64-') or 'linux' not in host.group(1):
            return probe.blocked('baseline_ok', 'The offline toolchain cannot identify a native x86_64 Linux Rust host.')
        env['CARGO_BUILD_TARGET'] = host.group(1)
        args = [cargo, 'build', '--offline', '-p', 'lurker-desktop', '--message-format=json-render-diagnostics', '-vv']
        env['CARGO_TARGET_DIR'] = str(targets['baseline'])
        status, output, records = _run(probe, 'baseline', args, cwd, env, 14400)
        if status != 0:
            return probe.blocked('baseline_ok', 'Unchanged native offline baseline failed; see retained transcript for the unavailable prerequisite. Later failures are not credited.')
        probe.check('baseline_ok', status)
        assert _binary_artifacts(records), 'Successful baseline did not report its desktop executable'
        build_script = cwd / 'crates/lurker-desktop/build.rs'
        package_ids = {r['package_id'] for r in records if r.get('reason') == 'compiler-artifact' and 'custom-build' in r.get('target', {}).get('kind', []) and Path(r.get('target', {}).get('src_path', '')).resolve() == build_script.resolve()}
        executed = [r for r in records if r.get('reason') == 'build-script-executed' and r.get('package_id') in package_ids]
        assert len(executed) == 1, 'Cannot uniquely identify this desktop build-script execution'
        out_dir = Path(executed[0]['out_dir'])
        assert out_dir.resolve().is_relative_to(targets['baseline'].resolve()), 'Build-script output escaped the owned baseline target'
        icon = out_dir / 'window-icon.rgba'
        icon_report = {'exists': icon.exists()}
        if icon.exists():
            icon_report['byte_length'] = len(icon.read_bytes())
        saved_stdout = out_dir.parent / 'output'
        assert saved_stdout.is_file(), 'Cargo did not retain the desktop build-script stdout beside its out directory'
        script_stdout = saved_stdout.read_text(encoding='utf-8', errors='replace')
        probe.capture('baseline', 'desktop_build_script', {'record': executed[0], 'saved_stdout': script_stdout, 'icon_path': str(icon)})
        runtime_paths = []
        for line in script_stdout.splitlines():
            match = re.fullmatch(r'cargo(?:::|:)rustc-link-arg=-Wl,-rpath,(/usr/pkg/lib|/usr/X11R7/lib)', line.strip())
            if match:
                runtime_paths.append(match.group(1))
        probe.check('icon_output', icon_report)
        probe.check('runtime_paths', runtime_paths)
        originals = {name: (project / name).read_bytes() for name in ASSETS}
        for name in ASSETS:
            (project / name).unlink()
        probe.capture('missing_icon_inputs', 'removed_inputs', ASSETS)
        env['CARGO_TARGET_DIR'] = str(targets['missing-icons'])
        status, output, records = _run(probe, 'missing_icon_inputs', args, cwd, env, 14400)
        success = status == 0
        if not success:
            assert 'failed to run custom build command for `lurker-desktop' in output and re.search(r'Cannot read .*manifest\.json', output), 'Failure did not establish the required desktop asset-read branch'
        else:
            assert _binary_artifacts(records), 'Successful missing-icons phase did not report a desktop executable'
        probe.check('icon_branch_status', success)
        for name, payload in originals.items():
            (project / name).write_bytes(payload)
            assert (project / name).read_bytes() == payload
        ui = cwd / 'crates/lurker-desktop/ui/app-window.slint'
        original_ui = ui.read_bytes()
        suffix = b'\n}\n'
        ui.write_bytes(original_ui + suffix)
        probe.capture('broken_ui', 'source_diff', {'path': 'lurker/crates/lurker-desktop/ui/app-window.slint', 'appended': suffix.decode('utf-8'), 'original_line_count': len(original_ui.splitlines())})
        env['CARGO_TARGET_DIR'] = str(targets['broken-ui'])
        status, output, records = _run(probe, 'broken_ui', args, cwd, env, 14400)
        emitted, inspection = _inspect_deliverable(targets['broken-ui'], records)
        probe.capture('broken_ui', 'output_directory', inspection)
        probe.check('slint_refused', status, status != probe.expected('slint_refused'))
        diagnostic = probe.expected('slint_diagnostic')
        relevant = 'failed to run custom build command for `lurker-desktop' in output and 'app-window.slint' in output
        probe.check('slint_diagnostic', output, diagnostic in output and relevant)
        probe.check('no_ui_deliverable', emitted)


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
