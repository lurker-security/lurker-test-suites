import hashlib
import importlib
import json
import os
from pathlib import Path
import shutil
import signal
import struct
import subprocess
import tempfile
import zlib


def _run(args, cwd, env, timeout, evidence, label):
    (evidence / (label + '-command.json')).write_text(json.dumps(args))
    child = subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True)
    try:
        try:
            stdout, stderr = child.communicate(timeout=timeout)
        except BaseException:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = child.communicate(timeout=30)
            (evidence / (label + '-stdout.dat')).write_bytes(stdout)
            (evidence / (label + '-stderr.dat')).write_bytes(stderr)
            (evidence / (label + '-status.json')).write_text(json.dumps(child.returncode))
            raise
        (evidence / (label + '-stdout.dat')).write_bytes(stdout)
        (evidence / (label + '-stderr.dat')).write_bytes(stderr)
        (evidence / (label + '-status.json')).write_text(json.dumps(child.returncode))
        return child.returncode, stdout, stderr
    finally:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if child.poll() is None:
            child.wait(timeout=30)


def _chunk(kind, data):
    return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data) & 0xffffffff)


def _reject_links(root):
    for directory, directories, files in os.walk(root, followlinks=False):
        for name in directories + files:
            if (Path(directory) / name).is_symlink():
                return False
    return True


def exercise(probe):
    assert probe.variant == 'non-macos-valid-rgba'
    assert probe.inputs['package'] == 'lurker-desktop'
    assert probe.inputs['target_triple'] == 'x86_64-unknown-linux-gnu'
    assert probe.inputs['width'] == 128 and probe.inputs['height'] == 128
    try:
        image_module = importlib.import_module('PIL.Image')
        pillow = importlib.import_module('PIL')
    except ImportError:
        return probe.blocked('build-succeeded', 'Independent offline Pillow PNG encoder/decoder is unavailable.')
    cargo = shutil.which('cargo')
    if cargo is None:
        return probe.blocked('build-succeeded', 'Configured offline Cargo executable is unavailable.')
    cache_text = os.environ.get('CARGO_HOME')
    toolchain_text = os.environ.get('RUSTUP_HOME')
    if not cache_text or not toolchain_text:
        return probe.blocked('build-succeeded', 'Explicit provisioned CARGO_HOME and RUSTUP_HOME paths are required to copy offline build state without accessing a default user installation.')
    cache = Path(cache_text)
    toolchains = Path(toolchain_text)
    if not cache.is_dir() or not (toolchains / 'toolchains').is_dir():
        return probe.blocked('build-succeeded', 'Configured offline Cargo cache or Rust toolchains directory is missing.')
    source = probe.source
    required = [source / 'lurker', source / 'assets' / 'branding']
    if not all(path.is_dir() for path in required):
        return probe.blocked('build-succeeded', 'Authorized workspace and repository-relative branding tree are required.')
    if not all(_reject_links(path) for path in required):
        return probe.blocked('build-succeeded', 'Source copy contains symlinks; an authorized self-contained copy is required to prevent build writes through external links.')
    evidence = probe.tmp / 'icon-reference-evidence'
    evidence.mkdir()
    (evidence / 'reference-codec.json').write_text(json.dumps({'decoder': 'Pillow', 'version': pillow.__version__, 'mode': 'RGBA', 'normalization': 'none'}))
    with tempfile.TemporaryDirectory(prefix='icon-build-', dir=probe.tmp) as owned:
        root = Path(owned)
        repository = root / 'repository'
        repository.mkdir()
        shutil.copytree(source / 'lurker', repository / 'lurker', ignore=shutil.ignore_patterns('target', '.git'))
        shutil.copytree(source / 'assets' / 'branding', repository / 'assets' / 'branding')
        if (source / 'rust-toolchain.toml').is_file():
            shutil.copy2(source / 'rust-toolchain.toml', repository / 'rust-toolchain.toml')
        private_cache = root / 'cargo-home'
        private_cache.mkdir()
        for name in ('registry', 'git'):
            if (cache / name).is_dir():
                shutil.copytree(cache / name, private_cache / name)
        private_rustup = root / 'rustup-home'
        private_rustup.mkdir()
        shutil.copytree(toolchains / 'toolchains', private_rustup / 'toolchains')
        if (toolchains / 'settings.toml').is_file():
            shutil.copy2(toolchains / 'settings.toml', private_rustup / 'settings.toml')
        home = root / 'home'
        temporary = root / 'temporary'
        target = root / 'target'
        for directory in (home, temporary, target):
            directory.mkdir()
        env = {
            'PATH': os.environ.get('PATH', ''), 'HOME': str(home),
            'TMPDIR': str(temporary), 'CARGO_HOME': str(private_cache),
            'RUSTUP_HOME': str(private_rustup), 'CARGO_TARGET_DIR': str(target),
            'CARGO_NET_OFFLINE': 'true', 'CARGO_INCREMENTAL': '0',
            'RUSTUP_AUTO_INSTALL': '0', 'RUSTUP_SKIP_UPDATE_CHECK': '1',
            'LANG': 'C.UTF-8',
        }
        if os.environ.get('RUSTUP_TOOLCHAIN'):
            env['RUSTUP_TOOLCHAIN'] = os.environ['RUSTUP_TOOLCHAIN']
        workspace = repository / 'lurker'
        code, stdout, _ = _run([cargo, 'metadata', '--offline', '--format-version=1'], workspace, env, 120, evidence, 'offline-prerequisite')
        if code != 0:
            return probe.blocked('build-succeeded', 'Offline dependency/toolchain resolution failed before fixture preparation; see retained offline-prerequisite output.')
        metadata = json.loads(stdout)
        packages = [package for package in metadata['packages'] if package['name'] == 'lurker-desktop' and Path(package['manifest_path']).resolve() == (workspace / 'crates/lurker-desktop/Cargo.toml').resolve()]
        assert len(packages) == 1, 'Cargo metadata did not identify the copied desktop package uniquely'
        package_id = packages[0]['id']
        expected_pixels = bytes(channel for y in range(128) for x in range(128) for channel in ((3*x+5*y+17)%256, (7*x+11*y+43)%256, (13*x+19*y+91)%256, (0,64,128,255)[(x+2*y)%4]))
        rows = b''.join(b'\x00' + expected_pixels[y*512:(y+1)*512] for y in range(128))
        png = b'\x89PNG\r\n\x1a\n' + _chunk(b'IHDR', struct.pack('>IIBBBBB', 128, 128, 8, 6, 0, 0, 0)) + _chunk(b'IDAT', zlib.compress(rows)) + _chunk(b'IEND', b'')
        icon = repository / 'assets/branding/generated/lurker-128.png'
        icon.write_bytes(png)
        with image_module.open(icon) as decoded:
            decoded.load()
            assert decoded.mode == 'RGBA' and decoded.size == (128, 128)
            reference_rgba = decoded.tobytes()
        assert reference_rgba == expected_pixels, 'Independent reference decoder did not preserve the mathematical RGBA definition'
        (evidence / 'reference.png').write_bytes(png)
        (evidence / 'reference.rgba.dat').write_bytes(reference_rgba)
        manifest_path = repository / 'assets/branding/generated/manifest.json'
        manifest = json.loads(manifest_path.read_text())
        assert manifest['source'] == 'assets/branding/lurker.svg'
        manifest['source_sha256'] = hashlib.sha256((repository / 'assets/branding/lurker.svg').read_bytes()).hexdigest()
        manifest['icons']['assets/branding/generated/lurker-128.png'] = hashlib.sha256(png).hexdigest()
        manifest_path.write_text(json.dumps(manifest, indent=2) + '\n')
        (evidence / 'fixture-manifest.json').write_text(json.dumps(manifest, indent=2))
        args = [cargo, 'build', '--offline', '--package', 'lurker-desktop', '--target', 'x86_64-unknown-linux-gnu', '--message-format=json']
        status, stdout, _ = _run(args, workspace, env, 900, evidence, 'desktop-build')
        messages = []
        for line in stdout.splitlines():
            try:
                messages.append(json.loads(line))
            except (ValueError, UnicodeDecodeError):
                continue
        locations = {message['out_dir'] for message in messages if message.get('reason') == 'build-script-executed' and message.get('package_id') == package_id}
        if len(locations) == 1:
            desktop_out_dir = Path(next(iter(locations))).resolve()
            assert desktop_out_dir.is_relative_to(target.resolve()), 'Cargo output escaped the unique target directory'
            probe.capture('cargo-build', 'desktop_out_dir', str(desktop_out_dir))
            (evidence / 'desktop-out-dir.txt').write_text(str(desktop_out_dir))
        probe.check('build-succeeded', status)
        assert len(locations) == 1, 'Fresh Cargo metadata must identify exactly one desktop build-script OUT_DIR'
        generated = desktop_out_dir / 'window-icon.rgba'
        present = generated.is_file() and not generated.is_symlink()
        actual_rgba = generated.read_bytes() if present else None
        if actual_rgba is not None:
            (evidence / 'actual.rgba.dat').write_bytes(actual_rgba)
            same = actual_rgba == reference_rgba
            detail = {'equal': same, 'actual_length': len(actual_rgba), 'reference_length': len(reference_rgba)}
            if not same:
                offset = next((i for i, pair in enumerate(zip(actual_rgba, reference_rgba)) if pair[0] != pair[1]), min(len(actual_rgba), len(reference_rgba)))
                start = (offset // 4) * 4
                detail.update({'first_difference': offset, 'expected_pixel': list(reference_rgba[start:start+4]), 'actual_pixel': list(actual_rgba[start:start+4])})
            (evidence / 'comparison.json').write_text(json.dumps(detail))
        probe.check('rgba-file-present', present)
        assert actual_rgba is not None
        probe.check('rgba-byte-count', len(actual_rgba))
        probe.check('rgba-reference-match', actual_rgba == reference_rgba)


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
