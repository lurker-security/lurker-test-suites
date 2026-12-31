import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import zlib


def _png_chunk(kind, data):
    return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', binascii.crc32(kind + data) & 0xffffffff)


def _encode_fixture(width, height):
    header = struct.pack('>IIBBBBB', width, height, 8, 6, 0, 0, 0)
    scanlines = b''.join(b'\x00' + bytes([24, 64, 96, 128]) * width for _ in range(height))
    return b'\x89PNG\r\n\x1a\n' + _png_chunk(b'IHDR', header) + _png_chunk(b'IDAT', zlib.compress(scanlines)) + _png_chunk(b'IEND', b'')


def _decode_fixture(data):
    # Independently parse the saved PNG, including CRCs and its decoded scanlines.
    assert data[:8] == b'\x89PNG\r\n\x1a\n'
    offset = 8
    header = None
    compressed = bytearray()
    ended = False
    while offset < len(data):
        assert offset + 12 <= len(data)
        size = struct.unpack_from('>I', data, offset)[0]
        end = offset + 12 + size
        assert end <= len(data)
        kind = data[offset + 4:offset + 8]
        body = data[offset + 8:offset + 8 + size]
        crc = struct.unpack_from('>I', data, offset + 8 + size)[0]
        assert crc == binascii.crc32(kind + body) & 0xffffffff
        if kind == b'IHDR':
            assert header is None and offset == 8
            header = struct.unpack('>IIBBBBB', body)
        elif kind == b'IDAT':
            compressed.extend(body)
        elif kind == b'IEND':
            assert size == 0 and end == len(data)
            ended = True
        else:
            raise AssertionError('Unexpected fixture PNG chunk')
        offset = end
    assert header is not None and ended
    width, height, depth, color, compression, filtering, interlace = header
    assert (depth, color, compression, filtering, interlace) == (8, 6, 0, 0, 0)
    decoder = zlib.decompressobj()
    raw = decoder.decompress(bytes(compressed)) + decoder.flush()
    assert decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail
    stride = 4 * width
    assert len(raw) == height * (stride + 1)
    pixels = bytearray()
    for row in range(height):
        start = row * (stride + 1)
        assert raw[start] == 0
        pixels.extend(raw[start + 1:start + 1 + stride])
    return width, height, bytes(pixels)


def _group_exists(pid):
    try:
        os.killpg(pid, 0)
        return True
    except ProcessLookupError:
        return False


def _release(child):
    # Only the new session/process group created by this test is addressed.
    if _group_exists(child.pid):
        os.killpg(child.pid, signal.SIGTERM)
    try:
        child.wait(timeout=3)
    except subprocess.TimeoutExpired:
        pass
    if _group_exists(child.pid):
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    child.wait(timeout=10)
    deadline = time.monotonic() + 10
    while _group_exists(child.pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    return not _group_exists(child.pid)


def _run_owned(probe, label, argv, cwd, env, timeout):
    child = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True)
    stdout = b''
    stderr = b''
    timed_out = False
    try:
        try:
            stdout, stderr = child.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            if _group_exists(child.pid):
                os.killpg(child.pid, signal.SIGKILL)
            stdout, stderr = child.communicate(timeout=15)
    finally:
        released = _release(child)
        probe.capture('cleanup-owned', label + '-released', released)
        probe.capture(label, 'process', {
            'argv': [str(arg) for arg in argv],
            'exit_status': child.returncode,
            'timed_out': timed_out,
            'stdout': stdout.decode('utf-8', errors='replace'),
            'stderr': stderr.decode('utf-8', errors='replace')
        })
        if child.stdout is not None:
            child.stdout.close()
        if child.stderr is not None:
            child.stderr.close()
        if not released:
            raise AssertionError('Owned process group was not released: ' + label)
    if timed_out:
        raise AssertionError('Process exceeded its deadline: ' + label)
    return child.returncode, stdout.decode('utf-8', errors='replace'), stderr.decode('utf-8', errors='replace')


def _desktop_invocation(transcript, target):
    found = []
    for command in re.findall(r'Running `([^`\n]+)`', transcript):
        try:
            words = shlex.split(command)
        except ValueError:
            continue
        variables = {}
        index = 0
        while index < len(words) and re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', words[index]):
            name, value = words[index].split('=', 1)
            variables[name] = value
            index += 1
        if variables.get('CARGO_PKG_NAME') != 'lurker-desktop' or index == len(words):
            continue
        if not Path(words[index]).name.startswith('build-script-'):
            continue
        if 'OUT_DIR' not in variables:
            continue
        out = Path(variables['OUT_DIR']).resolve()
        assert out.is_relative_to(target.resolve()), 'OUT_DIR escaped the owned target'
        found.append((out, variables.get('CARGO_CFG_TARGET_OS')))
    unique = list(dict.fromkeys(found))
    assert len(unique) == 1, 'No unique desktop build-script invocation in Cargo transcript'
    return unique[0]


def exercise(probe):
    variants = {
        'width-below': (127, 128),
        'exact': (128, 128),
        'width-above': (129, 128),
        'height-below': (128, 127),
        'height-above': (128, 129),
    }
    assert probe.variant in variants
    width, height = variants[probe.variant]
    assert (probe.inputs['width'], probe.inputs['height']) == (width, height)
    if os.name != 'posix' or sys.platform == 'darwin':
        return probe.blocked('fixture-consistent', 'A native non-macOS POSIX Cargo environment with process-group control is required.')
    cargo = shutil.which('cargo')
    rustc = shutil.which('rustc')
    if not cargo or not rustc:
        return probe.blocked('fixture-consistent', 'Configured native cargo and rustc executables are unavailable.')
    provisioned_home = os.environ.get('CARGO_HOME')
    if not provisioned_home or not Path(provisioned_home).is_dir():
        return probe.blocked('fixture-consistent', 'An explicitly provisioned CARGO_HOME containing offline dependencies is required; no host home-directory search is performed.')
    required = [
        'lurker/Cargo.toml', 'lurker/crates/lurker-desktop/Cargo.toml',
        'lurker/crates/lurker-desktop/build.rs',
        'lurker/crates/lurker-desktop/ui/app-window.slint',
        'assets/branding/lurker.svg', 'assets/branding/generated/manifest.json'
    ]
    missing = [name for name in required if not (probe.source / name).is_file()]
    if missing:
        return probe.blocked('fixture-consistent', 'Incomplete authorized source snapshot: ' + ', '.join(missing))
    with tempfile.TemporaryDirectory(prefix='icon-boundary-', dir=probe.tmp) as owned_name:
        owned = Path(owned_name)
        repo = owned / 'repository'
        target = owned / 'cargo-target'
        home = owned / 'home'
        cargo_home = owned / 'cargo-home'
        scratch = owned / 'tmp'
        for directory in (target, home, cargo_home, scratch):
            directory.mkdir()
        # All mutable build and package-cache state is private to this variant.
        shutil.copytree(probe.source, repo,
                        ignore=shutil.ignore_patterns('.git', 'target', '__pycache__'))
        for name in ('registry', 'git'):
            origin = Path(provisioned_home) / name
            if origin.is_dir():
                shutil.copytree(origin, cargo_home / name)
        env = {
            'PATH': os.environ.get('PATH', ''),
            'HOME': str(home), 'CARGO_HOME': str(cargo_home),
            'TMPDIR': str(scratch), 'LC_ALL': 'C',
            'CARGO_NET_OFFLINE': 'true', 'CARGO_INCREMENTAL': '0',
            'RUSTUP_AUTO_INSTALL': '0', 'RUSTUP_NO_UPDATE_CHECK': '1'
        }
        if os.environ.get('RUSTUP_HOME'):
            env['RUSTUP_HOME'] = os.environ['RUSTUP_HOME']
        # Provisioning is checked before the first assigned fixture/build action.
        status, rust_info, _ = _run_owned(probe, 'rust-prerequisite', [rustc, '-vV'], repo, env, 60)
        if status != 0:
            return probe.blocked('fixture-consistent', 'The configured native Rust toolchain is not usable in the isolated build environment.')
        host = re.search(r'^host: (.+)$', rust_info, re.M)
        if not host or 'apple-darwin' in host.group(1):
            return probe.blocked('fixture-consistent', 'A confirmed native non-macOS Rust host is required.')
        status, _, _ = _run_owned(
            probe, 'dependencies-prerequisite',
            [cargo, 'metadata', '--offline', '--format-version', '1', '--manifest-path', 'lurker/Cargo.toml'],
            repo, env, 120)
        if status != 0:
            return probe.blocked('fixture-consistent', 'Offline workspace dependency resolution is unavailable in the private Cargo home; provision the complete authorized dependency set and any required offline source configuration.')
        png_path = repo / 'assets/branding/generated/lurker-128.png'
        manifest_path = repo / 'assets/branding/generated/manifest.json'
        master_path = repo / 'assets/branding/lurker.svg'
        master_before = master_path.read_bytes()
        png_path.write_bytes(_encode_fixture(width, height))
        manifest = json.loads(manifest_path.read_bytes())
        manifest['source'] = 'assets/branding/lurker.svg'
        manifest['source_sha256'] = hashlib.sha256(master_path.read_bytes()).hexdigest()
        manifest['icons']['assets/branding/generated/lurker-128.png'] = hashlib.sha256(png_path.read_bytes()).hexdigest()
        manifest_path.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
        decoded_width, decoded_height, pixels = _decode_fixture(png_path.read_bytes())
        saved_manifest = json.loads(manifest_path.read_bytes())
        source_digest = hashlib.sha256(master_path.read_bytes()).hexdigest()
        icon_digest = hashlib.sha256(png_path.read_bytes()).hexdigest()
        target_empty = not any(target.iterdir())
        consistent = (
            (decoded_width, decoded_height) == (width, height)
            and pixels == bytes([24, 64, 96, 128]) * (width * height)
            and master_path.read_bytes() == master_before
            and saved_manifest['source'] == 'assets/branding/lurker.svg'
            and saved_manifest['source_sha256'] == source_digest
            and saved_manifest['icons']['assets/branding/generated/lurker-128.png'] == icon_digest
            and target_empty
        )
        probe.capture('verify-fixture', 'validation', {
            'width': decoded_width, 'height': decoded_height,
            'source_sha256': source_digest, 'png_sha256': icon_digest,
            'target_empty': target_empty, 'native_host': host.group(1)
        })
        probe.check('fixture-consistent', consistent)
        assert consistent, 'Fixture validation failed'
        status, stdout, stderr = _run_owned(
            probe, 'build',
            [cargo, 'build', '--offline', '--manifest-path', 'lurker/Cargo.toml',
             '-p', 'lurker-desktop', '--target-dir', str(target), '-vv'],
            repo, env, 1200)
        transcript = stdout + '\n' + stderr
        out_dir, target_os = _desktop_invocation(transcript, target)
        probe.capture('build', 'icon_out_dir', str(out_dir))
        probe.capture('build', 'target_os', target_os)
        assert target_os and target_os != 'macos', 'Build did not use the native non-macOS icon path'
        # Match the actual assertion diagnostic, never an arbitrary nonzero exit.
        plain = re.sub(r'^\[lurker-desktop [^\]]+\]\s?', '', transcript, flags=re.M)
        dimension_refusal = bool(re.search(
            r'panicked at [^\n]*build\.rs:31:\d+:\s*'
            r'assertion `left == right` failed\s*'
            r'left:\s*\(' + str(width) + r',\s*' + str(height) + r'\)\s*'
            r'right:\s*\(128,\s*128\)', plain))
        dimension_refusal = (status != 0 and dimension_refusal
                             and 'Stale application icon.' not in plain
                             and 'invalid window icon' not in plain)
        classification = ('completed build' if status == 0 else
                          'dimension assertion refusal' if dimension_refusal else
                          'other build failure')
        probe.check('build-result', status == 0)
        probe.check('dimension-gate', classification)
        output = out_dir / 'window-icon.rgba'
        all_outputs = sorted(target.rglob('window-icon.rgba'))
        probe.capture('inspect-output', 'output_paths', [str(path) for path in all_outputs])
        # A rejected row must have no output anywhere in this fresh target.
        unexpected = [path for path in all_outputs if path.resolve() != output.resolve()]
        assert not unexpected, 'Generated icon exists outside the recorded desktop OUT_DIR'
        if output.exists():
            data = output.read_bytes()
            expected_pixels = bytes([24, 64, 96, 128]) * 16384
            length = len(data)
            content = data == expected_pixels
            mismatch = next((index for index, (a, b) in enumerate(zip(data, expected_pixels)) if a != b), None)
            if mismatch is None and len(data) != len(expected_pixels):
                mismatch = min(len(data), len(expected_pixels))
            probe.capture('inspect-output', 'comparison', {
                'path': str(output), 'bytes': length, 'first_mismatch': mismatch
            })
        else:
            length = None
            content = None
            probe.capture('inspect-output', 'comparison', {'path': str(output), 'present': False})
        probe.check('rgba-length', length)
        probe.check('rgba-content', content)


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
