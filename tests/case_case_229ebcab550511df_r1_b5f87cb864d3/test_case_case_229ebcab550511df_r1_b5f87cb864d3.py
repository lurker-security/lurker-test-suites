import binascii
import copy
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
import time
import zlib


MASTER = 'assets/branding/lurker.svg'
ICON = 'assets/branding/generated/lurker-128.png'
MANIFEST = 'assets/branding/generated/manifest.json'
A = bytes([24, 64, 96, 128]) * 16384
B = bytes([168, 40, 16, 64]) * 16384
COMMENT = b'\n<!-- incremental-source-fixture -->'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode_png(pixel):
    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', binascii.crc32(kind + data) & 0xffffffff)
    scanlines = (b'\0' + bytes(pixel) * 128) * 128
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 128, 128, 8, 6, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(scanlines)) + chunk(b'IEND', b''))


def decode_fixture(data):
    # Independent PNG framing, CRC, dimensions and scanline inspection.
    assert data[:8] == b'\x89PNG\r\n\x1a\n'
    pos, compressed, header, ended = 8, bytearray(), None, False
    while pos < len(data):
        size = struct.unpack('>I', data[pos:pos + 4])[0]
        kind = data[pos + 4:pos + 8]
        body = data[pos + 8:pos + 8 + size]
        crc = struct.unpack('>I', data[pos + 8 + size:pos + 12 + size])[0]
        assert crc == binascii.crc32(kind + body) & 0xffffffff
        pos += 12 + size
        if kind == b'IHDR':
            assert header is None
            header = struct.unpack('>IIBBBBB', body)
        elif kind == b'IDAT':
            compressed.extend(body)
        elif kind == b'IEND':
            assert not body
            ended = True
            break
    assert ended and pos == len(data)
    assert header == (128, 128, 8, 6, 0, 0, 0)
    raw = zlib.decompress(compressed)
    assert len(raw) == 128 * 513
    rows = []
    for y in range(128):
        row = raw[y * 513:(y + 1) * 513]
        assert row[0] == 0
        rows.append(row[1:])
    return b''.join(rows)


def replace_field(data, key, value):
    text = data.decode('utf-8')
    pattern = r'(' + re.escape(json.dumps(key)) + r'\s*:\s*)"(?:[^"\\]|\\.)*"'
    text, count = re.subn(pattern, lambda m: m.group(1) + json.dumps(value), text)
    assert count == 1, 'Expected one manifest field: ' + key
    return text.encode('utf-8')


def snapshot(root):
    return {name: (root / name).read_bytes() for name in (MASTER, ICON, MANIFEST)}


def inventory(values):
    return {name: {'bytes': len(data), 'sha256': digest(data)} for name, data in values.items()}


def consistent(values, pixels):
    manifest = json.loads(values[MANIFEST])
    return (manifest['source'] == MASTER
            and manifest['source_sha256'] == digest(values[MASTER])
            and manifest['icons'][ICON] == digest(values[ICON])
            and decode_fixture(values[ICON]) == pixels)


def write_later(path, data, boundary_ns):
    deadline = time.monotonic() + 15
    while True:
        while time.time_ns() <= boundary_ns:
            assert time.monotonic() < deadline, 'Clock did not advance'
            time.sleep(0.1)
        path.write_bytes(data)
        stamp = path.stat().st_mtime_ns
        if stamp > boundary_ns:
            return stamp
        assert time.monotonic() < deadline, 'Filesystem timestamp resolution prerequisite unavailable'
        time.sleep(1.1)


def copy_repository(source, destination):
    # Do not follow links outside the authorized snapshot or reuse build caches.
    for base, dirs, files in os.walk(source, followlinks=False):
        dirs[:] = [name for name in dirs if name not in ('.git', 'target')]
        for name in dirs + files:
            path = Path(base) / name
            if path.is_symlink():
                assert path.resolve().is_relative_to(source.resolve()), 'External source link is not authorized'
    shutil.copytree(source, destination, ignore=shutil.ignore_patterns('.git', 'target'), symlinks=False)


def group_exists(pgid):
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False


def release(child):
    if group_exists(child.pid):
        os.killpg(child.pid, signal.SIGTERM)
    try:
        child.wait(timeout=8)
    except subprocess.TimeoutExpired:
        os.killpg(child.pid, signal.SIGKILL)
        child.wait(timeout=8)
    if group_exists(child.pid):
        os.killpg(child.pid, signal.SIGKILL)
    deadline = time.monotonic() + 10
    while group_exists(child.pid) and time.monotonic() < deadline:
        time.sleep(0.1)
    assert not group_exists(child.pid), 'Owned process group has not been released'
    assert child.poll() is not None


def output_directory(transcript, repository, target):
    found = []
    package = (repository / 'lurker/crates/lurker-desktop').resolve()
    for line in transcript.splitlines():
        if 'Running `' not in line:
            continue
        invocation = line.split('Running `', 1)[1].rsplit('`', 1)[0]
        words = shlex.split(invocation)
        fields = dict(word.split('=', 1) for word in words if '=' in word)
        if fields.get('CARGO_PKG_NAME') != 'lurker-desktop':
            continue
        if not any(Path(word).name.startswith('build-script-') for word in words if '=' not in word):
            continue
        assert Path(fields['CARGO_MANIFEST_DIR']).resolve() == package
        assert fields['CARGO_CFG_TARGET_OS'] == 'linux'
        path = Path(fields['OUT_DIR']).resolve()
        assert path.is_relative_to(target.resolve())
        found.append(path)
    assert len(found) == 1, 'Current registered desktop build-script OUT_DIR was not uniquely observed'
    return found[0]


def classify(transcript, mutation, values, baseline):
    manifest = json.loads(values[MANIFEST])
    old = json.loads(baseline[MANIFEST])
    assertion = re.search(r'build\.rs:([0-9]+):[0-9]+', transcript)
    line = int(assertion.group(1)) if assertion else None
    if mutation in ('source', 'png'):
        asset = MASTER if mutation == 'source' else ICON
        expected = old['source_sha256'] if mutation == 'source' else old['icons'][ICON]
        actual = digest(values[asset])
        valid = (manifest == old and expected != actual and line == 21
                 and 'Stale application icon.' in transcript
                 and re.search(r'left:\s*"' + expected + r'"', transcript)
                 and re.search(r'right:\s*"' + actual + r'"', transcript))
        if valid:
            return 'source SHA-256 mismatch' if mutation == 'source' else 'PNG SHA-256 mismatch'
    elif (line == 15 and 'assertion' in transcript
          and 'assets/branding/not-the-master.svg' in transcript and MASTER in transcript
          and manifest['source'] == 'assets/branding/not-the-master.svg'):
        return 'manifest source assertion mismatch'
    return 'unclassified build failure'


def exercise(probe):
    mutation = probe.inputs['mutation']
    assert (probe.variant, mutation) in {('source-change', 'source'), ('png-change', 'png'), ('manifest-change', 'manifest')}
    final_pixels = bytes(probe.inputs['final_pixel']) * 16384
    source = probe.source.resolve()
    required = ['lurker/Cargo.toml', 'lurker/crates/lurker-desktop/Cargo.toml',
                'lurker/crates/lurker-desktop/build.rs', 'lurker/crates/lurker-desktop/ui/app-window.slint',
                'rust-toolchain.toml', MASTER, ICON, MANIFEST]
    missing = [name for name in required if not (source / name).is_file()]
    if missing:
        return probe.blocked('baseline-build', 'Complete authorized source copy missing: ' + ', '.join(missing))
    if sys.platform != 'linux' or os.geteuid() == 0:
        return probe.blocked('baseline-build', 'Requires an unprivileged native Linux worker')
    search_path = os.environ.get('PATH', '')
    cargo = shutil.which('cargo', path=search_path)
    rustc = shutil.which('rustc', path=search_path)
    registry_home = os.environ.get('CARGO_HOME')
    if not cargo or not rustc:
        return probe.blocked('baseline-build', 'Configured native Rust and Cargo executables are unavailable')
    if not registry_home or not (Path(registry_home) / 'registry').is_dir():
        return probe.blocked('baseline-build', 'Provision CARGO_HOME with authorized offline registry dependencies for copying into disposable state')
    if Path(cargo).resolve().name == 'rustup' and not os.environ.get('RUSTUP_HOME'):
        return probe.blocked('baseline-build', 'Provision explicit read-only RUSTUP_HOME for the configured toolchain')

    evidence = probe.tmp / 'incremental-evidence'
    evidence.mkdir()
    owned = probe.tmp / 'incremental-owned'
    owned.mkdir()
    repository = owned / 'repository'
    target = owned / 'target'
    children = []
    try:
        copy_repository(source, repository)
        home = owned / 'home'
        cargo_home = owned / 'cargo-home'
        scratch = owned / 'scratch'
        for directory in (home, cargo_home, scratch, target):
            directory.mkdir()
        shutil.copytree(Path(registry_home) / 'registry', cargo_home / 'registry', symlinks=False)
        env = {'PATH': search_path, 'HOME': str(home), 'CARGO_HOME': str(cargo_home),
               'TMPDIR': str(scratch), 'LC_ALL': 'C', 'CARGO_NET_OFFLINE': 'true',
               'CARGO_TERM_COLOR': 'never', 'RUSTUP_AUTO_INSTALL': '0'}
        if os.environ.get('RUSTUP_HOME'):
            env['RUSTUP_HOME'] = os.environ['RUSTUP_HOME']

        def run(args, label, timeout):
            log = evidence / (label + '.txt')
            with log.open('wb') as stream:
                child = subprocess.Popen(args, cwd=repository, env=env, stdin=subprocess.DEVNULL,
                                         stdout=stream, stderr=subprocess.STDOUT, start_new_session=True)
                children.append(child)
                try:
                    status = child.wait(timeout=timeout)
                finally:
                    release(child)
            transcript = log.read_text(errors='replace')
            probe.capture(label, 'exit_status', status)
            probe.capture(label, 'children_released', True)
            return status, transcript, time.time_ns()

        native_status, native, _ = run([rustc, '-vV'], 'native-toolchain', 60)
        if native_status != 0 or 'host: x86_64-unknown-linux-' not in native:
            return probe.blocked('baseline-build', 'Configured native Linux x86_64 toolchain is unavailable; see native-toolchain.txt')

        original = snapshot(repository)
        png_a = encode_png([24, 64, 96, 128])
        png_b = encode_png([168, 40, 16, 64])
        assert decode_fixture(png_a) == A and decode_fixture(png_b) == B
        replacement = owned / 'replacement.dat'
        replacement.write_bytes(png_b)
        (repository / ICON).write_bytes(png_a)
        metadata = replace_field(original[MANIFEST], 'source', MASTER)
        metadata = replace_field(metadata, 'source_sha256', digest(original[MASTER]))
        metadata = replace_field(metadata, ICON, digest(png_a))
        (repository / MANIFEST).write_bytes(metadata)
        baseline = snapshot(repository)
        assert baseline[MASTER] == original[MASTER] and consistent(baseline, A)
        probe.capture('baseline', 'fixture_inventory', inventory(baseline))
        command = [cargo, 'build', '--offline', '--manifest-path', 'lurker/Cargo.toml',
                   '-p', 'lurker-desktop', '--target-dir', str(target), '-vv']
        probe.capture('baseline', 'command', command)
        status, transcript, baseline_end = run(command, 'baseline', 1800)
        probe.check('baseline-build', status == 0)
        out_dir = output_directory(transcript, repository, target)
        probe.capture('baseline', 'icon_out_dir', str(out_dir))
        pixels = (out_dir / 'window-icon.rgba').read_bytes()
        probe.capture('baseline-read', 'rgba_bytes', len(pixels))
        probe.check('baseline-rgba', len(pixels) == 65536 and pixels == A)

        designated = {'source': MASTER, 'png': ICON, 'manifest': MANIFEST}[mutation]
        edited = (baseline[MASTER] + COMMENT if mutation == 'source' else
                  replacement.read_bytes() if mutation == 'png' else
                  replace_field(baseline[MANIFEST], 'source', 'assets/branding/not-the-master.svg'))
        stamp = write_later(repository / designated, edited, baseline_end)
        stale = snapshot(repository)
        changed = [name for name in baseline if stale[name] != baseline[name]]
        old_manifest = json.loads(baseline[MANIFEST])
        stale_manifest = json.loads(stale[MANIFEST])
        if mutation == 'manifest':
            intended = copy.deepcopy(old_manifest)
            intended['source'] = 'assets/branding/not-the-master.svg'
            invalidity = stale_manifest == intended and stale[MANIFEST] == edited
        elif mutation == 'source':
            invalidity = (stale[MASTER] == baseline[MASTER] + COMMENT and stale_manifest == old_manifest
                          and digest(stale[MASTER]) != stale_manifest['source_sha256']
                          and digest(stale[ICON]) == stale_manifest['icons'][ICON]
                          and decode_fixture(stale[ICON]) == A)
        else:
            invalidity = (stale[ICON] == replacement.read_bytes() and decode_fixture(stale[ICON]) == B
                          and stale_manifest == old_manifest
                          and digest(stale[ICON]) != stale_manifest['icons'][ICON]
                          and digest(stale[MASTER]) == stale_manifest['source_sha256'])
        probe.capture('invalidate-one-file', 'inventory', inventory(stale))
        probe.capture('invalidate-one-file', 'timestamps', {'edited_mtime_ns': stamp, 'baseline_completed_ns': baseline_end})
        probe.check('mutation-isolated', changed == [designated] and stamp > baseline_end and bool(invalidity))

        status, transcript, stale_end = run(command, 'rebuild-stale', 1800)
        probe.check('stale-refused', status != 0)
        reason = classify(transcript, mutation, stale, baseline)
        probe.check('stale-reason', reason)

        if mutation == 'source':
            repaired_metadata = replace_field(stale[MANIFEST], 'source_sha256', digest(stale[MASTER]))
        elif mutation == 'png':
            repaired_metadata = replace_field(stale[MANIFEST], ICON, digest(stale[ICON]))
        else:
            repaired_metadata = replace_field(stale[MANIFEST], 'source', MASTER)
        repair_stamp = write_later(repository / MANIFEST, repaired_metadata, stale_end)
        repaired = snapshot(repository)
        expected_metadata = copy.deepcopy(stale_manifest)
        if mutation == 'source':
            expected_metadata['source_sha256'] = digest(stale[MASTER])
        elif mutation == 'png':
            expected_metadata['icons'][ICON] = digest(stale[ICON])
        else:
            expected_metadata['source'] = MASTER
        preserved = (repaired[MASTER] == stale[MASTER] and repaired[ICON] == stale[ICON]
                     and json.loads(repaired[MANIFEST]) == expected_metadata)
        if mutation == 'manifest':
            preserved = preserved and repaired == baseline
        probe.capture('repair-metadata', 'inventory', inventory(repaired))
        probe.check('repair-preserves-edit', preserved and repair_stamp > stale_end and consistent(repaired, final_pixels))

        status, transcript, _ = run(command, 'rebuild-corrected', 1800)
        probe.check('corrected-build', status == 0)
        corrected_out_dir = output_directory(transcript, repository, target)
        probe.capture('rebuild-corrected', 'corrected_icon_out_dir', str(corrected_out_dir))
        final = (corrected_out_dir / 'window-icon.rgba').read_bytes()
        retained = snapshot(repository)
        decoded = decode_fixture(retained[ICON])
        probe.capture('read-corrected', 'comparison', {
            'bytes': len(final), 'equals_baseline_a': final == A,
            'equals_replacement_b': final == B, 'png_matches_output': decoded == final})
        probe.check('corrected-rgba', len(final) == 65536 and final == final_pixels
                    and decoded == final_pixels and retained == repaired
                    and (mutation != 'png' or final != A))
    finally:
        # Release is required before deletion; cleanup failures remain failures.
        try:
            for child in children:
                release(child)
            probe.capture('cleanup-owned', 'children_released', True)
        finally:
            if all(child.poll() is not None and not group_exists(child.pid) for child in children):
                shutil.rmtree(owned)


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
