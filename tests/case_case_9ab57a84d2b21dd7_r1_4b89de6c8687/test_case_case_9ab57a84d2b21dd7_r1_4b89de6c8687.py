import contextlib
import ctypes
import errno
import json
import os
import pathlib
import pty
import shutil
import socket
import subprocess
import sys
import tempfile
import termios
import time

RUST = r'''
use lurker_core::{Output, ColorMode};
use std::ffi::{c_char, CStr};
#[unsafe(no_mangle)]
pub extern "C" fn create_output(mode: i32) -> *mut Output {
    Box::into_raw(Box::new(match mode {
        -1 => Output::silent(),
        0 => Output::new(ColorMode::Auto),
        1 => Output::new(ColorMode::Always),
        2 => Output::new(ColorMode::Never),
        _ => panic!("invalid consumer mode"),
    }))
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn deliver(p: *mut Output, method: i32, value: *const c_char) {
    let output = unsafe { &*p };
    let text = if method == 10 { "" } else { unsafe { CStr::from_ptr(value) }.to_str().unwrap() };
    match method {
        0 => output.msg(text), 1 => output.msg2(text),
        2 => output.success(text), 3 => output.warn(text),
        4 => output.error(text), 5 => output.raw_stdout(text),
        6 => output.raw_stderr(text), 9 => output.progress(text),
        10 => output.finish_progress(), _ => panic!("invalid consumer method"),
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn destroy_output(p: *mut Output) {
    drop(unsafe { Box::from_raw(p) });
}
'''
CHILD = r'''
import ctypes, json, socket, sys
control = socket.socket(fileno=int(sys.argv[1]))
reader = control.makefile('rb')
lib = ctypes.CDLL(sys.argv[2])
lib.create_output.argtypes = [ctypes.c_int]
lib.create_output.restype = ctypes.c_void_p
lib.deliver.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p]
lib.deliver.restype = None
lib.destroy_output.argtypes = [ctypes.c_void_p]
lib.destroy_output.restype = None
output = lib.create_output(int(sys.argv[3]))
try:
    control.sendall(b'C')
    while True:
        line = reader.readline()
        if not line:
            break
        command = json.loads(line)
        if command is None:
            break
        method, value = command
        lib.deliver(output, method, value.encode('utf-8'))
        control.sendall(b'A')
finally:
    lib.destroy_output(output)
    reader.close()
    control.close()
'''
METHODS = {'msg': 0, 'msg2': 1, 'success': 2, 'warn': 3, 'error': 4, 'raw_stdout': 5, 'raw_stderr': 6, 'progress': 9, 'finish_progress': 10}

class Consumer:
    def __init__(self, child, control, reads):
        self.child, self.control, self.reads = child, control, reads
        self.total = [bytearray(), bytearray()]

    def ack(self, expected):
        actual = self.control.recv(1)
        assert actual == expected, ('consumer completion', actual, self.child.poll())

    def drain(self):
        deltas = []
        deadline = time.monotonic() + 5
        for index, fd in enumerate(self.reads):
            data = bytearray()
            while True:
                assert time.monotonic() < deadline, 'capture did not drain'
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    break
                except OSError as error:
                    if error.errno == errno.EIO and self.child.poll() is not None:
                        break
                    raise
                if not chunk:
                    break
                data.extend(chunk)
            self.total[index].extend(data)
            deltas.append(bytes(data).decode('utf-8'))
        return deltas

    def call(self, method, value=''):
        self.control.sendall(json.dumps([METHODS[method], value]).encode() + b'\n')
        self.ack(b'A')
        return self.drain()

    def complete(self):
        return [bytes(data).decode('utf-8') for data in self.total]

@contextlib.contextmanager
def consumer(probe, mode, stdout_tty=False, stderr_tty=False):
    with tempfile.TemporaryDirectory(dir=probe.tmp) as directory, contextlib.ExitStack() as stack:
        root = pathlib.Path(directory)
        (root / 'src').mkdir()
        dependency = str(probe.source / 'lurker/crates/lurker-core')
        manifest = '[package]\nname="output-consumer"\nversion="0.0.0"\nedition="2024"\n[lib]\ncrate-type=["cdylib"]\n[dependencies]\nlurker-core={path=' + json.dumps(dependency) + '}\n'
        (root / 'Cargo.toml').write_text(manifest)
        (root / 'src/lib.rs').write_text(RUST)
        build = subprocess.run([shutil.which('cargo'), 'build', '--offline', '--manifest-path', str(root / 'Cargo.toml'), '--target-dir', str(root / 'target')], cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
        assert build.returncode == 0, build.stderr.decode('utf-8', errors='replace')
        suffix = '.dylib' if sys.platform == 'darwin' else '.so'
        library = root / 'target/debug' / ('liboutput_consumer' + suffix)
        assert library.is_file(), 'consumer library was not built'
        reads, writes = [], []
        for terminal in (stdout_tty, stderr_tty):
            if terminal:
                read_fd, write_fd = pty.openpty()
                settings = termios.tcgetattr(write_fd)
                settings[1] &= ~termios.OPOST
                termios.tcsetattr(write_fd, termios.TCSANOW, settings)
            else:
                read_fd, write_fd = os.pipe()
            stack.callback(os.close, read_fd)
            stack.callback(os.close, write_fd)
            os.set_blocking(read_fd, False)
            reads.append(read_fd)
            writes.append(write_fd)
        control, peer = socket.socketpair()
        stack.callback(control.close)
        stack.callback(peer.close)
        control.settimeout(5)
        child = subprocess.Popen([sys.executable, '-c', CHILD, str(peer.fileno()), str(library), str(mode)], cwd=root, stdin=subprocess.DEVNULL, stdout=writes[0], stderr=writes[1], pass_fds=(peer.fileno(),))
        peer.close()
        session = Consumer(child, control, reads)
        try:
            session.ack(b'C')
            session.drain()
            yield session
            control.sendall(b'null\n')
            assert child.wait(timeout=5) == 0, 'consumer failed during release'
        finally:
            before = child.poll()
            try:
                session.drain()
                probe.capture('release', 'stdout', session.complete()[0])
                probe.capture('release', 'stderr', session.complete()[1])
                probe.capture('release', 'status-before-intervention', before)
            finally:
                try:
                    if child.poll() is None:
                        child.kill()
                finally:
                    status = child.wait(timeout=5)
                    probe.capture('release', 'reaped-status', status)

def exercise(probe):
    if shutil.which('cargo') is None:
        return probe.blocked('silent-stdout-deltas', 'An offline Rust compiler/Cargo installation is required to build the external public-API consumer.')
    with consumer(probe, -1) as session:
        observations = []
        for call in probe.inputs['calls']:
            stdout, stderr = session.call(call['method'], call.get('value', ''))
            observations.append({'method': call['method'], 'completion': 'A', 'stdout': stdout, 'stderr': stderr})
        probe.capture('emit-silent-sequence', 'completed-calls', observations)
        probe.check('silent-stdout-deltas', [item['stdout'] for item in observations])
        probe.check('silent-stderr-deltas', [item['stderr'] for item in observations])
        session.drain()
        stdout, stderr = session.complete()
        probe.check('silent-final-stdout', stdout)
        probe.check('silent-final-stderr', stderr)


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
