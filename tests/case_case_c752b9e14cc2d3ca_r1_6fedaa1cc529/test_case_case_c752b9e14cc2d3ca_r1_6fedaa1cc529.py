import contextlib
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
    Box::into_raw(Box::new(Output::new(match mode {
        0 => ColorMode::Auto, 1 => ColorMode::Always, 2 => ColorMode::Never,
        _ => panic!("invalid consumer mode"),
    })))
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn emit(p: *mut Output, message: *const c_char, warning: *const c_char) {
    let output = unsafe { &*p };
    output.msg(unsafe { CStr::from_ptr(message) }.to_str().unwrap());
    output.warn(unsafe { CStr::from_ptr(warning) }.to_str().unwrap());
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
lib.emit.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
lib.emit.restype = None
lib.destroy_output.argtypes = [ctypes.c_void_p]
lib.destroy_output.restype = None
output = lib.create_output(int(sys.argv[3]))
try:
    control.sendall(b'C')
    line = reader.readline()
    if line:
        message, warning = json.loads(line)
        lib.emit(output, message.encode('utf-8'), warning.encode('utf-8'))
        control.sendall(b'A')
        assert reader.readline() == b'null\n'
finally:
    lib.destroy_output(output)
    reader.close()
    control.close()
'''

class Consumer:
    def __init__(self, child, control, reads):
        self.child, self.control, self.reads = child, control, reads
        self.total = [bytearray(), bytearray()]

    def ack(self, expected):
        actual = self.control.recv(1)
        assert actual == expected, ('consumer completion', actual, self.child.poll())

    def drain(self):
        deadline = time.monotonic() + 5
        for index, fd in enumerate(self.reads):
            while True:
                assert time.monotonic() < deadline, 'capture did not drain'
                try:
                    data = os.read(fd, 65536)
                except BlockingIOError:
                    break
                except OSError as error:
                    if error.errno == errno.EIO and self.child.poll() is not None:
                        break
                    raise
                if not data:
                    break
                self.total[index].extend(data)

    def emit(self, message, warning):
        self.control.sendall(json.dumps([message, warning]).encode() + b'\n')
        self.ack(b'A')
        self.drain()
        return self.complete()

    def complete(self):
        return [bytes(data).decode('utf-8') for data in self.total]

@contextlib.contextmanager
def consumer(probe, mode, stdout_tty, stderr_tty):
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
            probe.capture('construct', 'descriptors', {'stdout_tty': os.isatty(writes[0]), 'stderr_tty': os.isatty(writes[1]), 'color_mode': probe.inputs['color_mode']})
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
        return probe.blocked('stdout-record', 'An offline Rust compiler/Cargo installation is required to build the external public-API consumer.')
    mode = {'Auto': 0, 'Always': 1, 'Never': 2}[probe.inputs['color_mode']]
    with consumer(probe, mode, probe.inputs['stdout_tty'], probe.inputs['stderr_tty']) as session:
        stdout, stderr = session.emit(probe.inputs['message'], probe.inputs['warning'])
        probe.capture('emit', 'completion', 'A')
        probe.check('stdout-record', stdout)
        probe.check('stderr-record', stderr)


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
