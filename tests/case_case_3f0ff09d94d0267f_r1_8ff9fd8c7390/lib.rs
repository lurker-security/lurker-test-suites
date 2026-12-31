#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{ColorMode, Output};
use serde_json::{Value, json};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn pipe(fds: *mut i32) -> i32;
    fn fork() -> i32;
    fn dup2(old: i32, new: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn poll(fds: *mut PollFd, count: usize, timeout: i32) -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(status: i32) -> !;
}

struct OwnedChild(i32);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.0 > 0 {
            unsafe {
                kill(self.0, 9);
                let mut status = 0;
                loop {
                    let result = waitpid(self.0, &mut status, 0);
                    if result == self.0 { break; }
                    if result < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
            }
        }
    }
}

fn owned_pipe() -> io::Result<(File, File)> {
    let mut fds = [-1, -1];
    if unsafe { pipe(fds.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) })
}

fn consume_calls(mut control: UnixStream, formatted: &Value, raw: &Value) -> io::Result<()> {
    let output = Output::new(ColorMode::Never);
    for calls in [formatted, raw] {
        for call in calls.as_array().expect("call array") {
            let mut command = [0];
            control.read_exact(&mut command)?;
            if command != [b'G'] {
                return Err(io::Error::other("invalid harness command"));
            }
            let value = call["value"].as_str().expect("string argument");
            match call["method"].as_str().expect("method") {
                "msg" => output.msg(value),
                "msg2" => output.msg2(value),
                "success" => output.success(value),
                "warn" => output.warn(value),
                "error" => output.error(value),
                "raw_stdout" => output.raw_stdout(value),
                "raw_stderr" => output.raw_stderr(value),
                _ => return Err(io::Error::other("unassigned method")),
            }
            // Establish a producer-side drain barrier before acknowledging the call.
            // Coordination never uses either stream under test.
            io::stdout().flush()?;
            io::stderr().flush()?;
            control.write_all(b'A')?;
        }
    }
    let mut release = [0];
    control.read_exact(&mut release)?;
    if release != [b'R'] { return Err(io::Error::other("missing release")); }
    drop(output);
    Ok(())
}

fn drain_pair(out: &mut File, err: &mut File, out_fd: RawFd, err_fd: RawFd) -> io::Result<(String, String)> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut streams = [Vec::new(), Vec::new()];
    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "stream drain deadline"));
        }
        let mut fds = [
            PollFd { fd: out_fd, events: 1, revents: 0 },
            PollFd { fd: err_fd, events: 1, revents: 0 },
        ];
        let ready = unsafe { poll(fds.as_mut_ptr(), 2, 0) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted { continue; }
            return Err(error);
        }
        if ready == 0 { break; }
        for index in 0..2 {
            if fds[index].revents & 1 != 0 {
                let mut buffer = [0u8; 4096];
                let count = if index == 0 { out.read(&mut buffer)? } else { err.read(&mut buffer)? };
                if count == 0 { return Err(io::Error::other("consumer stream closed before release")); }
                streams[index].extend_from_slice(&buffer[..count]);
            } else if fds[index].revents != 0 {
                return Err(io::Error::other("unexpected pipe event before release"));
            }
        }
    }
    let [stdout, stderr] = streams;
    Ok((
        String::from_utf8(stdout).map_err(|_| io::Error::other("stdout is not UTF-8"))?,
        String::from_utf8(stderr).map_err(|_| io::Error::other("stderr is not UTF-8"))?,
    ))
}

fn observe_group(control: &mut UnixStream, out: &mut File, err: &mut File, count: usize) -> io::Result<(Vec<String>, Vec<String>)> {
    use std::os::fd::AsRawFd;
    let out_fd = out.as_raw_fd();
    let err_fd = err.as_raw_fd();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    for _ in 0..count {
        control.write_all(b"G")?;
        let mut ack = [0];
        control.read_exact(&mut ack)?;
        if ack != [b'A'] { return Err(io::Error::other("missing completed-call acknowledgement")); }
        let (out_delta, err_delta) = drain_pair(out, err, out_fd, err_fd)?;
        stdout.push(out_delta);
        stderr.push(err_delta);
    }
    Ok((stdout, stderr))
}

fn exercise(probe: &Probe) {
    use std::os::fd::AsRawFd;
    assert_eq!(probe.variant, "terminal-records");
    let formatted: Value = serde_json::from_str(probe.input("formatted")).expect("formatted inputs");
    let raw: Value = serde_json::from_str(probe.input("raw")).expect("raw inputs");
    assert_eq!(formatted.as_array().expect("formatted array").len(), 5);
    assert_eq!(raw.as_array().expect("raw array").len(), 4);

    let (mut out_read, out_write) = owned_pipe().expect("create stdout pipe");
    let (mut err_read, err_write) = owned_pipe().expect("create stderr pipe");
    let (mut parent_control, child_control) = UnixStream::pair().expect("private control channel");
    parent_control.set_read_timeout(Some(Duration::from_secs(5))).expect("control read timeout");
    parent_control.set_write_timeout(Some(Duration::from_secs(5))).expect("control write timeout");
    child_control.set_read_timeout(Some(Duration::from_secs(5))).expect("child read timeout");
    child_control.set_write_timeout(Some(Duration::from_secs(5))).expect("child write timeout");

    let pid = unsafe { fork() };
    assert!(pid >= 0, "could not start isolated consumer");
    if pid == 0 {
        drop(parent_control);
        drop(out_read);
        drop(err_read);
        if unsafe { dup2(out_write.as_raw_fd(), 1) } < 0 || unsafe { dup2(err_write.as_raw_fd(), 2) } < 0 {
            unsafe { _exit(90) }
        }
        // The duplicated descriptors own the child stream endpoints.
        unsafe {
            close(out_write.as_raw_fd());
            close(err_write.as_raw_fd());
        }
        let result = consume_calls(child_control, &formatted, &raw);
        unsafe { _exit(if result.is_ok() { 0 } else { 91 }) }
    }
    let mut child = OwnedChild(pid);
    drop(child_control);
    drop(out_write);
    drop(err_write);

    let (stdout, stderr) = observe_group(&mut parent_control, &mut out_read, &mut err_read, 5)
        .expect("formatted call capture");
    let actual = json!(stdout);
    let expected = json!(["==> message-A\n", "  -> detail-B\n", "==> success-C\n", "", ""]);
    probe.check("formatted-stdout", &actual.to_string(), actual == expected);
    let actual = json!(stderr);
    let expected = json!(["", "", "", "warning: warning-D\n", "error: error-E\n"]);
    probe.check("formatted-stderr", &actual.to_string(), actual == expected);

    let (stdout, stderr) = observe_group(&mut parent_control, &mut out_read, &mut err_read, 4)
        .expect("raw call capture");
    let actual = json!(stdout);
    let expected = json!(["", "raw-out\nsegment", "", ""]);
    probe.check("raw-stdout", &actual.to_string(), actual == expected);
    let actual = json!(stderr);
    let expected = json!(["", "", "", "raw-err\nsegment"]);
    probe.check("raw-stderr", &actual.to_string(), actual == expected);

    parent_control.write_all(b"R").expect("release consumer");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut status = 0;
        let result = unsafe { waitpid(pid, &mut status, 1) };
        if result == pid {
            child.0 = 0;
            assert_eq!(status, 0, "consumer did not exit successfully");
            break;
        }
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                panic!("reap consumer: {error}");
            }
        }
        assert!(Instant::now() < deadline, "consumer release timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
}


#[test]
fn variant_55e1c9325849() {
    let probe = Probe::new("variant_55e1c9325849", "terminal-records", &[("formatted", "[{\"method\":\"msg\",\"value\":\"message-A\"},{\"method\":\"msg2\",\"value\":\"detail-B\"},{\"method\":\"success\",\"value\":\"success-C\"},{\"method\":\"warn\",\"value\":\"warning-D\"},{\"method\":\"error\",\"value\":\"error-E\"}]"), ("raw", "[{\"method\":\"raw_stdout\",\"value\":\"\"},{\"method\":\"raw_stdout\",\"value\":\"raw-out\\nsegment\"},{\"method\":\"raw_stderr\",\"value\":\"\"},{\"method\":\"raw_stderr\",\"value\":\"raw-err\\nsegment\"}]")], &[("formatted-stderr", "emit-formatted", "[\"\",\"\",\"\",\"warning: warning-D\\n\",\"error: error-E\\n\"]", None), ("formatted-stdout", "emit-formatted", "[\"==> message-A\\n\",\"  -> detail-B\\n\",\"==> success-C\\n\",\"\",\"\"]", None), ("raw-stderr", "emit-raw", "[\"\",\"\",\"\",\"raw-err\\nsegment\"]", None), ("raw-stdout", "emit-raw", "[\"\",\"raw-out\\nsegment\",\"\",\"\"]", None)]);
    exercise(&probe);
}
