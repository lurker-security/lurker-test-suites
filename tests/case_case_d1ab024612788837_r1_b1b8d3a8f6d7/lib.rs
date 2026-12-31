#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::preferences_directory;
use std::{fs, io::{self, Read, Write}, os::unix::{ffi::OsStrExt, fs::{DirBuilderExt, MetadataExt, PermissionsExt}, net::UnixStream}, panic::{catch_unwind, AssertUnwindSafe, resume_unwind}, path::{Path, PathBuf}, time::Duration};

unsafe extern "C" {
    fn geteuid() -> u32;
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
    fn _exit(code: i32) -> !;
}

fn byte_array(bytes: &[u8]) -> String {
    format!("[{}]", bytes.iter().map(u8::to_string).collect::<Vec<_>>().join(","))
}

fn snapshot(root: &Path) -> io::Result<String> {
    fn visit(root: &Path, path: &Path, rows: &mut Vec<String>) -> io::Result<()> {
        let m = fs::symlink_metadata(path)?;
        let kind = if m.file_type().is_symlink() { "symlink" } else if m.is_dir() { "directory" } else if m.is_file() { "file" } else { "other" };
        let name = if path == root { b".".to_vec() } else { path.strip_prefix(root).unwrap().as_os_str().as_bytes().to_vec() };
        let bytes = if m.is_file() { byte_array(&fs::read(path)?) } else { "null".into() };
        let link = if m.file_type().is_symlink() { byte_array(fs::read_link(path)?.as_os_str().as_bytes()) } else { "null".into() };
        rows.push(format!("{{\"name\":{},\"type\":{},\"dev\":{},\"ino\":{},\"mode\":{},\"uid\":{},\"gid\":{},\"bytes\":{},\"link\":{}}}", byte_array(&name), Probe::string(kind), m.dev(), m.ino(), m.mode() & 0o7777, m.uid(), m.gid(), bytes, link));
        if m.is_dir() {
            let mut children = fs::read_dir(path)?.map(|e| e.map(|e| e.path())).collect::<io::Result<Vec<_>>>()?;
            children.sort();
            for child in children { visit(root, &child, rows)?; }
        }
        Ok(())
    }
    let mut rows = Vec::new();
    visit(root, root, &mut rows)?;
    Ok(format!("[{}]", rows.join(",")))
}

fn private_dir(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

fn prepare(root: &Path, uid: u32) -> io::Result<()> {
    let home = root.join("home");
    let config = home.join(".config");
    let leaf = config.join("lurker");
    for path in [&home, &config, &leaf] { private_dir(path)?; }
    fs::write(leaf.join("sentinel"), b"preference-sentinel-v1")?;
    fs::write(root.join("sentinel"), b"root-sentinel-v1")?;
    for path in [root, home.as_path(), config.as_path(), leaf.as_path()] {
        let m = fs::symlink_metadata(path)?;
        if !m.is_dir() || m.uid() != uid || m.mode() & 0o7777 != 0o700 {
            return Err(io::Error::other("fixture requires effective-user-owned actual directories with mode 0700"));
        }
    }
    if fs::read(leaf.join("sentinel"))? != b"preference-sentinel-v1" || fs::read(root.join("sentinel"))? != b"root-sentinel-v1" {
        return Err(io::Error::other("fixture sentinel mismatch"));
    }
    Ok(())
}

fn send(stream: &mut UnixStream, text: &str) -> io::Result<()> {
    stream.write_all(&(text.len() as u64).to_be_bytes())?;
    stream.write_all(text.as_bytes())
}

fn receive(stream: &mut UnixStream) -> io::Result<String> {
    let mut length = [0u8; 8];
    stream.read_exact(&mut length)?;
    let length = u64::from_be_bytes(length);
    if length > 1024 * 1024 { return Err(io::Error::other("oversized child response")); }
    let mut bytes = vec![0; length as usize];
    stream.read_exact(&mut bytes)?;
    String::from_utf8(bytes).map_err(io::Error::other)
}

fn caller(mut stream: UnixStream, root: &Path) -> io::Result<()> {
    // Only this dedicated caller child changes working directory.
    std::env::set_current_dir(root)?;
    send(&mut stream, "ready")?;
    for create in [false, true] {
        let mut permission = [0];
        stream.read_exact(&mut permission)?;
        let result = preferences_directory(Path::new("home"), create);
        send(&mut stream, &format!("{}\n{:?}", result.is_ok(), result))?;
    }
    Ok(())
}

fn reap_owned(pid: i32) -> io::Result<()> {
    let mut status = 0;
    let observed = unsafe { waitpid(pid, &mut status, 1) };
    if observed == pid { return Ok(()); }
    if observed < 0 { return Err(io::Error::last_os_error()); }
    // An unreaped direct child cannot have its PID reused by an unrelated process.
    if unsafe { kill(pid, 9) } < 0 { return Err(io::Error::last_os_error()); }
    loop {
        let result = unsafe { waitpid(pid, &mut status, 0) };
        if result == pid { return Ok(()); }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted { return Err(error); }
    }
}

fn remove_owned(path: &Path) -> io::Result<()> {
    let m = fs::symlink_metadata(path)?;
    if m.is_dir() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        for entry in fs::read_dir(path)? { remove_owned(&entry?.path())?; }
        fs::remove_dir(path)
    } else {
        fs::remove_file(path)
    }
}

fn exercise(probe: &Probe) {
    assert_eq!(probe.variant, "relative-home");
    assert_eq!(probe.input("scenario"), "\"relative-home\"");
    let uid = unsafe { geteuid() };
    if uid == 0 {
        return probe.blocked("lookup-accepted", "Requires an unprivileged effective Unix user");
    }
    let root: PathBuf = probe.tmp.join("preferences-root");
    if !root.is_absolute() {
        return probe.blocked("lookup-accepted", "Disposable root must be absolute");
    }
    if let Err(error) = private_dir(&root) {
        return probe.blocked("lookup-accepted", &format!("Cannot allocate fresh private fixture: {error}"));
    }
    let mut owned_child = None;
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if let Err(error) = prepare(&root, uid) {
            probe.blocked("lookup-accepted", &format!("Fixture unavailable: {error}"));
            return;
        }
        let before = snapshot(&root).expect("complete baseline snapshot");
        probe.capture("baseline", "snapshot", &before);
        let (mut parent, child) = UnixStream::pair().expect("owned caller channel");
        parent.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        parent.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
        let pid = unsafe { fork() };
        if pid < 0 {
            probe.blocked("lookup-accepted", "Cannot create the required dedicated native caller process");
            return;
        }
        if pid == 0 {
            drop(parent);
            let code = if caller(child, &root).is_ok() { 0 } else { 1 };
            unsafe { _exit(code) }
        }
        owned_child = Some(pid);
        drop(child);
        assert_eq!(receive(&mut parent).expect("caller readiness"), "ready");
        for (step, accepted, preserved) in [
            ("lookup", "lookup-accepted", "lookup-preserved"),
            ("create", "create-accepted", "create-preserved"),
        ] {
            parent.write_all(&[1]).expect("permit exactly the next API call");
            let response = receive(&mut parent).expect("completed native API call");
            let (flag, full_result) = response.split_once('\n').expect("complete Result response");
            let ok = match flag { "true" => true, "false" => false, _ => panic!("invalid result flag") };
            let after = snapshot(&root).expect("complete immediate post-call snapshot");
            // Preserve observations before an assertion can interrupt the workflow.
            probe.capture(step, "result", &Probe::string(full_result));
            probe.capture(step, "snapshot", &after);
            probe.check(accepted, &ok.to_string(), !ok);
            probe.check(preserved, &after, after == before);
        }
    }));
    let release = owned_child.map(reap_owned).unwrap_or(Ok(()));
    let disposal = remove_owned(&root);
    assert!(release.is_ok(), "owned caller release failed: {release:?}");
    assert!(disposal.is_ok(), "owned fixture cleanup failed: {disposal:?}");
    if let Err(error) = outcome { resume_unwind(error); }
}


#[test]
fn variant_4afd2831c602() {
    let probe = Probe::new("variant_4afd2831c602", "relative-home", &[("scenario", "\"relative-home\"")], &[("create-accepted", "create", "false", None), ("create-preserved", "create", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot")), ("lookup-accepted", "lookup", "false", None), ("lookup-preserved", "lookup", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot"))]);
    exercise(&probe);
}
