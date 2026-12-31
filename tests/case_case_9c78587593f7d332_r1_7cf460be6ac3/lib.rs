#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use std::{fs, io, path::{Path, PathBuf}};
use std::os::unix::{fs::{MetadataExt, PermissionsExt, DirBuilderExt}, ffi::OsStrExt};

fn remove_owned(path: &Path) -> io::Result<()> {
    let m = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if m.is_dir() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        for entry in fs::read_dir(path)? { remove_owned(&entry?.path())?; }
        fs::remove_dir(path)
    } else { fs::remove_file(path) }
}
struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Err(e) = remove_owned(&self.0) { panic!("fixture cleanup failed: {e}"); }
    }
}
fn mkdir(path: &Path, mode: u32) -> io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}
fn write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}
fn enumerate(root: &Path, relative: &Path, names: &mut Vec<PathBuf>) -> io::Result<()> {
    let path = root.join(relative);
    let m = fs::symlink_metadata(&path)?;
    names.push(relative.to_path_buf());
    if m.is_dir() {
        for entry in fs::read_dir(path)? { enumerate(root, &relative.join(entry?.file_name()), names)?; }
    }
    Ok(())
}
fn numbers(bytes: &[u8]) -> String {
    format!("[{}]", bytes.iter().map(u8::to_string).collect::<Vec<_>>().join(","))
}
fn snapshot(root: &Path) -> io::Result<String> {
    let mut names = Vec::new();
    enumerate(root, Path::new(""), &mut names)?;
    names.sort();
    let mut objects = Vec::new();
    for relative in names {
        let path = root.join(&relative);
        let m = fs::symlink_metadata(&path)?;
        let bytes = if m.is_file() { numbers(&fs::read(&path)?) } else { "null".into() };
        let link = if m.file_type().is_symlink() { numbers(fs::read_link(&path)?.as_os_str().as_bytes()) } else { "null".into() };
        let mtime = if m.is_file() { format!("[{},{}]", m.mtime(), m.mtime_nsec()) } else { "null".into() };
        objects.push(format!("{{\"name\":{},\"type\":{},\"dev\":{},\"ino\":{},\"mode\":{},\"uid\":{},\"gid\":{},\"bytes\":{},\"link\":{},\"mtime\":{}}}",
            numbers(relative.as_os_str().as_bytes()), m.mode() & 0o170000, m.dev(), m.ino(), m.mode() & 0o7777, m.uid(), m.gid(), bytes, link, mtime));
    }
    Ok(format!("[{}]", objects.join(",")))
}
fn after(root: &Path) -> String {
    match snapshot(root) {
        Ok(s) => s,
        Err(e) => format!("{{\"inspection_error\":{}}}", Probe::string(&e.to_string())),
    }
}
fn prepare(root: &Path, leaf_absent: bool) -> io::Result<(PathBuf, String)> {
    mkdir(root, 0o700)?;
    let home = root.join("home");
    mkdir(&home, 0o700)?;
    write_file(&home.join("sentinel"), b"read-only-home-v1")?;
    let mut expected = vec![("", true, 0o700, &b""[..]), ("home", true, 0o700, &b""[..]), ("home/sentinel", false, 0o600, &b"read-only-home-v1"[..])];
    if leaf_absent {
        mkdir(&home.join(".config"), 0o755)?;
        write_file(&home.join(".config/sentinel"), b"read-only-config-v1")?;
        expected.push(("home/.config", true, 0o755, &b""[..]));
        expected.push(("home/.config/sentinel", false, 0o600, &b"read-only-config-v1"[..]));
    }
    let absent = if leaf_absent { home.join(".config/lurker") } else { home.join(".config") };
    match fs::symlink_metadata(absent) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        _ => return Err(io::Error::other("designated component is not absent")),
    }
    let mut names = Vec::new();
    enumerate(root, Path::new(""), &mut names)?;
    names.sort();
    let mut expected_names = expected.iter().map(|e| PathBuf::from(e.0)).collect::<Vec<_>>();
    expected_names.sort();
    if names != expected_names { return Err(io::Error::other("fixture names mismatch")); }
    for (name, directory, mode, bytes) in expected {
        let p = root.join(name);
        let m = fs::symlink_metadata(&p)?;
        if m.uid() != lurker_core::effective_uid() || m.file_type().is_symlink() || m.mode() & 0o7777 != mode || (directory && !m.is_dir()) || (!directory && !m.is_file()) {
            return Err(io::Error::other("fixture ownership, type or mode mismatch"));
        }
        if !directory && fs::read(p)? != bytes { return Err(io::Error::other("fixture bytes mismatch")); }
    }
    Ok((home, snapshot(root)?))
}
fn exercise(probe: &Probe) {
    if lurker_core::effective_uid() == 0 {
        probe.blocked("missing-result", "Requires an unprivileged Unix account");
        return;
    }
    let leaf_absent = match probe.input("missing_component") {
        "\".config\"" => false,
        "\".config/lurker\"" => true,
        _ => panic!("unknown missing component"),
    };
    let parent = match probe.tmp.canonicalize() {
        Ok(p) => p,
        Err(e) => { probe.blocked("missing-result", &format!("Cannot resolve disposable root: {e}")); return; }
    };
    let root = parent.join("preference-fixture");
    if fs::symlink_metadata(&root).is_ok() {
        probe.blocked("missing-result", "Disposable fixture name is already occupied");
        return;
    }
    let _cleanup = Cleanup(root.clone());
    let (home, baseline) = match prepare(&root, leaf_absent) {
        Ok(v) => v,
        Err(e) => { probe.blocked("missing-result", &format!("Specified filesystem fixture unavailable: {e}")); return; }
    };
    probe.capture("baseline", "snapshot", &baseline);
    let result = lurker_core::preferences_directory(&home, false);
    let post = after(&root);
    let actual = match &result {
        Err(e) => Probe::string(&format!("{:?}", e.kind())),
        Ok(path) => format!("{{\"ok\":{}}}", Probe::string(path.to_str().expect("synthetic path must be UTF-8"))),
    };
    probe.capture("lookup-missing", "result", &Probe::string(&format!("{result:?}")));
    probe.capture("lookup-missing", "snapshot", &post);
    probe.check("missing-result", &actual, actual == Probe::string("NotFound"));
    probe.check("missing-tree-preserved", &post, post == baseline);
}


#[test]
fn variant_7ab6ff8481db() {
    let probe = Probe::new("variant_7ab6ff8481db", "config-absent", &[("missing_component", "\".config\"")], &[("missing-result", "lookup-missing", "\"NotFound\"", None), ("missing-tree-preserved", "lookup-missing", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot"))]);
    exercise(&probe);
}

#[test]
fn variant_3ba68c0b33a2() {
    let probe = Probe::new("variant_3ba68c0b33a2", "leaf-absent", &[("missing_component", "\".config/lurker\"")], &[("missing-result", "lookup-missing", "\"NotFound\"", None), ("missing-tree-preserved", "lookup-missing", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot"))]);
    exercise(&probe);
}
