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
        for e in fs::read_dir(path)? { remove_owned(&e?.path())?; }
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
fn prepare(root: &Path) -> io::Result<(PathBuf, PathBuf, String)> {
    mkdir(root, 0o700)?;
    let home = root.join("home");
    mkdir(&home, 0o700)?;
    mkdir(&home.join(".config"), 0o755)?;
    mkdir(&home.join(".config/lurker"), 0o700)?;
    let sentinel = home.join(".config/lurker/sentinel");
    fs::write(&sentinel, b"existing-preferences-v1")?;
    fs::set_permissions(&sentinel, fs::Permissions::from_mode(0o600))?;
    let mut expected_names: Vec<PathBuf> = ["", "home", "home/.config", "home/.config/lurker", "home/.config/lurker/sentinel"].into_iter().map(PathBuf::from).collect();
    expected_names.sort();
    let mut names = Vec::new();
    enumerate(root, Path::new(""), &mut names)?;
    names.sort();
    if names != expected_names { return Err(io::Error::other("fixture names mismatch")); }
    for (name, mode, directory) in [("", 0o700, true), ("home", 0o700, true), ("home/.config", 0o755, true), ("home/.config/lurker", 0o700, true), ("home/.config/lurker/sentinel", 0o600, false)] {
        let m = fs::symlink_metadata(root.join(name))?;
        if m.uid() != lurker_core::effective_uid() || m.file_type().is_symlink() || m.mode() & 0o7777 != mode || (directory && !m.is_dir()) || (!directory && !m.is_file()) {
            return Err(io::Error::other("fixture ownership, type or mode mismatch"));
        }
    }
    if fs::read(sentinel)? != b"existing-preferences-v1" { return Err(io::Error::other("sentinel mismatch")); }
    let expected = home.canonicalize()?.join(".config/lurker");
    let baseline = snapshot(root)?;
    Ok((home, expected, baseline))
}
fn result_value(result: &io::Result<PathBuf>) -> String {
    match result {
        Ok(path) => Probe::string(path.to_str().expect("synthetic path must be UTF-8")),
        Err(e) => format!("{{\"error_kind\":{},\"message\":{}}}", Probe::string(&format!("{:?}", e.kind())), Probe::string(&e.to_string())),
    }
}
fn exercise(probe: &Probe) {
    assert_eq!(probe.variant, "existing-private");
    if lurker_core::effective_uid() == 0 {
        probe.blocked("existing-lookup-result", "Requires an unprivileged Unix account");
        return;
    }
    let parent = match probe.tmp.canonicalize() {
        Ok(p) => p,
        Err(e) => { probe.blocked("existing-lookup-result", &format!("Cannot resolve disposable root: {e}")); return; }
    };
    let root = parent.join("preference-fixture");
    if fs::symlink_metadata(&root).is_ok() {
        probe.blocked("existing-lookup-result", "Disposable fixture name is already occupied");
        return;
    }
    let _cleanup = Cleanup(root.clone());
    let (home, expected, baseline) = match prepare(&root) {
        Ok(v) => v,
        Err(e) => { probe.blocked("existing-lookup-result", &format!("Specified filesystem fixture unavailable: {e}")); return; }
    };
    let expected_json = Probe::string(expected.to_str().unwrap());
    probe.capture("baseline", "expected_path", &expected_json);
    probe.capture("baseline", "snapshot", &baseline);
    let lookup = lurker_core::preferences_directory(&home, false);
    let lookup_snapshot = after(&root);
    let lookup_json = result_value(&lookup);
    probe.capture("lookup-existing", "result", &Probe::string(&format!("{lookup:?}")));
    probe.capture("lookup-existing", "snapshot", &lookup_snapshot);
    probe.check("existing-lookup-result", &lookup_json, lookup_json == expected_json);
    probe.check("existing-lookup-preserved", &lookup_snapshot, lookup_snapshot == baseline);
    let create = lurker_core::preferences_directory(&home, true);
    let create_snapshot = after(&root);
    let create_json = result_value(&create);
    probe.capture("create-existing", "result", &Probe::string(&format!("{create:?}")));
    probe.capture("create-existing", "snapshot", &create_snapshot);
    probe.check("existing-create-result", &create_json, create_json == expected_json);
    probe.check("existing-create-preserved", &create_snapshot, create_snapshot == baseline);
}


#[test]
fn variant_df36177f2f73() {
    let probe = Probe::new("variant_df36177f2f73", "existing-private", &[], &[("existing-create-preserved", "create-existing", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot")), ("existing-create-result", "create-existing", "{\"$output\":\"baseline.expected_path\"}", Some("baseline.expected_path")), ("existing-lookup-preserved", "lookup-existing", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot")), ("existing-lookup-result", "lookup-existing", "{\"$output\":\"baseline.expected_path\"}", Some("baseline.expected_path"))]);
    exercise(&probe);
}
