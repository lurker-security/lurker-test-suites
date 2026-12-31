#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use std::{fs, io, path::{Path, PathBuf}};
use std::os::unix::{fs::{MetadataExt, PermissionsExt, DirBuilderExt, symlink}, ffi::OsStrExt};

fn invalid(message: &str) -> io::Error { io::Error::other(message) }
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
fn enumerate(root: &Path, relative: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    let path = root.join(relative);
    let m = fs::symlink_metadata(&path)?;
    out.push(relative.to_path_buf());
    if m.is_dir() {
        for entry in fs::read_dir(path)? {
            enumerate(root, &relative.join(entry?.file_name()), out)?;
        }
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
        let link = if m.file_type().is_symlink() {
            numbers(fs::read_link(&path)?.as_os_str().as_bytes())
        } else { "null".into() };
        objects.push(format!("{{\"name\":{},\"type\":{},\"dev\":{},\"ino\":{},\"mode\":{},\"uid\":{},\"gid\":{},\"bytes\":{},\"link\":{}}}",
            numbers(relative.as_os_str().as_bytes()), m.mode() & 0o170000,
            m.dev(), m.ino(), m.mode() & 0o7777, m.uid(), m.gid(), bytes, link));
    }
    Ok(format!("[{}]", objects.join(",")))
}
fn observed_snapshot(root: &Path) -> String {
    match snapshot(root) {
        Ok(value) => value,
        Err(e) => format!("{{\"inspection_error\":{}}}", Probe::string(&e.to_string())),
    }
}
struct Object { name: PathBuf, kind: u8, mode: Option<u32>, data: Vec<u8> }
fn object(name: &str, kind: u8, mode: Option<u32>, data: &[u8]) -> Object {
    Object { name: name.into(), kind, mode, data: data.to_vec() }
}
fn prepare(root: &Path, scenario: &str) -> io::Result<PathBuf> {
    mkdir(root, 0o700)?;
    let home = root.join("home");
    mkdir(&home, 0o700)?;
    mkdir(&home.join(".config"), 0o700)?;
    mkdir(&home.join(".config/lurker"), 0o700)?;
    write_file(&root.join("root-sentinel"), b"root-sentinel-v1")?;
    write_file(&home.join(".config/lurker/sentinel"), b"preference-sentinel-v1")?;
    let mut expected = vec![
        object("", b'd', Some(0o700), b""),
        object("home", b'd', Some(0o700), b""),
        object("home/.config", b'd', Some(0o700), b""),
        object("home/.config/lurker", b'd', Some(0o700), b""),
        object("home/.config/lurker/sentinel", b'f', Some(0o600), b"preference-sentinel-v1"),
        object("root-sentinel", b'f', Some(0o600), b"root-sentinel-v1"),
    ];
    if scenario != "private-control" {
        let (component, mutation) = scenario.split_once('-').ok_or_else(|| invalid("unknown scenario"))?;
        let relative = match component {
            "home" => PathBuf::from("home"),
            "config" => PathBuf::from("home/.config"),
            "leaf" => PathBuf::from("home/.config/lurker"),
            _ => return Err(invalid("unsupported component")),
        };
        let path = root.join(&relative);
        match mutation {
            "file" => {
                remove_owned(&path)?;
                write_file(&path, b"component-sentinel-v1")?;
                expected.retain(|o| !o.name.starts_with(&relative));
                expected.push(Object { name: relative, kind: b'f', mode: Some(0o600), data: b"component-sentinel-v1".to_vec() });
            }
            "symlink" => {
                let target = root.join("relocated");
                fs::rename(&path, &target)?;
                symlink(&target, &path)?;
                for o in &mut expected {
                    if o.name.starts_with(&relative) {
                        o.name = Path::new("relocated").join(o.name.strip_prefix(&relative).unwrap());
                    }
                }
                expected.push(Object { name: relative, kind: b'l', mode: None, data: target.as_os_str().as_bytes().to_vec() });
            }
            "0755" | "0775" | "0777" | "0710" | "0701" => {
                let mode = u32::from_str_radix(mutation, 8).map_err(|_| invalid("bad mode"))?;
                fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
                expected.iter_mut().find(|o| o.name == relative).unwrap().mode = Some(mode);
            }
            _ => return Err(invalid("unsupported mutation")),
        }
    }
    let mut names = Vec::new();
    enumerate(root, Path::new(""), &mut names)?;
    names.sort();
    expected.sort_by(|a, b| a.name.cmp(&b.name));
    if names != expected.iter().map(|o| o.name.clone()).collect::<Vec<_>>() {
        return Err(invalid("fixture names differ from specified scenario"));
    }
    let uid = lurker_core::effective_uid();
    for o in expected {
        let p = root.join(&o.name);
        let m = fs::symlink_metadata(&p)?;
        let kind = if m.file_type().is_symlink() { b'l' } else if m.is_dir() { b'd' } else if m.is_file() { b'f' } else { b'?' };
        if kind != o.kind || m.uid() != uid || o.mode.is_some_and(|v| v != m.mode() & 0o7777) {
            return Err(invalid("fixture type, owner or mode mismatch"));
        }
        if o.kind == b'f' && fs::read(&p)? != o.data { return Err(invalid("fixture file content mismatch")); }
        if o.kind == b'l' && fs::read_link(&p)?.as_os_str().as_bytes() != o.data { return Err(invalid("fixture symlink mismatch")); }
    }
    Ok(home)
}
fn exercise(probe: &Probe) {
    if lurker_core::effective_uid() == 0 {
        probe.blocked("lookup-accepted", "Requires an unprivileged Unix account");
        return;
    }
    let scenario = match probe.input("scenario") {
        "\"private-control\"" => "private-control",
        "\"home-0755\"" => "home-0755", "\"config-0755\"" => "config-0755",
        "\"home-file\"" => "home-file", "\"home-symlink\"" => "home-symlink",
        "\"home-0775\"" => "home-0775", "\"home-0777\"" => "home-0777",
        "\"config-file\"" => "config-file", "\"config-symlink\"" => "config-symlink",
        "\"config-0775\"" => "config-0775", "\"config-0777\"" => "config-0777",
        "\"leaf-file\"" => "leaf-file", "\"leaf-symlink\"" => "leaf-symlink",
        "\"leaf-0710\"" => "leaf-0710", "\"leaf-0701\"" => "leaf-0701",
        _ => panic!("unimplemented scenario"),
    };
    let parent = match probe.tmp.canonicalize() {
        Ok(p) => p,
        Err(e) => { probe.blocked("lookup-accepted", &format!("Cannot resolve disposable root: {e}")); return; }
    };
    let root = parent.join("preference-fixture");
    if fs::symlink_metadata(&root).is_ok() {
        probe.blocked("lookup-accepted", "Disposable fixture name is already occupied");
        return;
    }
    let _cleanup = Cleanup(root.clone());
    let home = match prepare(&root, scenario) {
        Ok(p) => p,
        Err(e) => { probe.blocked("lookup-accepted", &format!("Specified filesystem fixture unavailable: {e}")); return; }
    };
    let baseline = match snapshot(&root) {
        Ok(s) => s,
        Err(e) => { probe.blocked("lookup-accepted", &format!("Cannot inspect prepared fixture: {e}")); return; }
    };
    probe.capture("baseline", "snapshot", &baseline);
    probe.capture("baseline", "home", &Probe::string(home.to_str().expect("synthetic path must be UTF-8")));
    let expected_ok = match scenario { "private-control" | "home-0755" | "config-0755" => true, _ => false };
    let expected_path = home.canonicalize().expect("prepared home").join(".config/lurker");
    probe.capture("baseline", "expected_path", &Probe::string(expected_path.to_str().unwrap()));
    let lookup = lurker_core::preferences_directory(&home, false);
    let lookup_snapshot = observed_snapshot(&root);
    probe.capture("lookup", "result", &Probe::string(&format!("{lookup:?}")));
    probe.capture("lookup", "snapshot", &lookup_snapshot);
    probe.check("lookup-accepted", &lookup.is_ok().to_string(), lookup.is_ok() == expected_ok);
    probe.check("lookup-preserved", &lookup_snapshot, lookup_snapshot == baseline);
    let create = lurker_core::preferences_directory(&home, true);
    let create_snapshot = observed_snapshot(&root);
    probe.capture("create", "result", &Probe::string(&format!("{create:?}")));
    probe.capture("create", "snapshot", &create_snapshot);
    probe.check("create-accepted", &create.is_ok().to_string(), create.is_ok() == expected_ok);
    probe.check("create-preserved", &create_snapshot, create_snapshot == baseline);
}


#[test]
fn variant_40205e03fa52() {
    let probe = Probe::new("variant_40205e03fa52", "config-0755", &[("scenario", "\"config-0755\"")], &[("create-accepted", "create", "true", None), ("create-preserved", "create", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot")), ("lookup-accepted", "lookup", "true", None), ("lookup-preserved", "lookup", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot"))]);
    exercise(&probe);
}

#[test]
fn variant_10fe78cf7d3a() {
    let probe = Probe::new("variant_10fe78cf7d3a", "config-0775", &[("scenario", "\"config-0775\"")], &[("create-accepted", "create", "false", None), ("create-preserved", "create", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot")), ("lookup-accepted", "lookup", "false", None), ("lookup-preserved", "lookup", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot"))]);
    exercise(&probe);
}

#[test]
fn variant_baa03e55bb11() {
    let probe = Probe::new("variant_baa03e55bb11", "config-0777", &[("scenario", "\"config-0777\"")], &[("create-accepted", "create", "false", None), ("create-preserved", "create", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot")), ("lookup-accepted", "lookup", "false", None), ("lookup-preserved", "lookup", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot"))]);
    exercise(&probe);
}

#[test]
fn variant_9d3678d486cf() {
    let probe = Probe::new("variant_9d3678d486cf", "config-file", &[("scenario", "\"config-file\"")], &[("create-accepted", "create", "false", None), ("create-preserved", "create", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot")), ("lookup-accepted", "lookup", "false", None), ("lookup-preserved", "lookup", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot"))]);
    exercise(&probe);
}

#[test]
fn variant_fc5cb446adab() {
    let probe = Probe::new("variant_fc5cb446adab", "config-symlink", &[("scenario", "\"config-symlink\"")], &[("create-accepted", "create", "false", None), ("create-preserved", "create", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot")), ("lookup-accepted", "lookup", "false", None), ("lookup-preserved", "lookup", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot"))]);
    exercise(&probe);
}

#[test]
fn variant_73aefad1bc86() {
    let probe = Probe::new("variant_73aefad1bc86", "home-0755", &[("scenario", "\"home-0755\"")], &[("create-accepted", "create", "true", None), ("create-preserved", "create", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot")), ("lookup-accepted", "lookup", "true", None), ("lookup-preserved", "lookup", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot"))]);
    exercise(&probe);
}

#[test]
fn variant_300c32b6a236() {
    let probe = Probe::new("variant_300c32b6a236", "home-0775", &[("scenario", "\"home-0775\"")], &[("create-accepted", "create", "false", None), ("create-preserved", "create", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot")), ("lookup-accepted", "lookup", "false", None), ("lookup-preserved", "lookup", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot"))]);
    exercise(&probe);
}

#[test]
fn variant_c4c9f63b52b7() {
    let probe = Probe::new("variant_c4c9f63b52b7", "home-0777", &[("scenario", "\"home-0777\"")], &[("create-accepted", "create", "false", None), ("create-preserved", "create", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot")), ("lookup-accepted", "lookup", "false", None), ("lookup-preserved", "lookup", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot"))]);
    exercise(&probe);
}

#[test]
fn variant_f6d4b75a11de() {
    let probe = Probe::new("variant_f6d4b75a11de", "home-file", &[("scenario", "\"home-file\"")], &[("create-accepted", "create", "false", None), ("create-preserved", "create", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot")), ("lookup-accepted", "lookup", "false", None), ("lookup-preserved", "lookup", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot"))]);
    exercise(&probe);
}

#[test]
fn variant_9fbd020c1a46() {
    let probe = Probe::new("variant_9fbd020c1a46", "home-symlink", &[("scenario", "\"home-symlink\"")], &[("create-accepted", "create", "false", None), ("create-preserved", "create", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot")), ("lookup-accepted", "lookup", "false", None), ("lookup-preserved", "lookup", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot"))]);
    exercise(&probe);
}

#[test]
fn variant_69f53cacbbb3() {
    let probe = Probe::new("variant_69f53cacbbb3", "leaf-0701", &[("scenario", "\"leaf-0701\"")], &[("create-accepted", "create", "false", None), ("create-preserved", "create", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot")), ("lookup-accepted", "lookup", "false", None), ("lookup-preserved", "lookup", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot"))]);
    exercise(&probe);
}

#[test]
fn variant_0c473d933903() {
    let probe = Probe::new("variant_0c473d933903", "leaf-0710", &[("scenario", "\"leaf-0710\"")], &[("create-accepted", "create", "false", None), ("create-preserved", "create", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot")), ("lookup-accepted", "lookup", "false", None), ("lookup-preserved", "lookup", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot"))]);
    exercise(&probe);
}

#[test]
fn variant_bb0ca5a71d1f() {
    let probe = Probe::new("variant_bb0ca5a71d1f", "leaf-file", &[("scenario", "\"leaf-file\"")], &[("create-accepted", "create", "false", None), ("create-preserved", "create", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot")), ("lookup-accepted", "lookup", "false", None), ("lookup-preserved", "lookup", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot"))]);
    exercise(&probe);
}

#[test]
fn variant_26d8e57080f4() {
    let probe = Probe::new("variant_26d8e57080f4", "leaf-symlink", &[("scenario", "\"leaf-symlink\"")], &[("create-accepted", "create", "false", None), ("create-preserved", "create", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot")), ("lookup-accepted", "lookup", "false", None), ("lookup-preserved", "lookup", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot"))]);
    exercise(&probe);
}

#[test]
fn variant_2ae6514f084b() {
    let probe = Probe::new("variant_2ae6514f084b", "private-control", &[("scenario", "\"private-control\"")], &[("create-accepted", "create", "true", None), ("create-preserved", "create", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot")), ("lookup-accepted", "lookup", "true", None), ("lookup-preserved", "lookup", "{\"$output\":\"baseline.snapshot\"}", Some("baseline.snapshot"))]);
    exercise(&probe);
}
