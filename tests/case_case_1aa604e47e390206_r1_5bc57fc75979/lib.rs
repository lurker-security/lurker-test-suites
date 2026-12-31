#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{ActiveVolume, PrivilegeMode, actions::matches_session};
use std::{env, fs, path::{Path, PathBuf}};
use std::os::unix::fs::{MetadataExt, symlink};

fn js(s: &str) -> String { Probe::string(s) }
fn optional_path(p: &Option<PathBuf>) -> String {
    p.as_ref().map(|p| js(p.to_str().expect("UTF-8 fixture path"))).unwrap_or_else(|| "null".into())
}
fn optional_text(s: &Option<String>) -> String {
    s.as_ref().map(|s| js(s)).unwrap_or_else(|| "null".into())
}
// Independent encoding of all exported fields, not a session-output schema assertion.
fn row_json(v: &ActiveVolume) -> String {
    format!("{{\"method\":{},\"suspended\":{},\"backend\":{},\"privilege_mode\":{},\"source_path\":{},\"readonly\":{},\"mapper_name\":{},\"mapper_path\":{},\"mountpoint\":{},\"filesystem_type\":{}}}",
        js(&v.method), v.suspended, optional_text(&v.backend), js(&format!("{:?}", v.privilege_mode)),
        optional_path(&v.source_path), v.readonly, js(&v.mapper_name),
        js(v.mapper_path.to_str().expect("UTF-8 fixture path")), optional_path(&v.mountpoint), optional_text(&v.filesystem_type))
}
fn identity(path: &Path) -> (u64, u64) {
    let m = fs::metadata(path).expect("fixture metadata");
    (m.dev(), m.ino())
}
fn snapshot(root: &Path) -> String {
    fn walk(root: &Path, dir: &Path, entries: &mut Vec<String>) {
        let mut paths = fs::read_dir(dir).expect("read fixtures").map(|e| e.expect("entry").path()).collect::<Vec<_>>();
        paths.sort();
        for path in paths {
            let m = fs::symlink_metadata(&path).expect("fixture metadata");
            let kind = if m.is_dir() { "directory" } else if m.is_file() { "file" } else if m.file_type().is_symlink() { "symlink" } else { "other" };
            let bytes = if m.is_file() {
                format!("[{}]", fs::read(&path).expect("read fixture").iter().map(|b| b.to_string()).collect::<Vec<_>>().join(","))
            } else { "null".into() };
            let link = if m.file_type().is_symlink() { js(fs::read_link(&path).expect("link").to_str().expect("UTF-8 link")) } else { "null".into() };
            let resolved = fs::metadata(&path).expect("resolved fixture metadata");
            entries.push(format!("{{\"name\":{},\"type\":{},\"bytes\":{},\"link_target\":{},\"device\":{},\"inode\":{},\"resolved_device\":{},\"resolved_inode\":{}}}",
                js(path.strip_prefix(root).expect("relative fixture").to_str().expect("UTF-8 name")), js(kind), bytes, link, m.dev(), m.ino(), resolved.dev(), resolved.ino()));
            if m.is_dir() { walk(root, &path, entries); }
        }
    }
    let mut entries = Vec::new();
    walk(root, root, &mut entries);
    format!("[{}]", entries.join(","))
}
struct Scratch { root: PathBuf, previous: PathBuf }
impl Drop for Scratch {
    fn drop(&mut self) {
        let restore = env::set_current_dir(&self.previous);
        let remove = fs::remove_dir_all(&self.root);
        if let Err(e) = restore.and(remove) {
            if std::thread::panicking() { eprintln!("Fixture cleanup failed: {e}"); }
            else { panic!("Fixture cleanup failed: {e}"); }
        }
    }
}
fn exercise(probe: &Probe) {
    let root = probe.tmp.join("session-identity");
    fs::create_dir(&root).expect("create private fixtures");
    let _scratch = Scratch { root: root.clone(), previous: env::current_dir().expect("current directory") };
    env::set_current_dir(&root).expect("enter private fixtures");
    for dir in ["source", "mount", "mapper", "aliases", "other", "mount/plain"] {
        fs::create_dir(dir).expect("fixture directory");
    }
    for name in ["source/data.bin", "mapper/device.bin", "other/data.bin"] {
        fs::write(name, b"FIXTURE\n").expect("fixture file");
    }
    fs::hard_link("source/data.bin", "aliases/source.bin").expect("fixture filesystem requires hard links");
    fs::hard_link("mapper/device.bin", "aliases/mapper.bin").expect("fixture filesystem requires hard links");
    symlink("../mount/plain", "aliases/plain").expect("fixture filesystem requires directory symlinks");
    let volume = ActiveVolume {
        method: "fixture".into(), suspended: false, backend: None,
        privilege_mode: PrivilegeMode::Privileged,
        source_path: Some("source/data.bin".into()), readonly: false,
        mapper_name: "mapper-fixture".into(), mapper_path: "mapper/device.bin".into(),
        mountpoint: Some("mount/plain".into()), filesystem_type: None,
    };
    assert_eq!(identity(Path::new("source/data.bin")), identity(Path::new("aliases/source.bin")));
    assert_eq!(identity(Path::new("mapper/device.bin")), identity(Path::new("aliases/mapper.bin")));
    assert_ne!(identity(Path::new("source/data.bin")), identity(Path::new("mapper/device.bin")));
    assert_ne!(identity(Path::new("other/data.bin")), identity(Path::new("source/data.bin")));
    assert_ne!(identity(Path::new("other/data.bin")), identity(Path::new("mapper/device.bin")));
    assert_eq!(fs::read_link("aliases/plain").expect("link target"), PathBuf::from("../mount/plain"));
    assert_eq!(fs::canonicalize("aliases/plain").expect("resolve alias"), fs::canonicalize("mount/plain").expect("resolve mount fixture"));
    assert!(matches!(fs::symlink_metadata("mapper-fixture"), Err(e) if e.kind() == std::io::ErrorKind::NotFound));
    let identifiers = ["source/data.bin", "mount/plain", "mapper/device.bin", "mapper-fixture"];
    for i in 0..identifiers.len() { for j in 0..i { assert_ne!(identifiers[i], identifiers[j]); } }
    let target = match probe.input("target") {
        "\"source/data.bin\"" => "source/data.bin",
        "\"mount/plain\"" => "mount/plain",
        "\"mapper/device.bin\"" => "mapper/device.bin",
        "\"mapper-fixture\"" => "mapper-fixture",
        "\"aliases/source.bin\"" => "aliases/source.bin",
        "\"aliases/plain\"" => "aliases/plain",
        "\"aliases/mapper.bin\"" => "aliases/mapper.bin",
        "\"other/data.bin\"" => "other/data.bin",
        _ => panic!("Unassigned target"),
    };
    let baseline_row = row_json(&volume);
    let baseline_files = snapshot(&root);
    probe.capture("baseline", "row", &baseline_row);
    probe.capture("baseline", "files", &baseline_files);
    let actual = matches_session(&volume, Path::new(target));
    let expected = match probe.variant {
        "unrelated-file" => false,
        "source-path" | "mountpoint" | "mapper-path" | "mapper-name" | "source-inode-alias" | "mountpoint-inode-alias" | "mapper-inode-alias" => true,
        _ => panic!("Unassigned variant"),
    };
    probe.check("identity-match", &actual.to_string(), actual == expected);
    let after_row = row_json(&volume);
    probe.check("row-preserved", &after_row, after_row == baseline_row);
    let after_files = snapshot(&root);
    probe.check("files-preserved", &after_files, after_files == baseline_files);
}


#[test]
fn variant_1b3b34bf191c() {
    let probe = Probe::new("variant_1b3b34bf191c", "mapper-inode-alias", &[("identity_alternative", "\"mapper-inode-alias\""), ("target", "\"aliases/mapper.bin\"")], &[("files-preserved", "inspect-state", "{\"$output\":\"baseline.files\"}", Some("baseline.files")), ("identity-match", "match", "true", None), ("row-preserved", "inspect-state", "{\"$output\":\"baseline.row\"}", Some("baseline.row"))]);
    exercise(&probe);
}

#[test]
fn variant_c40a46e039d2() {
    let probe = Probe::new("variant_c40a46e039d2", "mapper-name", &[("identity_alternative", "\"mapper-name\""), ("target", "\"mapper-fixture\"")], &[("files-preserved", "inspect-state", "{\"$output\":\"baseline.files\"}", Some("baseline.files")), ("identity-match", "match", "true", None), ("row-preserved", "inspect-state", "{\"$output\":\"baseline.row\"}", Some("baseline.row"))]);
    exercise(&probe);
}

#[test]
fn variant_5a5f629feabe() {
    let probe = Probe::new("variant_5a5f629feabe", "mapper-path", &[("identity_alternative", "\"mapper-path\""), ("target", "\"mapper/device.bin\"")], &[("files-preserved", "inspect-state", "{\"$output\":\"baseline.files\"}", Some("baseline.files")), ("identity-match", "match", "true", None), ("row-preserved", "inspect-state", "{\"$output\":\"baseline.row\"}", Some("baseline.row"))]);
    exercise(&probe);
}

#[test]
fn variant_c7f7506e9fa9() {
    let probe = Probe::new("variant_c7f7506e9fa9", "mountpoint", &[("identity_alternative", "\"mountpoint\""), ("target", "\"mount/plain\"")], &[("files-preserved", "inspect-state", "{\"$output\":\"baseline.files\"}", Some("baseline.files")), ("identity-match", "match", "true", None), ("row-preserved", "inspect-state", "{\"$output\":\"baseline.row\"}", Some("baseline.row"))]);
    exercise(&probe);
}

#[test]
fn variant_dc7a38b5373b() {
    let probe = Probe::new("variant_dc7a38b5373b", "mountpoint-inode-alias", &[("identity_alternative", "\"mountpoint-inode-alias\""), ("target", "\"aliases/plain\"")], &[("files-preserved", "inspect-state", "{\"$output\":\"baseline.files\"}", Some("baseline.files")), ("identity-match", "match", "true", None), ("row-preserved", "inspect-state", "{\"$output\":\"baseline.row\"}", Some("baseline.row"))]);
    exercise(&probe);
}

#[test]
fn variant_ffbf6e09f450() {
    let probe = Probe::new("variant_ffbf6e09f450", "source-inode-alias", &[("identity_alternative", "\"source-inode-alias\""), ("target", "\"aliases/source.bin\"")], &[("files-preserved", "inspect-state", "{\"$output\":\"baseline.files\"}", Some("baseline.files")), ("identity-match", "match", "true", None), ("row-preserved", "inspect-state", "{\"$output\":\"baseline.row\"}", Some("baseline.row"))]);
    exercise(&probe);
}

#[test]
fn variant_d6c01ccfd7ea() {
    let probe = Probe::new("variant_d6c01ccfd7ea", "source-path", &[("identity_alternative", "\"source-path\""), ("target", "\"source/data.bin\"")], &[("files-preserved", "inspect-state", "{\"$output\":\"baseline.files\"}", Some("baseline.files")), ("identity-match", "match", "true", None), ("row-preserved", "inspect-state", "{\"$output\":\"baseline.row\"}", Some("baseline.row"))]);
    exercise(&probe);
}

#[test]
fn variant_855261c29c20() {
    let probe = Probe::new("variant_855261c29c20", "unrelated-file", &[("identity_alternative", "\"unrelated-file\""), ("target", "\"other/data.bin\"")], &[("files-preserved", "inspect-state", "{\"$output\":\"baseline.files\"}", Some("baseline.files")), ("identity-match", "match", "false", None), ("row-preserved", "inspect-state", "{\"$output\":\"baseline.row\"}", Some("baseline.row"))]);
    exercise(&probe);
}
