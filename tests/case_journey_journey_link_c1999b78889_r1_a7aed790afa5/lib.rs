#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

static PROCESS_STATE: Mutex<()> = Mutex::new(());

#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "dragonfly"))]
type Mode = u16;
#[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "dragonfly")))]
type Mode = u32;
unsafe extern "C" { fn umask(mask: Mode) -> Mode; }

fn bytes_json(bytes: &[u8]) -> String {
    format!("[{}]", bytes.iter().map(u8::to_string).collect::<Vec<_>>().join(","))
}

fn path_json(path: &Path) -> String {
    Probe::string(&path.to_string_lossy())
}

fn names(path: &Path) -> io::Result<String> {
    let mut values = fs::read_dir(path)?
        .map(|entry| entry.map(|e| e.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    values.sort();
    Ok(format!("[{}]", values.iter()
        .map(|name| Probe::string(&name.to_string_lossy()))
        .collect::<Vec<_>>().join(",")))
}

fn snapshot(root: &Path, full: bool) -> io::Result<String> {
    fn walk(root: &Path, path: &Path, full: bool, rows: &mut Vec<(Vec<u8>, String)>) -> io::Result<()> {
        let meta = fs::symlink_metadata(path)?;
        let relative = path.strip_prefix(root).unwrap().as_os_str().as_bytes().to_vec();
        let kind = if meta.is_dir() { "directory" }
            else if meta.is_file() { "file" }
            else if meta.file_type().is_symlink() { "symlink" }
            else { "other" };
        let mut row = format!("{{\"name_bytes\":{},\"type\":{},\"mode\":{},\"uid\":{},\"gid\":{}",
            bytes_json(&relative), Probe::string(kind), meta.mode() & 0o7777, meta.uid(), meta.gid());
        if full {
            row.push_str(&format!(",\"device\":{},\"inode\":{}", meta.dev(), meta.ino()));
            if meta.is_file() {
                #[cfg(target_os = "linux")]
                let flags = 0x20000 | 0x800; // O_NOFOLLOW | O_NONBLOCK
                #[cfg(not(target_os = "linux"))]
                let flags = 0x100 | 0x4; // O_NOFOLLOW | O_NONBLOCK on supported BSD/Darwin hosts
                let mut file = OpenOptions::new().read(true).custom_flags(flags).open(path)?;
                let opened = file.metadata()?;
                if !opened.is_file() || opened.dev() != meta.dev() || opened.ino() != meta.ino() {
                    return Err(io::Error::other("Snapshot file identity changed"));
                }
                let mut data = Vec::new();
                file.read_to_end(&mut data)?;
                row.push_str(&format!(",\"bytes\":{},\"mtime\":[{},{}]",
                    bytes_json(&data), meta.mtime(), meta.mtime_nsec()));
            } else if meta.file_type().is_symlink() {
                row.push_str(&format!(",\"link_bytes\":{}",
                    bytes_json(fs::read_link(path)?.as_os_str().as_bytes())));
            }
        }
        row.push('}');
        rows.push((relative, row));
        if meta.is_dir() {
            let mut children = fs::read_dir(path)?
                .map(|entry| entry.map(|e| e.path()))
                .collect::<io::Result<Vec<_>>>()?;
            children.sort();
            for child in children { walk(root, &child, full, rows)?; }
        }
        Ok(())
    }
    let mut rows = Vec::new();
    walk(root, root, full, &mut rows)?;
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(format!("[{}]", rows.into_iter().map(|(_, row)| row).collect::<Vec<_>>().join(",")))
}

fn snapshot_record(value: &io::Result<String>) -> String {
    match value {
        Ok(json) => json.clone(),
        Err(error) => Probe::string(&format!("Snapshot error: {error:?}")),
    }
}

fn remove_owned_tree(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if meta.is_dir() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        let children = fs::read_dir(path)?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<io::Result<Vec<_>>>()?;
        for child in children { remove_owned_tree(&child)?; }
        fs::remove_dir(path)
    } else {
        fs::remove_file(path)
    }
}

fn equal(probe: &Probe, id: &str, actual: &str, expected: &str) {
    probe.check(id, actual, actual == expected);
}

fn run_journey(probe: &Probe, root: &Path) {
    assert_eq!(probe.variant, "default");
    assert_eq!(probe.input("1.home_name"), "\"home\"");
    assert_eq!(probe.input("1.config_initial"), "\"directory\"");
    assert_eq!(probe.input("1.config_initial_mode"), "493");
    assert_eq!(probe.input("2.missing_component"), "\".config/lurker\"");

    let uid = lurker_core::effective_uid();
    assert_ne!(uid, 0, "An unprivileged effective user is required");
    let home = root.join("home");
    fs::create_dir(&home).expect("Prepare disposable home");
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let home = home.canonicalize().unwrap();
    let config = home.join(".config");
    fs::create_dir(&config).unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(home.join("sentinel"), b"read-only-home-v1").unwrap();
    fs::write(config.join("sentinel"), b"read-only-config-v1").unwrap();
    let expected_path: PathBuf = home.join(".config/lurker");
    for (path, mode) in [(&home, 0o700), (&config, 0o755)] {
        let metadata = fs::symlink_metadata(path).unwrap();
        assert!(metadata.is_dir());
        assert_eq!(metadata.uid(), uid);
        assert_eq!(metadata.mode() & 0o7777, mode);
    }
    assert_eq!(fs::symlink_metadata(&expected_path).unwrap_err().kind(), io::ErrorKind::NotFound);
    let uid_json = uid.to_string();
    let expected_path_json = path_json(&expected_path);
    probe.capture("1", "effective_uid", &uid_json);
    probe.capture("1", "expected_path", &expected_path_json);

    let baseline = snapshot(root, true).expect("Capture prepared missing-leaf fixture");
    probe.capture("2", "snapshot", &baseline);

    // Public re-export: src/lib.rs keeps paths private but exports this function.
    let missing = lurker_core::preferences_directory(&home, false);
    let after_missing = snapshot(root, true);
    probe.capture("3", "result", &Probe::string(&format!("{missing:?}")));
    probe.capture("3", "snapshot", &snapshot_record(&after_missing));
    let missing_kind = match &missing {
        Err(error) => Probe::string(&format!("{:?}", error.kind())),
        Ok(path) => Probe::string(&format!("Ok({path:?})")),
    };
    equal(probe, "3.missing-result", &missing_kind, &Probe::string("NotFound"));
    equal(probe, "3.missing-tree-preserved", &snapshot_record(&after_missing), &baseline);

    let created = lurker_core::preferences_directory(&home, true);
    let config_metadata = fs::symlink_metadata(&config);
    let leaf_metadata = fs::symlink_metadata(&expected_path);
    let leaf_entries = names(&expected_path);
    let created_tree_result = snapshot(&home, false);
    let created_tree = snapshot_record(&created_tree_result);
    probe.capture("4", "result", &Probe::string(&format!("{created:?}")));
    probe.capture("4", "created_tree", &created_tree);
    equal(probe, "4.create-ok", &created.is_ok().to_string(), "true");
    let created_path = created.as_ref().map(|p| path_json(p)).unwrap_or_else(|_| "null".into());
    equal(probe, "4.created-path", &created_path, &expected_path_json);
    let config_metadata = config_metadata.expect("Inspect actual configuration directory");
    equal(probe, "4.config-directory", &config_metadata.is_dir().to_string(), "true");
    equal(probe, "4.config-owner", &config_metadata.uid().to_string(), &uid_json);
    equal(probe, "4.config-mode", &(config_metadata.mode() & 0o7777).to_string(), "493");
    let leaf_metadata = leaf_metadata.expect("Inspect actual preference directory");
    equal(probe, "4.leaf-directory", &leaf_metadata.is_dir().to_string(), "true");
    equal(probe, "4.leaf-owner", &leaf_metadata.uid().to_string(), &uid_json);
    equal(probe, "4.leaf-mode", &(leaf_metadata.mode() & 0o7777).to_string(), "448");
    equal(probe, "4.leaf-empty", &leaf_entries.expect("Enumerate preference directory"), "[]");
    created_tree_result.expect("Retain creation snapshot");

    let lookup = lurker_core::preferences_directory(&home, false);
    let after_lookup = snapshot(&home, false);
    probe.capture("5", "result", &Probe::string(&format!("{lookup:?}")));
    probe.capture("5", "snapshot", &snapshot_record(&after_lookup));
    equal(probe, "5.lookup-ok", &lookup.is_ok().to_string(), "true");
    let lookup_path = lookup.as_ref().map(|p| path_json(p)).unwrap_or_else(|_| "null".into());
    equal(probe, "5.lookup-path", &lookup_path, &expected_path_json);
    equal(probe, "5.lookup-unchanged", &snapshot_record(&after_lookup), &created_tree);
}

pub fn exercise(probe: &Probe) {
    let _serialization = PROCESS_STATE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let root = probe.tmp.join("preferences-journey");
    let mut owns_root = false;
    // The worker must provide an isolated, unprivileged native caller process.
    let original_umask = unsafe { umask(0o022) };
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fs::create_dir(&root).expect("Reserve a fresh disposable journey root");
        owns_root = true;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let canonical_root = root.canonicalize().unwrap();
        run_journey(probe, &canonical_root);
    }));
    unsafe { umask(original_umask); }
    let cleanup = if owns_root { remove_owned_tree(&root) } else { Ok(()) };
    if let Err(error) = cleanup { panic!("Disposable journey cleanup failed: {error}"); }
    if let Err(payload) = outcome { std::panic::resume_unwind(payload); }
}


#[test]
fn variant_37a8eec1ce19() {
    let probe = Probe::new("variant_37a8eec1ce19", "default", &[("1.config_initial", "\"directory\""), ("1.config_initial_mode", "493"), ("1.home_name", "\"home\""), ("2.missing_component", "\".config/lurker\""), ("3.missing_component", "\".config/lurker\""), ("4.config_initial", "\"directory\""), ("4.config_initial_mode", "493"), ("4.home_name", "\"home\""), ("5.config_initial", "\"directory\""), ("5.config_initial_mode", "493"), ("5.home_name", "\"home\"")], &[("3.missing-result", "3", "\"NotFound\"", None), ("3.missing-tree-preserved", "3", "{\"$output\":\"2.snapshot\"}", Some("2.snapshot")), ("4.config-directory", "4", "true", None), ("4.config-mode", "4", "493", None), ("4.config-owner", "4", "{\"$output\":\"1.effective_uid\"}", Some("1.effective_uid")), ("4.create-ok", "4", "true", None), ("4.created-path", "4", "{\"$output\":\"1.expected_path\"}", Some("1.expected_path")), ("4.leaf-directory", "4", "true", None), ("4.leaf-empty", "4", "[]", None), ("4.leaf-mode", "4", "448", None), ("4.leaf-owner", "4", "{\"$output\":\"1.effective_uid\"}", Some("1.effective_uid")), ("5.lookup-ok", "5", "true", None), ("5.lookup-path", "5", "{\"$output\":\"1.expected_path\"}", Some("1.expected_path")), ("5.lookup-unchanged", "5", "{\"$output\":\"4.created_tree\"}", Some("4.created_tree"))]);
    exercise(&probe);
}
