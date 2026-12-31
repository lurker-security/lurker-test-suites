#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use std::fs::{self, Metadata};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

static PROCESS_STATE: Mutex<()> = Mutex::new(());

#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "dragonfly"))]
type Mode = u16;
#[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "dragonfly")))]
type Mode = u32;

unsafe extern "C" {
    fn umask(mask: Mode) -> Mode;
}

struct SavedUmask(Mode);
impl SavedUmask {
    fn set() -> Self {
        Self(unsafe { umask(0o022) })
    }
}
impl Drop for SavedUmask {
    fn drop(&mut self) {
        unsafe { umask(self.0); }
    }
}

fn bytes_json(bytes: &[u8]) -> String {
    format!("[{}]", bytes.iter().map(u8::to_string).collect::<Vec<_>>().join(","))
}

fn name_json(path: &Path) -> String {
    match path.to_str() {
        Some(text) => Probe::string(text),
        None => bytes_json(path.as_os_str().as_bytes()),
    }
}

fn children(path: &Path) -> io::Result<Vec<PathBuf>> {
    let mut result = fs::read_dir(path)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    result.sort();
    Ok(result)
}

fn collect_paths(path: &Path, output: &mut Vec<PathBuf>) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    output.push(path.to_owned());
    if metadata.is_dir() {
        for child in children(path)? {
            collect_paths(&child, output)?;
        }
    }
    Ok(())
}

fn snapshot(root: &Path, full: bool) -> io::Result<String> {
    let mut paths = Vec::new();
    collect_paths(root, &mut paths)?;
    paths.sort();
    let mut records = Vec::new();
    for path in paths {
        let metadata = fs::symlink_metadata(&path)?;
        let relative = path.strip_prefix(root).expect("snapshot containment");
        let relative = if relative.as_os_str().is_empty() { Path::new(".") } else { relative };
        let kind = if metadata.is_dir() { "directory" }
            else if metadata.is_file() { "file" }
            else if metadata.file_type().is_symlink() { "symlink" }
            else { "other" };
        let mut fields = vec![
            format!("\"name\":{}", name_json(relative)),
            format!("\"type\":{}", Probe::string(kind)),
            format!("\"mode\":{}", metadata.mode() & 0o7777),
            format!("\"uid\":{}", metadata.uid()),
            format!("\"gid\":{}", metadata.gid()),
        ];
        if full {
            fields.push(format!("\"device\":{}", metadata.dev()));
            fields.push(format!("\"inode\":{}", metadata.ino()));
            if metadata.is_file() {
                fields.push(format!("\"bytes\":{}", bytes_json(&fs::read(&path)?)));
                fields.push(format!("\"mtime\":[{},{}]", metadata.mtime(), metadata.mtime_nsec()));
            }
            if metadata.file_type().is_symlink() {
                fields.push(format!("\"symlink_text\":{}", name_json(&fs::read_link(&path)?)));
            }
        }
        records.push(format!("{{{}}}", fields.join(",")));
    }
    Ok(format!("[{}]", records.join(",")))
}

fn assert_absent(path: &Path) {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        other => panic!("fixture component must be absent: {path:?}: {other:?}"),
    }
}

fn remove_owned(path: &Path) -> io::Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if metadata.is_dir() {
        for child in children(path)? {
            remove_owned(&child)?;
        }
        fs::remove_dir(path)
    } else {
        fs::remove_file(path)
    }
}

fn directory_json(metadata: &io::Result<Metadata>) -> String {
    metadata.as_ref().is_ok_and(|metadata| metadata.is_dir()).to_string()
}

fn uid_json(metadata: &io::Result<Metadata>) -> String {
    metadata.as_ref().map(|metadata| metadata.uid().to_string()).unwrap_or_else(|_| "null".into())
}

fn mode_json(metadata: &io::Result<Metadata>) -> String {
    metadata.as_ref().map(|metadata| (metadata.mode() & 0o7777).to_string()).unwrap_or_else(|_| "null".into())
}

fn exercise(probe: &Probe) {
    let effective_uid = lurker_core::effective_uid();
    if effective_uid == 0 {
        probe.blocked("3.missing-result", "This journey requires an unprivileged effective user; the caller has effective UID 0.");
        return;
    }
    assert_eq!(probe.variant, "default");
    let home_name = match probe.input("1.home_name") {
        "\"home\"" => "home",
        other => panic!("unexpected home input: {other}"),
    };
    assert_eq!(probe.input("1.config_initial"), "\"absent\"");
    assert_eq!(probe.input("1.config_initial_mode"), "null");
    let missing_component = match probe.input("2.missing_component") {
        "\".config\"" => ".config",
        other => panic!("unexpected missing component: {other}"),
    };

    let process_lock = PROCESS_STATE.lock().unwrap_or_else(|error| error.into_inner());
    let saved_umask = SavedUmask::set();
    let owned_root = probe.tmp.join("preferences-journey");
    fs::DirBuilder::new().mode(0o700).create(&owned_root).expect("allocate disposable root");
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        fs::set_permissions(&owned_root, fs::Permissions::from_mode(0o700)).expect("root mode");
        let root = owned_root.canonicalize().expect("canonical root");

        // Step 1: construct fixture facts independently of the product result.
        let home = root.join(home_name);
        fs::DirBuilder::new().mode(0o700).create(&home).expect("create supplied home");
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).expect("home mode");
        fs::write(home.join("sentinel.txt"), b"read-only-home-v1").expect("write synthetic sentinel");
        let home = home.canonicalize().expect("canonical home");
        assert!(home.is_absolute());
        let home_metadata = fs::symlink_metadata(&home).expect("home metadata");
        assert!(home_metadata.is_dir());
        assert_eq!(home_metadata.uid(), effective_uid);
        assert_eq!(home_metadata.mode() & 0o7777, 0o700);
        let config = home.join(".config");
        let expected_path = config.join("lurker");
        assert_absent(&config);
        assert_absent(&expected_path);
        let uid_json = effective_uid.to_string();
        let expected_path_json = name_json(&expected_path);
        probe.capture("1", "effective_uid", &uid_json);
        probe.capture("1", "expected_path", &expected_path_json);

        // Step 2: no-follow baseline of the entire disposable root.
        assert_absent(&home.join(missing_component));
        let baseline = snapshot(&root, true).expect("baseline snapshot");
        probe.capture("2", "snapshot", &baseline);

        // Step 3: read-only lookup, immediately followed by an independent snapshot.
        let missing_result = lurker_core::preferences_directory(&home, false);
        let after_missing = snapshot(&root, true).expect("post-lookup snapshot");
        probe.capture("3", "result", &Probe::string(&format!("{missing_result:?}")));
        let missing_kind = match &missing_result {
            Err(error) => format!("{:?}", error.kind()),
            Ok(_) => "Ok".to_owned(),
        };
        probe.check("3.missing-result", &Probe::string(&missing_kind), missing_kind == "NotFound");
        probe.check("3.missing-tree-preserved", &after_missing, after_missing == baseline);

        // Step 4: explicit creation on precisely the same supplied home.
        let creation = lurker_core::preferences_directory(&home, true);
        probe.capture("4", "result", &Probe::string(&format!("{creation:?}")));
        let config_metadata = fs::symlink_metadata(&config);
        let leaf_metadata = fs::symlink_metadata(&expected_path);
        probe.check("4.create-ok", &creation.is_ok().to_string(), creation.is_ok());
        let returned_path = creation.as_ref().map(|path| name_json(path)).unwrap_or_else(|_| "null".into());
        probe.check("4.created-path", &returned_path, returned_path == expected_path_json);
        let config_directory = directory_json(&config_metadata);
        probe.check("4.config-directory", &config_directory, config_directory == "true");
        let config_uid = uid_json_value(&config_metadata);
        probe.check("4.config-owner", &config_uid, config_uid == uid_json);
        let config_mode = mode_json(&config_metadata);
        probe.check("4.config-mode", &config_mode, config_mode == "448");
        let leaf_directory = directory_json(&leaf_metadata);
        probe.check("4.leaf-directory", &leaf_directory, leaf_directory == "true");
        let leaf_uid = uid_json_value(&leaf_metadata);
        probe.check("4.leaf-owner", &leaf_uid, leaf_uid == uid_json);
        let leaf_mode = mode_json(&leaf_metadata);
        probe.check("4.leaf-mode", &leaf_mode, leaf_mode == "448");
        let leaf_names = match children(&expected_path) {
            Ok(paths) => format!("[{}]", paths.iter().map(|path| name_json(Path::new(path.file_name().expect("leaf entry name")))).collect::<Vec<_>>().join(",")),
            Err(_) => "null".to_owned(),
        };
        probe.check("4.leaf-empty", &leaf_names, leaf_names == "[]");
        let created_tree = snapshot(&home, false).expect("created home snapshot");
        probe.capture("4", "created_tree", &created_tree);

        // Step 5: a new invocation, not a reused creation result.
        let lookup = lurker_core::preferences_directory(&home, false);
        let after_lookup = snapshot(&home, false).expect("fresh lookup snapshot");
        probe.capture("5", "result", &Probe::string(&format!("{lookup:?}")));
        probe.check("5.lookup-ok", &lookup.is_ok().to_string(), lookup.is_ok());
        let lookup_path = lookup.as_ref().map(|path| name_json(path)).unwrap_or_else(|_| "null".into());
        probe.check("5.lookup-path", &lookup_path, lookup_path == expected_path_json);
        probe.check("5.lookup-unchanged", &after_lookup, after_lookup == created_tree);
    }));
    drop(saved_umask);
    let cleanup = remove_owned(&owned_root);
    drop(process_lock);
    cleanup.expect("remove only owned disposable tree without following symlinks");
    if let Err(payload) = outcome {
        resume_unwind(payload);
    }
}

fn uid_json_value(metadata: &io::Result<Metadata>) -> String {
    uid_json(metadata)
}


#[test]
fn variant_37a8eec1ce19() {
    let probe = Probe::new("variant_37a8eec1ce19", "default", &[("1.config_initial", "\"absent\""), ("1.config_initial_mode", "null"), ("1.home_name", "\"home\""), ("2.missing_component", "\".config\""), ("3.missing_component", "\".config\""), ("4.config_initial", "\"absent\""), ("4.config_initial_mode", "null"), ("4.home_name", "\"home\""), ("5.config_initial", "\"absent\""), ("5.config_initial_mode", "null"), ("5.home_name", "\"home\"")], &[("3.missing-result", "3", "\"NotFound\"", None), ("3.missing-tree-preserved", "3", "{\"$output\":\"2.snapshot\"}", Some("2.snapshot")), ("4.config-directory", "4", "true", None), ("4.config-mode", "4", "448", None), ("4.config-owner", "4", "{\"$output\":\"1.effective_uid\"}", Some("1.effective_uid")), ("4.create-ok", "4", "true", None), ("4.created-path", "4", "{\"$output\":\"1.expected_path\"}", Some("1.expected_path")), ("4.leaf-directory", "4", "true", None), ("4.leaf-empty", "4", "[]", None), ("4.leaf-mode", "4", "448", None), ("4.leaf-owner", "4", "{\"$output\":\"1.effective_uid\"}", Some("1.effective_uid")), ("5.lookup-ok", "5", "true", None), ("5.lookup-path", "5", "{\"$output\":\"1.expected_path\"}", Some("1.expected_path")), ("5.lookup-unchanged", "5", "{\"$output\":\"4.created_tree\"}", Some("4.created_tree"))]);
    exercise(&probe);
}
