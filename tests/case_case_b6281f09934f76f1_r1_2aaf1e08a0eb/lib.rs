#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{effective_uid, preferences_directory};
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

static PROCESS_STATE: Mutex<()> = Mutex::new(());

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn umask(mask: std::ffi::c_uint) -> std::ffi::c_uint;
}

#[cfg(target_os = "linux")]
struct Fixture {
    root: PathBuf,
    old_mask: u32,
    active: bool,
    _lock: MutexGuard<'static, ()>,
}

#[cfg(target_os = "linux")]
impl Fixture {
    fn release(&mut self) -> io::Result<()> {
        if !self.active {
            return Ok(());
        }
        unsafe { umask(self.old_mask); }
        self.active = false;
        fs::remove_dir_all(&self.root)
    }
}

#[cfg(target_os = "linux")]
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(error) = self.release() {
            // A cleanup failure is a failure, including during assertion unwinding.
            panic!("fixture cleanup failed: {error}");
        }
    }
}

fn path_json(path: &Path) -> String {
    Probe::string(path.to_str().expect("fixture paths must be UTF-8"))
}

fn entry_names(path: &Path) -> io::Result<String> {
    let mut names = fs::read_dir(path)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    names.sort();
    let encoded = names.iter()
        .map(|name| Probe::string(name.to_str().expect("directory entry must be UTF-8")))
        .collect::<Vec<_>>();
    Ok(format!("[{}]", encoded.join(",")))
}

fn snapshot(home: &Path) -> io::Result<String> {
    fn visit(home: &Path, path: &Path, rows: &mut Vec<(PathBuf, String)>) -> io::Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        let relative = path.strip_prefix(home).expect("snapshot stays within home");
        let name = if relative.as_os_str().is_empty() {
            Probe::string(".")
        } else {
            path_json(relative)
        };
        let kind = if metadata.is_dir() { "directory" }
            else if metadata.is_file() { "file" }
            else if metadata.file_type().is_symlink() { "symlink" }
            else { "other" };
        rows.push((relative.to_path_buf(), format!(
            "{{\"name\":{},\"type\":{},\"mode\":{},\"uid\":{},\"gid\":{}}}",
            name, Probe::string(kind), metadata.mode() & 0o7777,
            metadata.uid(), metadata.gid()
        )));
        if metadata.is_dir() {
            let mut children = fs::read_dir(path)?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<io::Result<Vec<_>>>()?;
            children.sort();
            for child in children {
                visit(home, &child, rows)?;
            }
        }
        Ok(())
    }
    let mut rows = Vec::new();
    visit(home, home, &mut rows)?;
    rows.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(format!("[{}]", rows.into_iter().map(|(_, row)| row).collect::<Vec<_>>().join(",")))
}

fn verify_fixture_directory(path: &Path, uid: u32, mode: u32) {
    let metadata = fs::symlink_metadata(path).expect("inspect fixture directory");
    assert!(metadata.is_dir(), "fixture must be an actual directory");
    assert_eq!(metadata.uid(), uid, "fixture ownership");
    assert_eq!(metadata.mode() & 0o7777, mode, "fixture permissions");
}

fn exercise(probe: &Probe) {
    #[cfg(not(target_os = "linux"))]
    {
        probe.blocked("create-ok", "This implementation requires the supplied Linux native Cargo worker; non-Linux umask ABI and native runner provisioning are not supplied.");
        return;
    }
    #[cfg(target_os = "linux")]
    {
        let uid = effective_uid();
        if uid == 0 {
            probe.blocked("create-ok", "An unprivileged effective user is required; the current effective UID is zero.");
            return;
        }
        let config_mode = match probe.variant {
            "create-missing-config" => {
                assert_eq!(probe.input("config_initial"), "\"absent\"");
                assert_eq!(probe.input("config_initial_mode"), "null");
                448u32
            }
            "create-missing-leaf" => {
                assert_eq!(probe.input("config_initial"), "\"directory\"");
                assert_eq!(probe.input("config_initial_mode"), "493");
                493u32
            }
            other => panic!("unassigned variant: {other}"),
        };
        assert_eq!(probe.input("home_name"), "\"home\"");

        let lock = PROCESS_STATE.lock().unwrap_or_else(|error| error.into_inner());
        let root = probe.tmp.join("preference-storage-fixture");
        // create(), not create_dir_all(): never adopt an existing tree.
        fs::DirBuilder::new().mode(0o700).create(&root).expect("allocate owned fixture root");
        let old_mask = unsafe { umask(0o022) };
        let mut fixture = Fixture { root, old_mask, active: true, _lock: lock };
        let canonical_root = fixture.root.canonicalize().expect("canonicalize fixture root");
        let home = canonical_root.join("home");
        fs::DirBuilder::new().mode(0o700).create(&home).expect("create fixture home");
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).expect("set fixture home mode");
        assert!(home.is_absolute());
        verify_fixture_directory(&home, uid, 0o700);
        let config = home.join(".config");
        if probe.variant == "create-missing-leaf" {
            fs::DirBuilder::new().mode(0o755).create(&config).expect("create existing config directory");
            fs::set_permissions(&config, fs::Permissions::from_mode(493)).expect("set existing config mode");
            verify_fixture_directory(&config, uid, 493);
        } else {
            assert_eq!(fs::symlink_metadata(&config).unwrap_err().kind(), io::ErrorKind::NotFound);
        }
        let expected_path = home.join(".config").join("lurker");
        assert_eq!(fs::symlink_metadata(&expected_path).unwrap_err().kind(), io::ErrorKind::NotFound);
        let expected_path_json = path_json(&expected_path);
        probe.capture("prepare", "effective_uid", &uid.to_string());
        probe.capture("prepare", "expected_path", &expected_path_json);

        let created = preferences_directory(&home, true);
        probe.check("create-ok", &created.is_ok().to_string(), created.is_ok());
        let created_path = created.expect("creation Result must be Ok");
        probe.check("created-path", &path_json(&created_path), created_path == expected_path);

        let config_metadata = fs::symlink_metadata(&config).expect("inspect created config");
        probe.check("config-directory", &config_metadata.is_dir().to_string(), config_metadata.is_dir());
        probe.check("config-owner", &config_metadata.uid().to_string(), config_metadata.uid() == uid);
        let actual_config_mode = config_metadata.mode() & 0o7777;
        probe.check("config-mode", &actual_config_mode.to_string(), actual_config_mode == config_mode);
        let leaf_metadata = fs::symlink_metadata(&expected_path).expect("inspect created leaf");
        probe.check("leaf-directory", &leaf_metadata.is_dir().to_string(), leaf_metadata.is_dir());
        probe.check("leaf-owner", &leaf_metadata.uid().to_string(), leaf_metadata.uid() == uid);
        let leaf_mode = leaf_metadata.mode() & 0o7777;
        probe.check("leaf-mode", &leaf_mode.to_string(), leaf_mode == 448);
        let leaf_entries = entry_names(&expected_path).expect("enumerate preference leaf");
        probe.check("leaf-empty", &leaf_entries, leaf_entries == "[]");
        let created_tree = snapshot(&home).expect("snapshot created tree");
        probe.capture("create", "created_tree", &created_tree);

        let looked_up = preferences_directory(&home, false);
        let lookup_tree = snapshot(&home).expect("snapshot tree after fresh lookup");
        probe.check("lookup-ok", &looked_up.is_ok().to_string(), looked_up.is_ok());
        let lookup_path = looked_up.expect("fresh lookup Result must be Ok");
        probe.check("lookup-path", &path_json(&lookup_path), lookup_path == expected_path);
        probe.check("lookup-unchanged", &lookup_tree, lookup_tree == created_tree);

        fixture.release().expect("remove owned fixture root after restoring umask");
    }
}


#[test]
fn variant_bc0caa3caf11() {
    let probe = Probe::new("variant_bc0caa3caf11", "create-missing-config", &[("config_initial", "\"absent\""), ("config_initial_mode", "null"), ("home_name", "\"home\"")], &[("config-directory", "create", "true", None), ("config-mode", "create", "448", None), ("config-owner", "create", "{\"$output\":\"prepare.effective_uid\"}", Some("prepare.effective_uid")), ("create-ok", "create", "true", None), ("created-path", "create", "{\"$output\":\"prepare.expected_path\"}", Some("prepare.expected_path")), ("leaf-directory", "create", "true", None), ("leaf-empty", "create", "[]", None), ("leaf-mode", "create", "448", None), ("leaf-owner", "create", "{\"$output\":\"prepare.effective_uid\"}", Some("prepare.effective_uid")), ("lookup-ok", "lookup", "true", None), ("lookup-path", "lookup", "{\"$output\":\"prepare.expected_path\"}", Some("prepare.expected_path")), ("lookup-unchanged", "lookup", "{\"$output\":\"create.created_tree\"}", Some("create.created_tree"))]);
    exercise(&probe);
}

#[test]
fn variant_d188895aecd5() {
    let probe = Probe::new("variant_d188895aecd5", "create-missing-leaf", &[("config_initial", "\"directory\""), ("config_initial_mode", "493"), ("home_name", "\"home\"")], &[("config-directory", "create", "true", None), ("config-mode", "create", "493", None), ("config-owner", "create", "{\"$output\":\"prepare.effective_uid\"}", Some("prepare.effective_uid")), ("create-ok", "create", "true", None), ("created-path", "create", "{\"$output\":\"prepare.expected_path\"}", Some("prepare.expected_path")), ("leaf-directory", "create", "true", None), ("leaf-empty", "create", "[]", None), ("leaf-mode", "create", "448", None), ("leaf-owner", "create", "{\"$output\":\"prepare.effective_uid\"}", Some("prepare.effective_uid")), ("lookup-ok", "lookup", "true", None), ("lookup-path", "lookup", "{\"$output\":\"prepare.expected_path\"}", Some("prepare.expected_path")), ("lookup-unchanged", "lookup", "{\"$output\":\"create.created_tree\"}", Some("create.created_tree"))]);
    exercise(&probe);
}
