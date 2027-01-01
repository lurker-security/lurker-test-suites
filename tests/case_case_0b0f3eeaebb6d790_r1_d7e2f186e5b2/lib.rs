#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{CreateFilesystem, PrivilegeMode, SourceKind, VolumeType};
use std::{env, fs, path::PathBuf};

struct OwnedDirectory {
    path: PathBuf,
    previous: PathBuf,
}

impl Drop for OwnedDirectory {
    fn drop(&mut self) {
        let restored = env::set_current_dir(&self.previous);
        let removed = fs::remove_dir_all(&self.path);
        if let Err(error) = restored.and(removed) {
            if std::thread::panicking() {
                eprintln!("filesystem-choice cleanup failed: {error}");
            } else {
                panic!("filesystem-choice cleanup failed: {error}");
            }
        }
    }
}

fn exercise(probe: &Probe) {
    assert_eq!(probe.variant, "default");
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        probe.blocked("choices-returned", "This binding requires a Linux x86-64 direct-call worker.");
        return;
    }

    // Require worker-provided account-home/runtime isolation rather than
    // treating a HOME environment override as proof of isolation.
    let temporary_root = fs::canonicalize(&probe.tmp).expect("resolve disposable root");
    let isolated = ["HOME", "XDG_RUNTIME_DIR"].iter().all(|name| {
        env::var_os(name)
            .and_then(|value| fs::canonicalize(PathBuf::from(value)).ok())
            .is_some_and(|path| path.starts_with(&temporary_root) && path.is_dir())
    });
    if !isolated {
        probe.blocked("choices-returned", "Worker must supply an isolated nonprivileged account with its actual home and runtime directories inside this variant's disposable root; environment overrides alone are insufficient.");
        return;
    }

    let previous = env::current_dir().expect("record working directory");
    let path = temporary_root.join("filesystem-choice-example");
    fs::create_dir(&path).expect("create owned working directory");
    let owned = OwnedDirectory { path, previous };
    env::set_current_dir(&owned.path).expect("enter owned working directory");
    let sentinel = owned.path.join("destination-sentinel.bin");
    fs::write(&sentinel, b"LURKER-CHOICES-SENTINEL\n").expect("create sentinel");

    // No destination argument exists. Missing side-effect observers are not
    // replaced with sentinel preservation or an assumed empty trace.
    let returned = std::panic::catch_unwind(|| {
        let choices: Vec<(CreateFilesystem, Option<String>)> =
            CreateFilesystem::vault_choices_for_mode(
                VolumeType::Luks,
                SourceKind::File,
                Some(PrivilegeMode::Unprivileged),
            );
        choices
    });
    let completed_normally = returned.is_ok();
    probe.check(
        "choices-returned",
        if completed_normally { "true" } else { "false" },
        completed_normally,
    );

    let bytes = fs::read(&sentinel).expect("fresh sentinel read");
    let text = String::from_utf8(bytes).expect("sentinel remains UTF-8");
    probe.check(
        "sentinel-preserved",
        &Probe::string(&text),
        text == "LURKER-CHOICES-SENTINEL\n",
    );
    drop(returned);
    drop(owned);
}


#[test]
fn variant_37a8eec1ce19() {
    let probe = Probe::new("variant_37a8eec1ce19", "default", &[("method_name", "\"VolumeType::Luks\""), ("mode", "\"Some(PrivilegeMode::Unprivileged)\""), ("sentinel_contents", "\"LURKER-CHOICES-SENTINEL\\n\""), ("sentinel_path", "\"destination-sentinel.bin\""), ("source_kind", "\"SourceKind::File\"")], &[("choices-returned", "discover", "true", None), ("sentinel-preserved", "reread-sentinel", "\"LURKER-CHOICES-SENTINEL\\n\"", None)]);
    exercise(&probe);
}
