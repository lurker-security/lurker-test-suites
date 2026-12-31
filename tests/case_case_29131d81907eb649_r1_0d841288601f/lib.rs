#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{CreateCipher, CreateCommand, PrivilegeMode, SourceKind, VolumeType};
use std::fs;
use std::io::ErrorKind;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::Path;

fn absent(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => true,
        Err(error) => panic!("Cannot inspect disposable target: {error}"),
        Ok(_) => false,
    }
}

fn exercise(probe: &Probe) {
    let os = match probe.input("os") {
        "\"linux\"" => "linux",
        "\"macos\"" => "macos",
        "\"freebsd\"" => "freebsd",
        "\"openbsd\"" => "openbsd",
        "\"netbsd\"" => "netbsd",
        "\"dragonfly\"" => "dragonfly",
        _ => panic!("Unexpected OS input"),
    };
    let volume_type = match probe.input("method") {
        "\"luks\"" => VolumeType::Luks,
        "\"apple\"" => VolumeType::Apple,
        "\"geli\"" => VolumeType::Geli,
        "\"softraid\"" => VolumeType::Softraid,
        "\"cgd\"" => VolumeType::Cgd,
        "\"luks1\"" => VolumeType::Luks1,
        _ => panic!("Unexpected method input"),
    };
    let source_kind = match probe.input("source_kind") {
        "\"file\"" => SourceKind::File,
        "\"block\"" => SourceKind::Block,
        _ => panic!("Unexpected source kind input"),
    };
    let privilege_mode = match probe.input("privilege_mode") {
        "\"privileged\"" => PrivilegeMode::Privileged,
        "\"unprivileged\"" => PrivilegeMode::Unprivileged,
        _ => panic!("Unexpected privilege intent input"),
    };
    assert_eq!(probe.input("filesystem"), "null");

    let parent = probe.tmp.join("omitted-filesystem-validation");
    fs::create_dir(&parent).expect("Create disposable request parent");
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let target = parent.join("airstrike-unused-target");
        let command = CreateCommand {
            privilege_mode,
            target: target.clone(),
            size_gb: None,
            force: false,
            source_kind,
            volume_type,
            cipher: CreateCipher::Aes,
            filesystem: None,
            passphrase: None,
            keyfile: None,
        };
        assert!(absent(&target), "Disposable target must initially be absent");
        let result = command.validate_filesystem(os);
        let accepted = result.is_ok();
        probe.check("omission-result", if accepted { "true" } else { "false" }, accepted);
        let remains_absent = absent(&target);
        probe.check("no-storage", if remains_absent { "true" } else { "false" }, remains_absent);
    }));
    // Remove only the empty private parent; preserve any unexpected contents.
    let cleanup = fs::remove_dir(&parent);
    match outcome {
        Ok(()) => cleanup.expect("Remove empty disposable request parent"),
        Err(payload) => {
            if let Err(error) = cleanup {
                eprintln!("Disposable parent cleanup failed; unexpected contents preserved: {error}");
            }
            resume_unwind(payload);
        }
    }
}


#[test]
fn variant_a7ceba93f876() {
    let probe = Probe::new("variant_a7ceba93f876", "dragonfly-omitted", &[("filesystem", "null"), ("method", "\"luks1\""), ("os", "\"dragonfly\""), ("privilege_mode", "\"unprivileged\""), ("source_kind", "\"file\"")], &[("no-storage", "validate", "true", None), ("omission-result", "validate", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_70591af0117b() {
    let probe = Probe::new("variant_70591af0117b", "freebsd-omitted", &[("filesystem", "null"), ("method", "\"geli\""), ("os", "\"freebsd\""), ("privilege_mode", "\"privileged\""), ("source_kind", "\"block\"")], &[("no-storage", "validate", "true", None), ("omission-result", "validate", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_923dc8b93078() {
    let probe = Probe::new("variant_923dc8b93078", "linux-omitted", &[("filesystem", "null"), ("method", "\"luks\""), ("os", "\"linux\""), ("privilege_mode", "\"unprivileged\""), ("source_kind", "\"file\"")], &[("no-storage", "validate", "true", None), ("omission-result", "validate", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_45ff64aa2218() {
    let probe = Probe::new("variant_45ff64aa2218", "macos-omitted", &[("filesystem", "null"), ("method", "\"apple\""), ("os", "\"macos\""), ("privilege_mode", "\"privileged\""), ("source_kind", "\"block\"")], &[("no-storage", "validate", "true", None), ("omission-result", "validate", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_8ac4c9008d22() {
    let probe = Probe::new("variant_8ac4c9008d22", "netbsd-omitted", &[("filesystem", "null"), ("method", "\"cgd\""), ("os", "\"netbsd\""), ("privilege_mode", "\"privileged\""), ("source_kind", "\"block\"")], &[("no-storage", "validate", "true", None), ("omission-result", "validate", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_253e5d13e8a4() {
    let probe = Probe::new("variant_253e5d13e8a4", "openbsd-omitted", &[("filesystem", "null"), ("method", "\"softraid\""), ("os", "\"openbsd\""), ("privilege_mode", "\"privileged\""), ("source_kind", "\"block\"")], &[("no-storage", "validate", "true", None), ("omission-result", "validate", "true", None)]);
    exercise(&probe);
}
