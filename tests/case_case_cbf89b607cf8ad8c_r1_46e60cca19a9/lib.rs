#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{ActiveVolume, PrivilegeMode, SessionCommand, SessionOperation};
use std::path::PathBuf;

fn exercise(probe: &Probe) {
    assert!(!cfg!(target_os = "macos"), "Non-macOS rows require an actual non-macOS build");
    let (privilege_mode, expected) = match probe.variant {
        "nonmac-privileged" => (PrivilegeMode::Privileged, true),
        "nonmac-unprivileged" => (PrivilegeMode::Unprivileged, false),
        "nonmac-unknown" => (PrivilegeMode::Unknown, false),
        _ => panic!("Variant requires an unavailable matching native runner"),
    };
    let session = ActiveVolume {
        method: "synthetic-auth".into(),
        suspended: false,
        backend: None,
        source_path: Some(PathBuf::from("/tmp/lurker-auth/source.img")),
        readonly: false,
        mapper_name: "synthetic-auth".into(),
        mapper_path: PathBuf::from("/tmp/lurker-auth/mapper"),
        mountpoint: None,
        filesystem_type: None,
        privilege_mode,
    };
    let command = SessionCommand {
        session,
        operation: SessionOperation::Mount(PathBuf::from("/tmp/lurker-auth/mount")),
    };
    probe.capture("construct-command", "compiled-os", &Probe::string(std::env::consts::OS));
    probe.capture("construct-command", "compiled-architecture", &Probe::string(std::env::consts::ARCH));
    probe.capture("construct-command", "command", &Probe::string(&format!("{command:?}")));
    let actual = command.requires_authorization();
    probe.check("authorization-required", &actual.to_string(), actual == expected);
}


#[test]
fn variant_0d7972d6f56c() {
    let probe = Probe::new("variant_0d7972d6f56c", "nonmac-privileged", &[("privilege_mode", "\"Privileged\""), ("target_family", "\"non-macOS\"")], &[("authorization-required", "inspect-authorization", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_62da6515e38d() {
    let probe = Probe::new("variant_62da6515e38d", "nonmac-unknown", &[("privilege_mode", "\"Unknown\""), ("target_family", "\"non-macOS\"")], &[("authorization-required", "inspect-authorization", "false", None)]);
    exercise(&probe);
}

#[test]
fn variant_e9b09ff188eb() {
    let probe = Probe::new("variant_e9b09ff188eb", "nonmac-unprivileged", &[("privilege_mode", "\"Unprivileged\""), ("target_family", "\"non-macOS\"")], &[("authorization-required", "inspect-authorization", "false", None)]);
    exercise(&probe);
}
