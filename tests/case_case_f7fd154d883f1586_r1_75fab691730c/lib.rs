#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{ActiveVolume, PrivilegeMode, SessionCommand, SessionOperation};

fn exercise(probe: &Probe) {
    if std::env::consts::OS != "linux" {
        probe.blocked("authorization-required", "The selected Linux metadata row requires a native Linux lurker-core build.");
        return;
    }

    let (privilege_mode, expected) = match (
        probe.variant,
        probe.input("host_os"),
        probe.input("privilege_mode"),
    ) {
        ("linux-privileged", "\"linux\"", "\"privileged\"") =>
            (PrivilegeMode::Privileged, true),
        ("linux-unprivileged", "\"linux\"", "\"unprivileged\"") =>
            (PrivilegeMode::Unprivileged, false),
        _ => panic!("Unexpected assignment inputs"),
    };

    let root = std::path::absolute(&probe.tmp)
        .expect("Resolve the worker-owned temporary root");
    let close_command = SessionCommand {
        session: ActiveVolume {
            method: String::new(),
            suspended: false,
            backend: None,
            privilege_mode,
            source_path: Some(root.join("source.img")),
            readonly: false,
            mapper_name: "airstrike-close".to_owned(),
            mapper_path: root.join("mapping"),
            mountpoint: None,
            filesystem_type: None,
        },
        operation: SessionOperation::Close,
    };
    probe.capture(
        "construct-close",
        "close_command",
        &Probe::string(&format!("{close_command:?}")),
    );

    let actual = close_command.requires_authorization();
    probe.check("authorization-required", &actual.to_string(), actual == expected);
    drop(close_command);
}


#[test]
fn variant_a6b510738053() {
    let probe = Probe::new("variant_a6b510738053", "linux-privileged", &[("host_os", "\"linux\""), ("privilege_mode", "\"privileged\"")], &[("authorization-required", "inspect-authorization", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_6146e37ad324() {
    let probe = Probe::new("variant_6146e37ad324", "linux-unprivileged", &[("host_os", "\"linux\""), ("privilege_mode", "\"unprivileged\"")], &[("authorization-required", "inspect-authorization", "false", None)]);
    exercise(&probe);
}
