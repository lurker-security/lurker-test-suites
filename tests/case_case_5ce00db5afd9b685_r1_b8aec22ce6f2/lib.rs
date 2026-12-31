#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{ActiveVolume, PrivilegeMode, SessionCommand, SessionOperation};
use std::path::PathBuf;

fn exercise(probe: &Probe) {
    // Independent validation-only coverage. No collector or storage dispatch is invoked.
    let expected_error = match probe.variant {
        "unknown-owner" | "relative-source" => true,
        "valid-control" => false,
        other => panic!("Unassigned variant: {other}"),
    };
    let ownership = match probe.input("ownership") {
        "\"Unknown\"" => PrivilegeMode::Unknown,
        "\"Unprivileged\"" => PrivilegeMode::Unprivileged,
        other => panic!("Unassigned ownership input: {other}"),
    };
    let source = match probe.input("source_path") {
        "\"/lurker-test-owned/session/source.img\"" => "/lurker-test-owned/session/source.img",
        "\"relative-source.img\"" => "relative-source.img",
        other => panic!("Unassigned source input: {other}"),
    };
    let command = SessionCommand {
        session: ActiveVolume {
            method: String::from("Auto"),
            suspended: false,
            backend: None,
            privilege_mode: ownership,
            source_path: Some(PathBuf::from(source)),
            readonly: false,
            mapper_name: String::from("lurker-test-owned"),
            mapper_path: PathBuf::from("/lurker-test-owned/session/mapping"),
            mountpoint: None,
            filesystem_type: None,
        },
        operation: SessionOperation::Close,
    };
    let result = command.validate();
    let returned_error = result.is_err();
    let actual_json = returned_error.to_string();
    probe.check("validation_result", &actual_json, returned_error == expected_error);
}


#[test]
fn variant_1ae449565d87() {
    let probe = Probe::new("variant_1ae449565d87", "relative-source", &[("ownership", "\"Unprivileged\""), ("source_form", "\"relative\""), ("source_path", "\"relative-source.img\"")], &[("validation_result", "validate", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_1a8df6850143() {
    let probe = Probe::new("variant_1a8df6850143", "unknown-owner", &[("ownership", "\"Unknown\""), ("source_form", "\"absolute\""), ("source_path", "\"/lurker-test-owned/session/source.img\"")], &[("validation_result", "validate", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_8634580b2ad7() {
    let probe = Probe::new("variant_8634580b2ad7", "valid-control", &[("ownership", "\"Unprivileged\""), ("source_form", "\"absolute\""), ("source_path", "\"/lurker-test-owned/session/source.img\"")], &[("validation_result", "validate", "false", None)]);
    exercise(&probe);
}
