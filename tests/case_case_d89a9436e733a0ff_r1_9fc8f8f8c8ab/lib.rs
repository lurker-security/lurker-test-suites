#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{ActiveVolume, PrivilegeMode, SessionCommand, SessionOperation};
use std::path::PathBuf;

fn exercise(probe: &Probe) {
    let (owner, relative_source, mounted, relative_destination, expected_ok, expected_error) =
        match probe.variant {
            "unknown-owner" => (PrivilegeMode::Unknown, false, false, false, false, Some("Cannot verify the session owner or source.")),
            "relative-source" => (PrivilegeMode::Unprivileged, true, false, false, false, Some("Cannot verify the session owner or source.")),
            "already-mounted" => (PrivilegeMode::Unprivileged, false, true, false, false, Some("Session is already mounted.")),
            "relative-mountpoint" => (PrivilegeMode::Unprivileged, false, false, true, false, Some("Use an absolute mountpoint.")),
            "valid-control" => (PrivilegeMode::Unprivileged, false, false, false, true, None),
            _ => panic!("Unimplemented variant"),
        };
    let root = probe.tmp.join("synthetic-session");
    assert!(root.is_absolute());
    let source = if relative_source { PathBuf::from("source.bin") } else { root.join("source.bin") };
    let destination = if relative_destination { PathBuf::from("destination") } else { root.join("destination") };
    // Shared public construction fields are supplied by case-cbf89b607cf8ad8c.
    let session = ActiveVolume {
        method: "synthetic-auth".into(),
        suspended: false,
        backend: None,
        source_path: Some(source),
        readonly: false,
        mapper_name: "synthetic-auth".into(),
        mapper_path: root.join("mapper"),
        mountpoint: if mounted { Some(root.join("existing-mount")) } else { None },
        filesystem_type: None,
        privilege_mode: owner,
    };
    let command = SessionCommand { session, operation: SessionOperation::Mount(destination) };
    probe.capture("construct", "command", &Probe::string(&format!("{command:?}")));
    let result = command.validate();
    let actual_ok = result.is_ok();
    let actual_error = result.as_ref().err().map(|error| error.message.as_str());
    let error_json = match actual_error { Some(message) => Probe::string(message), None => "null".to_owned() };
    probe.check("validation-result", &actual_ok.to_string(), actual_ok == expected_ok);
    probe.check("validation-error", &error_json, actual_error == expected_error);
}


#[test]
fn variant_f9900a0127da() {
    let probe = Probe::new("variant_f9900a0127da", "already-mounted", &[("destination_form", "\"absolute\""), ("directory", "false"), ("mounted", "true"), ("owner", "\"unprivileged\""), ("source_form", "\"absolute\"")], &[("validation-error", "validate", "\"Session is already mounted.\"", None), ("validation-result", "validate", "false", None)]);
    exercise(&probe);
}

#[test]
fn variant_6af4795f771a() {
    let probe = Probe::new("variant_6af4795f771a", "relative-mountpoint", &[("destination_form", "\"relative\""), ("directory", "false"), ("mounted", "false"), ("owner", "\"unprivileged\""), ("source_form", "\"absolute\"")], &[("validation-error", "validate", "\"Use an absolute mountpoint.\"", None), ("validation-result", "validate", "false", None)]);
    exercise(&probe);
}

#[test]
fn variant_1ae449565d87() {
    let probe = Probe::new("variant_1ae449565d87", "relative-source", &[("destination_form", "\"absolute\""), ("directory", "false"), ("mounted", "false"), ("owner", "\"unprivileged\""), ("source_form", "\"relative\"")], &[("validation-error", "validate", "\"Cannot verify the session owner or source.\"", None), ("validation-result", "validate", "false", None)]);
    exercise(&probe);
}

#[test]
fn variant_1a8df6850143() {
    let probe = Probe::new("variant_1a8df6850143", "unknown-owner", &[("destination_form", "\"absolute\""), ("directory", "false"), ("mounted", "false"), ("owner", "\"unknown\""), ("source_form", "\"absolute\"")], &[("validation-error", "validate", "\"Cannot verify the session owner or source.\"", None), ("validation-result", "validate", "false", None)]);
    exercise(&probe);
}

#[test]
fn variant_8634580b2ad7() {
    let probe = Probe::new("variant_8634580b2ad7", "valid-control", &[("destination_form", "\"absolute\""), ("directory", "false"), ("mounted", "false"), ("owner", "\"unprivileged\""), ("source_form", "\"absolute\"")], &[("validation-error", "validate", "null", None), ("validation-result", "validate", "true", None)]);
    exercise(&probe);
}
