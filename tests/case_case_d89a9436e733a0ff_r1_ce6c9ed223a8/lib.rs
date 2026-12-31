#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{ActiveVolume, PrivilegeMode, SessionCommand, SessionOperation};
use std::path::{Path, PathBuf};

fn object(fields: &[(&str, String)]) -> String {
    let entries: Vec<String> = fields.iter()
        .map(|(key, value)| format!("{}:{}", Probe::string(key), value))
        .collect();
    format!("{{{}}}", entries.join(","))
}

fn path_json(path: &Path) -> String {
    Probe::string(&path.to_string_lossy())
}

fn optional_path(path: Option<&Path>) -> String {
    path.map(path_json).unwrap_or_else(|| "null".into())
}

fn optional_text(text: Option<&str>) -> String {
    text.map(Probe::string).unwrap_or_else(|| "null".into())
}

fn mode_json(mode: &PrivilegeMode) -> String {
    if *mode == PrivilegeMode::Unknown {
        Probe::string("unknown")
    } else if *mode == PrivilegeMode::Privileged {
        Probe::string("privileged")
    } else {
        assert!(*mode == PrivilegeMode::Unprivileged);
        Probe::string("unprivileged")
    }
}

fn exercise(probe: &Probe) {
    assert_eq!(probe.variant, "directory-session");
    assert_eq!(probe.input("owner"), "\"unprivileged\"");
    assert_eq!(probe.input("source_form"), "\"absolute\"");
    assert_eq!(probe.input("directory"), "true");
    assert_eq!(probe.input("mounted"), "false");
    assert_eq!(probe.input("destination_form"), "\"absolute\"");

    let root = &probe.tmp;
    assert!(root.is_absolute());
    // The action catalog and directory-method table identify gocryptfs.
    // Confirm support and directory classification through public interfaces;
    // neither check opens a backend or requires the external tool.
    assert!(lurker_core::actions::on_platform("gocryptfs", std::env::consts::OS));
    let command = SessionCommand {
        session: ActiveVolume {
            method: "synthetic-session".into(),
            suspended: false,
            backend: Some("gocryptfs".into()),
            privilege_mode: PrivilegeMode::Unprivileged,
            source_path: Some(root.join("source.bin")),
            readonly: false,
            mapper_name: "synthetic-session".into(),
            mapper_path: root.join("mapper"),
            mountpoint: None,
            filesystem_type: None,
        },
        operation: SessionOperation::Mount(root.join("destination")),
    };
    let row = &command.session;
    assert!(row.privilege_mode == PrivilegeMode::Unprivileged);
    assert_eq!(row.source_path.as_deref(), Some(root.join("source.bin").as_path()));
    assert!(row.source().is_absolute());
    assert_eq!(row.backend.as_deref(), Some("gocryptfs"));
    assert!(row.directory_method().is_some());
    assert!(row.mountpoint.is_none());
    let destination = match &command.operation {
        SessionOperation::Mount(path) => path,
        SessionOperation::Close => panic!("Expected Mount operation"),
    };
    assert_eq!(destination, &root.join("destination"));
    assert!(destination.is_absolute());

    let constructed = object(&[
        ("compiled_os", Probe::string(std::env::consts::OS)),
        ("compiled_arch", Probe::string(std::env::consts::ARCH)),
        ("session", object(&[
            ("method", Probe::string(&row.method)),
            ("suspended", row.suspended.to_string()),
            ("backend", optional_text(row.backend.as_deref())),
            ("privilege_mode", mode_json(&row.privilege_mode)),
            ("source_path", optional_path(row.source_path.as_deref())),
            ("readonly", row.readonly.to_string()),
            ("mapper_name", Probe::string(&row.mapper_name)),
            ("mapper_path", path_json(&row.mapper_path)),
            ("mountpoint", optional_path(row.mountpoint.as_deref())),
            ("filesystem_type", optional_text(row.filesystem_type.as_deref())),
        ])),
        ("operation", object(&[("Mount", path_json(destination))])),
    ]);
    probe.capture("construct", "command", &constructed);

    // Only validation is exercised; never run or enumerate sessions.
    let result = command.validate();
    let actual_ok = result.is_ok();
    let actual_error = match &result {
        Ok(()) => "null".to_owned(),
        Err(error) => Probe::string(&error.message),
    };
    probe.check("validation-result", &actual_ok.to_string(), !actual_ok);
    probe.check(
        "validation-error",
        &actual_error,
        actual_error == Probe::string("Open an encrypted directory from its source."),
    );
    // All state is in memory. No files or backend handles were created.
}


#[test]
fn variant_ade1137361b5() {
    let probe = Probe::new("variant_ade1137361b5", "directory-session", &[("destination_form", "\"absolute\""), ("directory", "true"), ("mounted", "false"), ("owner", "\"unprivileged\""), ("source_form", "\"absolute\"")], &[("validation-error", "validate", "\"Open an encrypted directory from its source.\"", None), ("validation-result", "validate", "false", None)]);
    exercise(&probe);
}
