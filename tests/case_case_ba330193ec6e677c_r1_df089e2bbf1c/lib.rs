#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use std::path::PathBuf;
use lurker_core::{CreateCipher, CreateCommand, CreateFilesystem, PrivilegeMode, SourceKind, VolumeType};

fn object(fields: &[(&str, String)]) -> String {
    format!("{{{}}}", fields.iter().map(|(k, v)| format!("{}:{}", Probe::string(k), v)).collect::<Vec<_>>().join(","))
}

fn optional_string(value: &Option<String>) -> String {
    match value { Some(s) => Probe::string(s), None => "null".into() }
}

fn command_json(command: &CreateCommand) -> String {
    object(&[
        ("target", Probe::string(command.target.to_str().expect("Synthetic UTF-8 path"))),
        ("size_gb", optional_string(&command.size_gb)),
        ("force", command.force.to_string()),
        ("source_kind", Probe::string(&format!("{:?}", command.source_kind))),
        ("volume_type", Probe::string(&format!("{:?}", command.volume_type))),
        ("privilege_mode", Probe::string(&format!("{:?}", command.privilege_mode))),
        ("cipher", Probe::string(&format!("{:?}", command.cipher))),
        ("filesystem", match command.filesystem {
            Some(f) => Probe::string(&format!("{f:?}")), None => "null".into()
        }),
        ("passphrase", optional_string(&command.passphrase)),
        ("keyfile", match &command.keyfile {
            Some(p) => Probe::string(p.to_str().expect("Synthetic UTF-8 path")), None => "null".into()
        }),
    ])
}

fn exercise(probe: &Probe) {
    let source_kind = match probe.input("source_kind") {
        "\"File\"" => SourceKind::File,
        "\"Block\"" => SourceKind::Block,
        "\"Directory\"" => SourceKind::Directory,
        other => panic!("Unexpected source kind: {other}"),
    };
    let privilege_mode = match probe.input("privilege_mode") {
        "\"Privileged\"" => PrivilegeMode::Privileged,
        "\"Unprivileged\"" => PrivilegeMode::Unprivileged,
        other => panic!("Unexpected privilege mode: {other}"),
    };
    let volume_type = match probe.input("volume_type") {
        "\"Luks\"" => VolumeType::Luks,
        "\"Veracrypt\"" => VolumeType::Veracrypt,
        other => panic!("Unexpected volume type: {other}"),
    };
    let filesystem = match probe.input("filesystem") {
        "null" => None,
        "\"Btrfs\"" => Some(CreateFilesystem::Btrfs),
        "\"Exfat\"" => Some(CreateFilesystem::Exfat),
        other => panic!("Unexpected filesystem: {other}"),
    };
    let os = match probe.input("os") {
        "\"linux\"" => "linux",
        "\"dragonfly\"" => "dragonfly",
        other => panic!("Unexpected OS: {other}"),
    };
    let expected_admission = match probe.variant {
        "filesystem-omitted" | "file-admitted" | "native-block-admitted" => true,
        "unprivileged-block-refused" | "directory-refused" | "unstable-host-refused" => false,
        other => panic!("Unexpected variant: {other}"),
    };
    let command = CreateCommand {
        target: PathBuf::from("airstrike-synthetic-target"),
        size_gb: Some(String::from("1")),
        force: false,
        source_kind,
        volume_type,
        privilege_mode,
        cipher: CreateCipher::Aes,
        filesystem,
        passphrase: None,
        keyfile: None,
    };
    let before = command.clone();
    probe.capture("construct", "before", &command_json(&before));
    probe.capture("validate", "os", &Probe::string(os));

    let result = command.validate_filesystem(os);
    let admitted = result.is_ok();
    let error_json = match &result {
        Ok(()) => "null".into(),
        Err(error) => Probe::string(&error.message),
    };
    probe.capture("validate", "result", &object(&[
        ("is_ok", admitted.to_string()),
        ("error", error_json),
    ]));
    probe.check("admission-result", &admitted.to_string(), admitted == expected_admission);

    let fields = [
        ("target", command.target == before.target),
        ("size_gb", command.size_gb == before.size_gb),
        ("force", command.force == before.force),
        ("source_kind", command.source_kind == before.source_kind),
        ("volume_type", command.volume_type == before.volume_type),
        ("privilege_mode", command.privilege_mode == before.privilege_mode),
        ("cipher", command.cipher == before.cipher),
        ("filesystem", command.filesystem == before.filesystem),
        ("passphrase", command.passphrase == before.passphrase),
        ("keyfile", command.keyfile == before.keyfile),
    ];
    let comparisons: Vec<(&str, String)> = fields.iter().map(|(name, equal)| (*name, equal.to_string())).collect();
    let unchanged = fields.iter().all(|(_, equal)| *equal);
    probe.capture("compare-command", "after", &command_json(&command));
    probe.capture("compare-command", "field-comparisons", &object(&comparisons));
    probe.check("command-unchanged", &unchanged.to_string(), unchanged);
}


#[test]
fn variant_68733e1ca669() {
    let probe = Probe::new("variant_68733e1ca669", "directory-refused", &[("filesystem", "\"Btrfs\""), ("os", "\"linux\""), ("privilege_mode", "\"Privileged\""), ("source_kind", "\"Directory\""), ("volume_type", "\"Luks\"")], &[("admission-result", "validate", "false", None), ("command-unchanged", "compare-command", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_82d6846f337b() {
    let probe = Probe::new("variant_82d6846f337b", "file-admitted", &[("filesystem", "\"Btrfs\""), ("os", "\"linux\""), ("privilege_mode", "\"Privileged\""), ("source_kind", "\"File\""), ("volume_type", "\"Luks\"")], &[("admission-result", "validate", "true", None), ("command-unchanged", "compare-command", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_1f5c826466a4() {
    let probe = Probe::new("variant_1f5c826466a4", "filesystem-omitted", &[("filesystem", "null"), ("os", "\"linux\""), ("privilege_mode", "\"Privileged\""), ("source_kind", "\"File\""), ("volume_type", "\"Luks\"")], &[("admission-result", "validate", "true", None), ("command-unchanged", "compare-command", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_ad63a2f045e7() {
    let probe = Probe::new("variant_ad63a2f045e7", "native-block-admitted", &[("filesystem", "\"Btrfs\""), ("os", "\"linux\""), ("privilege_mode", "\"Privileged\""), ("source_kind", "\"Block\""), ("volume_type", "\"Luks\"")], &[("admission-result", "validate", "true", None), ("command-unchanged", "compare-command", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_82c1df1b67c5() {
    let probe = Probe::new("variant_82c1df1b67c5", "unprivileged-block-refused", &[("filesystem", "\"Btrfs\""), ("os", "\"linux\""), ("privilege_mode", "\"Unprivileged\""), ("source_kind", "\"Block\""), ("volume_type", "\"Luks\"")], &[("admission-result", "validate", "false", None), ("command-unchanged", "compare-command", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_192bb7f00d75() {
    let probe = Probe::new("variant_192bb7f00d75", "unstable-host-refused", &[("filesystem", "\"Exfat\""), ("os", "\"dragonfly\""), ("privilege_mode", "\"Privileged\""), ("source_kind", "\"File\""), ("volume_type", "\"Veracrypt\"")], &[("admission-result", "validate", "false", None), ("command-unchanged", "compare-command", "true", None)]);
    exercise(&probe);
}
