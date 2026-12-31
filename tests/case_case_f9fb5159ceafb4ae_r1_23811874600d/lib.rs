#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{CreateCipher, CreateCommand, PrivilegeMode, SourceKind, VolumeType};
use serde_json::{Value, json};

fn record(probe: &Probe, id: &str, actual: Value, expected: Value) {
    probe.check(id, &actual.to_string(), actual == expected);
}

fn exercise(probe: &Probe) {
    let typed = CreateCommand {
        privilege_mode: PrivilegeMode::Privileged,
        target: "airstrike-unused-vault.img".into(),
        size_gb: None,
        force: false,
        source_kind: SourceKind::File,
        volume_type: VolumeType::Luks,
        cipher: CreateCipher::Twofish,
        filesystem: None,
        passphrase: None,
        keyfile: None,
    };
    let mut canonical = serde_json::to_value(&typed).expect("serialize typed baseline");
    let object = canonical.as_object_mut().expect("request object");
    object.remove("filesystem");
    object.remove("luks_cipher");
    object.insert("cipher".into(), json!("twofish"));

    let baseline = serde_json::from_value::<CreateCommand>(canonical.clone());
    let baseline_cipher = match &baseline {
        Ok(decoded) => json!([serde_json::to_value(decoded.cipher).expect("serialize baseline cipher")]),
        Err(_) => json!([]),
    };
    probe.capture("decode-baseline", "baseline_cipher", &baseline_cipher.to_string());
    record(probe, "baseline-decoded", json!(baseline.is_ok()), json!(true));
    record(probe, "baseline-cipher", baseline_cipher.clone(), json!(["twofish"]));

    let filesystem_encoding = match probe.input("filesystem_encoding") {
        "\"omitted\"" => "omitted",
        "\"null\"" => "null",
        _ => panic!("unsupported filesystem encoding"),
    };
    let cipher_field = match probe.input("cipher_field") {
        "\"cipher\"" => "cipher",
        "\"luks_cipher\"" => "luks_cipher",
        _ => panic!("unsupported cipher field"),
    };
    let extra = match probe.input("extra_field") {
        "true" => true,
        "false" => false,
        _ => panic!("unsupported extra-field input"),
    };
    match probe.variant {
        "filesystem-omitted" | "filesystem-null" | "unknown-field" |
        "cipher-canonical" | "cipher-legacy" => (),
        _ => panic!("unsupported variant"),
    }

    let mut row = canonical.clone();
    let object = row.as_object_mut().expect("row object");
    object.remove("filesystem");
    if filesystem_encoding == "null" {
        object.insert("filesystem".into(), Value::Null);
    }
    object.remove("cipher");
    object.remove("luks_cipher");
    object.insert(cipher_field.into(), json!("twofish"));
    if extra {
        object.insert("airstrike_unknown_create_field".into(), json!(true));
    }
    // These payloads contain no credentials and never reach dispatch.
    probe.capture("decode-row", "payload", &row.to_string());
    let decoded = serde_json::from_value::<CreateCommand>(row);
    if let Err(error) = &decoded {
        probe.capture("decode-row", "decoder_error", &Probe::string(&error.to_string()));
    }
    let (filesystem, cipher) = match &decoded {
        Ok(command) => (
            json!([serde_json::to_value(command.filesystem).expect("serialize filesystem")]),
            json!([serde_json::to_value(command.cipher).expect("serialize cipher")]),
        ),
        Err(_) => (json!([]), json!([])),
    };
    record(probe, "decode-status", json!(decoded.is_ok()), json!(!extra));
    record(probe, "filesystem-projection", filesystem,
        if extra { json!([]) } else { json!([null]) });
    record(probe, "cipher-equivalent", cipher,
        if extra { json!([]) } else { json!(["twofish"]) });
}


#[test]
fn variant_973023323d33() {
    let probe = Probe::new("variant_973023323d33", "cipher-canonical", &[("cipher_field", "\"cipher\""), ("extra_field", "false"), ("filesystem_encoding", "\"omitted\"")], &[("baseline-cipher", "decode-baseline", "[\"twofish\"]", None), ("baseline-decoded", "decode-baseline", "true", None), ("cipher-equivalent", "decode-row", "[\"twofish\"]", None), ("decode-status", "decode-row", "true", None), ("filesystem-projection", "decode-row", "[null]", None)]);
    exercise(&probe);
}

#[test]
fn variant_e9dffafc5a44() {
    let probe = Probe::new("variant_e9dffafc5a44", "cipher-legacy", &[("cipher_field", "\"luks_cipher\""), ("extra_field", "false"), ("filesystem_encoding", "\"omitted\"")], &[("baseline-cipher", "decode-baseline", "[\"twofish\"]", None), ("baseline-decoded", "decode-baseline", "true", None), ("cipher-equivalent", "decode-row", "[\"twofish\"]", None), ("decode-status", "decode-row", "true", None), ("filesystem-projection", "decode-row", "[null]", None)]);
    exercise(&probe);
}

#[test]
fn variant_3629638957f7() {
    let probe = Probe::new("variant_3629638957f7", "filesystem-null", &[("cipher_field", "\"cipher\""), ("extra_field", "false"), ("filesystem_encoding", "\"null\"")], &[("baseline-cipher", "decode-baseline", "[\"twofish\"]", None), ("baseline-decoded", "decode-baseline", "true", None), ("cipher-equivalent", "decode-row", "[\"twofish\"]", None), ("decode-status", "decode-row", "true", None), ("filesystem-projection", "decode-row", "[null]", None)]);
    exercise(&probe);
}

#[test]
fn variant_1f5c826466a4() {
    let probe = Probe::new("variant_1f5c826466a4", "filesystem-omitted", &[("cipher_field", "\"cipher\""), ("extra_field", "false"), ("filesystem_encoding", "\"omitted\"")], &[("baseline-cipher", "decode-baseline", "[\"twofish\"]", None), ("baseline-decoded", "decode-baseline", "true", None), ("cipher-equivalent", "decode-row", "[\"twofish\"]", None), ("decode-status", "decode-row", "true", None), ("filesystem-projection", "decode-row", "[null]", None)]);
    exercise(&probe);
}

#[test]
fn variant_c523e6117bf5() {
    let probe = Probe::new("variant_c523e6117bf5", "unknown-field", &[("cipher_field", "\"cipher\""), ("extra_field", "true"), ("filesystem_encoding", "\"omitted\"")], &[("baseline-cipher", "decode-baseline", "[\"twofish\"]", None), ("baseline-decoded", "decode-baseline", "true", None), ("cipher-equivalent", "decode-row", "[]", None), ("decode-status", "decode-row", "false", None), ("filesystem-projection", "decode-row", "[]", None)]);
    exercise(&probe);
}
