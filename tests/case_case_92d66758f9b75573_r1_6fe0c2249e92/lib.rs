#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use std::path::PathBuf;
use lurker_core::{CreateCommand, CreateFilesystem, CreateCipher, PrivilegeMode, SourceKind, VolumeType};
use serde_json::{json, Value};

fn report(probe: &Probe, id: &str, actual: Value, expected: Value) {
    probe.check(id, &actual.to_string(), actual == expected);
}

fn compare_explicit(request: &Value, canonical: &CreateCommand, decoded: &CreateCommand) -> (bool, Value) {
    let mut preserved = true;
    let mut pairs = Vec::<Value>::new();
    macro_rules! field {
        ($key:expr, $member:ident) => {{
            let key = $key;
            if request.get(key).is_some() {
                preserved &= decoded.$member == canonical.$member;
                pairs.push(json!({
                    "supplied_field": key,
                    "canonical": &canonical.$member,
                    "decoded": &decoded.$member
                }));
            }
        }};
    }
    field!("privilege_mode", privilege_mode);
    field!("target", target);
    field!("size_gb", size_gb);
    field!("force", force);
    field!("source_kind", source_kind);
    field!("volume_type", volume_type);
    field!(if request.get("luks_cipher").is_some() { "luks_cipher" } else { "cipher" }, cipher);
    field!("filesystem", filesystem);
    field!("passphrase", passphrase);
    field!("keyfile", keyfile);
    (preserved, Value::Array(pairs))
}

fn exercise(probe: &Probe) {
    let (accepted_expected, preserved_expected, filesystem_expected) = match probe.variant {
        "baseline" | "omitted-defaults" | "legacy-alias" => (json!(true), json!(true), json!(true)),
        "omitted-filesystem" => (json!(true), json!(true), json!(false)),
        "unknown-field" => (json!(false), Value::Null, Value::Null),
        other => panic!("Unassigned variant: {other}"),
    };
    let typed = CreateCommand {
        privilege_mode: PrivilegeMode::Privileged,
        target: PathBuf::from("/tmp/lurker-create-contract/vault.img"),
        size_gb: Some(String::from("1")),
        force: false,
        source_kind: SourceKind::File,
        volume_type: VolumeType::Luks,
        cipher: CreateCipher::Aes,
        filesystem: Some(CreateFilesystem::Ext4),
        passphrase: None,
        keyfile: None,
    };
    // In-memory values only: never inspect the target or execute creation.
    let baseline = match serde_json::to_value(&typed) {
        Ok(value) => value,
        Err(error) => {
            probe.capture("canonical-control", "setup_error", &Probe::string(&error.to_string()));
            panic!("Typed baseline serialization failed during setup: {error}");
        }
    };
    assert!(baseline.is_object(), "Baseline serialization must produce an object");
    probe.capture("canonical-control", "baseline_json", &baseline.to_string());
    let control = serde_json::from_value::<CreateCommand>(baseline.clone());
    match &control {
        Ok(command) => probe.capture("canonical-control", "canonical_command", &serde_json::to_string(command).expect("Capture canonical command")),
        Err(error) => probe.capture("canonical-control", "decode_error", &Probe::string(&error.to_string())),
    }
    report(probe, "canonical-valid", json!(control.is_ok()), json!(true));
    let canonical = control.expect("Canonical control did not decode");

    let edit: Value = serde_json::from_str(probe.input("request_edit")).expect("Resolved request_edit JSON");
    let mut request = baseline.clone();
    let object = request.as_object_mut().expect("Baseline object");
    for key in edit["remove"].as_array().expect("remove list") {
        object.remove(key.as_str().expect("remove field name"));
    }
    for (key, value) in edit["add"].as_object().expect("add map") {
        object.insert(key.clone(), value.clone());
    }
    for (old, new) in edit["rename"].as_object().expect("rename map") {
        let value = object.remove(old).expect("Existing field to rename");
        object.insert(new.as_str().expect("Renamed field name").to_owned(), value);
    }
    probe.capture("edit-request", "request_json", &request.to_string());

    let result = serde_json::from_value::<CreateCommand>(request.clone());
    let (preserved, filesystem) = match &result {
        Ok(decoded) => {
            let (same, pairs) = compare_explicit(&request, &canonical, decoded);
            probe.capture("decode-request", "explicit_field_comparisons", &pairs.to_string());
            probe.capture("decode-request", "decoded_filesystem", &serde_json::to_string(&decoded.filesystem).expect("Capture filesystem"));
            (json!(same), json!(decoded.filesystem.is_some()))
        }
        Err(error) => {
            probe.capture("decode-request", "decode_error", &Probe::string(&error.to_string()));
            (Value::Null, Value::Null)
        }
    };
    report(probe, "decode-accepted", json!(result.is_ok()), accepted_expected);
    report(probe, "explicit-fields-preserved", preserved, preserved_expected);
    report(probe, "filesystem-present", filesystem, filesystem_expected);
    // All state is local and is dropped on normal return or assertion unwinding.
}


#[test]
fn variant_8ba8496a2525() {
    let probe = Probe::new("variant_8ba8496a2525", "baseline", &[("request_edit", "{\"add\":{},\"remove\":[],\"rename\":{}}")], &[("canonical-valid", "canonical-control", "true", None), ("decode-accepted", "decode-request", "true", None), ("explicit-fields-preserved", "decode-request", "true", None), ("filesystem-present", "decode-request", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_45e7a4df066f() {
    let probe = Probe::new("variant_45e7a4df066f", "legacy-alias", &[("request_edit", "{\"add\":{},\"remove\":[],\"rename\":{\"cipher\":\"luks_cipher\"}}")], &[("canonical-valid", "canonical-control", "true", None), ("decode-accepted", "decode-request", "true", None), ("explicit-fields-preserved", "decode-request", "true", None), ("filesystem-present", "decode-request", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_2deb01d7b235() {
    let probe = Probe::new("variant_2deb01d7b235", "omitted-defaults", &[("request_edit", "{\"add\":{},\"remove\":[\"privilege_mode\",\"cipher\",\"keyfile\"],\"rename\":{}}")], &[("canonical-valid", "canonical-control", "true", None), ("decode-accepted", "decode-request", "true", None), ("explicit-fields-preserved", "decode-request", "true", None), ("filesystem-present", "decode-request", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_9d7ae7c80605() {
    let probe = Probe::new("variant_9d7ae7c80605", "omitted-filesystem", &[("request_edit", "{\"add\":{},\"remove\":[\"filesystem\"],\"rename\":{}}")], &[("canonical-valid", "canonical-control", "true", None), ("decode-accepted", "decode-request", "true", None), ("explicit-fields-preserved", "decode-request", "true", None), ("filesystem-present", "decode-request", "false", None)]);
    exercise(&probe);
}

#[test]
fn variant_c523e6117bf5() {
    let probe = Probe::new("variant_c523e6117bf5", "unknown-field", &[("request_edit", "{\"add\":{\"airstrike_unknown\":true},\"remove\":[],\"rename\":{}}")], &[("canonical-valid", "canonical-control", "true", None), ("decode-accepted", "decode-request", "false", None), ("explicit-fields-preserved", "decode-request", "null", None), ("filesystem-present", "decode-request", "null", None)]);
    exercise(&probe);
}
