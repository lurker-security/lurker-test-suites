#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{CreateCipher, CreateCommand, CreateFilesystem, PrivilegeMode, SourceKind, VolumeType};
use serde_json::{Value, json};
use std::path::PathBuf;

fn normalized_error(message: &str) -> Value {
    if let Some(rest) = message.strip_prefix("unknown field `") {
        if let Some((field, _)) = rest.split_once('`') {
            return json!({
                "accepted": false,
                "rejection_kind": "unknown field",
                "field": field,
            });
        }
    }
    json!({"accepted": false, "rejection_kind": "other error", "field": null})
}

fn exercise(probe: &Probe) {
    let field_case = match probe.input("field_case") {
        "\"minimal\"" => "minimal",
        "\"unknown\"" => "unknown",
        "\"privilege_mode\"" => "privilege_mode",
        "\"size_gb\"" => "size_gb",
        "\"filesystem\"" => "filesystem",
        "\"keyfile\"" => "keyfile",
        "\"cipher\"" => "cipher",
        "\"luks_cipher\"" => "luks_cipher",
        _ => panic!("unsupported field case; credential-provider row is not implemented"),
    };
    let target = PathBuf::from("/disposable/lurker-decode.img");
    let mut request = json!({
        "target": target,
        "force": false,
        "source_kind": serde_json::to_value(SourceKind::File).expect("serialize source kind"),
        "volume_type": serde_json::to_value(VolumeType::Luks).expect("serialize volume type"),
    });
    let added_field: Option<String> = serde_json::from_str(probe.input("added_field"))
        .expect("assigned added field");
    let added_value = match field_case {
        "minimal" => Value::Null,
        "unknown" | "size_gb" | "keyfile" =>
            serde_json::from_str(probe.input("added_value")).expect("assigned literal value"),
        "privilege_mode" => serde_json::to_value(PrivilegeMode::Privileged).expect("serialize privilege"),
        "filesystem" => serde_json::to_value(CreateFilesystem::Exfat).expect("serialize filesystem"),
        "cipher" | "luks_cipher" => serde_json::to_value(CreateCipher::Aes).expect("serialize cipher"),
        _ => unreachable!(),
    };
    if let Some(field) = added_field {
        request.as_object_mut().expect("request object").insert(field, added_value.clone());
    }
    // Paths remain inert: only the exported request decoder is invoked.
    let decoded = serde_json::from_value::<CreateCommand>(request);
    let actual = match decoded {
        Ok(command) => {
            let required_fields_match = command.target == target
                && !command.force
                && command.source_kind == SourceKind::File
                && command.volume_type == VolumeType::Luks;
            if field_case == "unknown" {
                // An unexpectedly accepted unknown field is not reported as a rejection.
                json!({"accepted": true, "required_fields_match": required_fields_match})
            } else {
                let explicit_fields_match = match field_case {
                    "minimal" => true,
                    "privilege_mode" => command.privilege_mode == PrivilegeMode::Privileged,
                    "size_gb" => command.size_gb.as_deref() == added_value.as_str(),
                    "filesystem" => command.filesystem.as_ref().is_some_and(|value|
                        serde_json::to_value(value).expect("serialize decoded filesystem") == added_value),
                    "keyfile" => command.keyfile.as_ref().is_some_and(|value|
                        serde_json::to_value(value).expect("serialize decoded keyfile") == added_value),
                    "cipher" | "luks_cipher" => command.cipher == CreateCipher::Aes,
                    _ => unreachable!(),
                };
                json!({
                    "accepted": true,
                    "required_fields_match": required_fields_match,
                    "explicit_fields_match": explicit_fields_match,
                })
            }
        }
        Err(error) => normalized_error(&error.to_string()),
    };
    let expected = if field_case == "unknown" {
        json!({"accepted": false, "rejection_kind": "unknown field", "field": "unrecognized_create_option"})
    } else {
        json!({"accepted": true, "required_fields_match": true, "explicit_fields_match": true})
    };
    probe.check("decoded-contract", &actual.to_string(), actual == expected);
}


#[test]
fn variant_ec6e9d5b6b8d() {
    let probe = Probe::new("variant_ec6e9d5b6b8d", "cipher-field", &[("added_field", "\"cipher\""), ("added_value", "{\"typed_value\":\"CreateCipher::Aes\"}"), ("field_case", "\"cipher\"")], &[("decoded-contract", "decode", "{\"accepted\":true,\"explicit_fields_match\":true,\"required_fields_match\":true}", None)]);
    exercise(&probe);
}

#[test]
fn variant_8a803153c7da() {
    let probe = Probe::new("variant_8a803153c7da", "filesystem-field", &[("added_field", "\"filesystem\""), ("added_value", "{\"typed_value\":\"CreateFilesystem::Exfat\"}"), ("field_case", "\"filesystem\"")], &[("decoded-contract", "decode", "{\"accepted\":true,\"explicit_fields_match\":true,\"required_fields_match\":true}", None)]);
    exercise(&probe);
}

#[test]
fn variant_87798871ec44() {
    let probe = Probe::new("variant_87798871ec44", "keyfile-field", &[("added_field", "\"keyfile\""), ("added_value", "\"/disposable/lurker-decode.key\""), ("field_case", "\"keyfile\"")], &[("decoded-contract", "decode", "{\"accepted\":true,\"explicit_fields_match\":true,\"required_fields_match\":true}", None)]);
    exercise(&probe);
}

#[test]
fn variant_95b54581f463() {
    let probe = Probe::new("variant_95b54581f463", "legacy-cipher-field", &[("added_field", "\"luks_cipher\""), ("added_value", "{\"typed_value\":\"CreateCipher::Aes\"}"), ("field_case", "\"luks_cipher\"")], &[("decoded-contract", "decode", "{\"accepted\":true,\"explicit_fields_match\":true,\"required_fields_match\":true}", None)]);
    exercise(&probe);
}

#[test]
fn variant_a703788f8320() {
    let probe = Probe::new("variant_a703788f8320", "minimal", &[("added_field", "null"), ("added_value", "null"), ("field_case", "\"minimal\"")], &[("decoded-contract", "decode", "{\"accepted\":true,\"explicit_fields_match\":true,\"required_fields_match\":true}", None)]);
    exercise(&probe);
}

#[test]
fn variant_8d4ff1ab43f5() {
    let probe = Probe::new("variant_8d4ff1ab43f5", "privilege-field", &[("added_field", "\"privilege_mode\""), ("added_value", "{\"typed_value\":\"PrivilegeMode::Privileged\"}"), ("field_case", "\"privilege_mode\"")], &[("decoded-contract", "decode", "{\"accepted\":true,\"explicit_fields_match\":true,\"required_fields_match\":true}", None)]);
    exercise(&probe);
}

#[test]
fn variant_b6a93bc7a228() {
    let probe = Probe::new("variant_b6a93bc7a228", "size-field", &[("added_field", "\"size_gb\""), ("added_value", "\"1\""), ("field_case", "\"size_gb\"")], &[("decoded-contract", "decode", "{\"accepted\":true,\"explicit_fields_match\":true,\"required_fields_match\":true}", None)]);
    exercise(&probe);
}

#[test]
fn variant_c523e6117bf5() {
    let probe = Probe::new("variant_c523e6117bf5", "unknown-field", &[("added_field", "\"unrecognized_create_option\""), ("added_value", "true"), ("field_case", "\"unknown\"")], &[("decoded-contract", "decode", "{\"accepted\":false,\"field\":\"unrecognized_create_option\",\"rejection_kind\":\"unknown field\"}", None)]);
    exercise(&probe);
}
