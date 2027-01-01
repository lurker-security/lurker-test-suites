#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{CreateCommand, SourceKind, VolumeType};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

fn disposable_viewer_value() -> String {
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)
        .expect("Runtime clock must support disposable fixture generation")
        .as_nanos();
    format!("{}-{}-{}", std::process::id(), nanos, SERIAL.fetch_add(1, Ordering::Relaxed))
}

fn exercise(probe: &Probe) {
    assert_eq!(probe.variant, "passphrase-field");
    assert_eq!(probe.input("field_case"), "\"passphrase\"");
    assert_eq!(probe.input("added_field"), "\"passphrase\"");
    let descriptor: Value = serde_json::from_str(probe.input("added_value"))
        .expect("Credential descriptor must be valid JSON");
    assert_eq!(descriptor, json!({"credential_profile": "viewer"}));

    // The profile labels fresh synthetic data; no credential contents become evidence.
    let observed = {
        let credential = disposable_viewer_value();
        let source = serde_json::to_value(SourceKind::File)
            .expect("Serialize public source kind");
        let volume = serde_json::to_value(VolumeType::Luks)
            .expect("Serialize public volume type");
        let request = json!({
            "target": "/disposable/lurker-decode.img",
            "force": false,
            "source_kind": source.clone(),
            "volume_type": volume.clone(),
            "passphrase": credential
        });
        let result = serde_json::from_value::<CreateCommand>(request);
        let outcome = match result {
            Ok(command) => {
                let required_fields_match =
                    command.target == Path::new("/disposable/lurker-decode.img")
                    && !command.force
                    && serde_json::to_value(&command.source_kind).ok() == Some(source)
                    && serde_json::to_value(&command.volume_type).ok() == Some(volume);
                let explicit_fields_match = command.passphrase.as_deref()
                    == Some(credential.as_str());
                let outcome = json!({
                    "accepted": true,
                    "required_fields_match": required_fields_match,
                    "explicit_fields_match": explicit_fields_match
                });
                drop(command);
                outcome
            }
            Err(error) => {
                // Decoder diagnostics can contain input; never record them here.
                drop(error);
                json!({"accepted": false})
            }
        };
        drop(credential);
        outcome
    };
    let expected = json!({
        "accepted": true,
        "explicit_fields_match": true,
        "required_fields_match": true
    });
    probe.check("decoded-contract", &observed.to_string(), observed == expected);
}


#[test]
fn variant_103ec2d14ab7() {
    let probe = Probe::new("variant_103ec2d14ab7", "passphrase-field", &[("added_field", "\"passphrase\""), ("added_value", "{\"credential_profile\":\"viewer\"}"), ("field_case", "\"passphrase\"")], &[("decoded-contract", "decode", "{\"accepted\":true,\"explicit_fields_match\":true,\"required_fields_match\":true}", None)]);
    exercise(&probe);
}
