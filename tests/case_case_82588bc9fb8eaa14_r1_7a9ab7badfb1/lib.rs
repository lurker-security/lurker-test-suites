#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{MountCommand, VolumeType};
use serde_json::{json, Value};

fn record_value(probe: &Probe, id: &'static str, actual: Value, expected: Value) {
    let actual_json = actual.to_string();
    probe.check(id, &actual_json, actual == expected);
}

fn exercise(probe: &Probe) {
    let (expected_accepted, expected_refusal, expected_defaults, expected_omitted) =
        match probe.variant {
            "readonly-absent" | "readonly-false" => (
                true,
                false,
                json!({
                    "file_identity": null,
                    "keyfile": null,
                    "open_only": false,
                    "readonly": false
                }),
                json!(false),
            ),
            "readonly-true" => (false, true, Value::Null, Value::Null),
            other => panic!("Unexpected variant: {other}"),
        };

    let source: String = serde_json::from_str(probe.input("source"))
        .expect("source input must be a JSON string");
    let mountpoint: String = serde_json::from_str(probe.input("mountpoint"))
        .expect("mountpoint input must be a JSON string");
    let mut payload = json!({
        "source": source,
        "mountpoint": mountpoint,
        "tag": null,
        "volume_type": serde_json::to_value(VolumeType::Auto)
            .expect("VolumeType::Auto must serialize"),
        "passphrase": null
    });
    match probe.input("readonly") {
        "\"omitted\"" => {},
        "false" => { payload["readonly"] = json!(false); },
        "true" => { payload["readonly"] = json!(true); },
        other => panic!("Unexpected readonly input: {other}"),
    }

    probe.capture("decode", "input", &payload.to_string());
    let decode_result = serde_json::from_value::<MountCommand>(payload);
    let error_text = decode_result.as_ref().err().map(|error| error.to_string());
    probe.capture(
        "decode",
        "decode_result",
        &json!({
            "ok": decode_result.is_ok(),
            "error": &error_text
        }).to_string(),
    );
    record_value(
        probe,
        "decode-accepted",
        json!(decode_result.is_ok()),
        json!(expected_accepted),
    );
    let legacy_refusal = error_text.as_deref().is_some_and(|text| {
        text.contains("Read-only mode has been removed. Mount access follows filesystem/driver capability.")
    });
    record_value(
        probe,
        "legacy-refusal",
        json!(legacy_refusal),
        json!(expected_refusal),
    );

    let defaults = match &decode_result {
        Ok(command) => json!({
            "file_identity": command.file_identity,
            "keyfile": &command.keyfile,
            "open_only": command.open_only,
            "readonly": command.readonly
        }),
        Err(_) => Value::Null,
    };
    record_value(probe, "decoded-defaults", defaults, expected_defaults);

    let readonly_present = match &decode_result {
        Ok(command) => {
            let serialized = serde_json::to_value(command)
                .expect("Accepted MountCommand must serialize");
            probe.capture("serialize", "serialized-request", &serialized.to_string());
            let object = serialized.as_object()
                .expect("Serialized MountCommand must be an object");
            json!(object.contains_key("readonly"))
        },
        Err(_) => {
            probe.capture("serialize", "serialization-attempted", "false");
            Value::Null
        },
    };
    record_value(probe, "readonly-omitted", readonly_present, expected_omitted);
}


#[test]
fn variant_66a116077227() {
    let probe = Probe::new("variant_66a116077227", "readonly-absent", &[("mountpoint", "\"/lurker-disposable/mount\""), ("readonly", "\"omitted\""), ("source", "\"/lurker-disposable/compat.vault\"")], &[("decode-accepted", "decode", "true", None), ("decoded-defaults", "inspect-defaults", "{\"file_identity\":null,\"keyfile\":null,\"open_only\":false,\"readonly\":false}", None), ("legacy-refusal", "decode", "false", None), ("readonly-omitted", "serialize", "false", None)]);
    exercise(&probe);
}

#[test]
fn variant_dab05efb064a() {
    let probe = Probe::new("variant_dab05efb064a", "readonly-false", &[("mountpoint", "\"/lurker-disposable/mount\""), ("readonly", "false"), ("source", "\"/lurker-disposable/compat.vault\"")], &[("decode-accepted", "decode", "true", None), ("decoded-defaults", "inspect-defaults", "{\"file_identity\":null,\"keyfile\":null,\"open_only\":false,\"readonly\":false}", None), ("legacy-refusal", "decode", "false", None), ("readonly-omitted", "serialize", "false", None)]);
    exercise(&probe);
}

#[test]
fn variant_c503d8608744() {
    let probe = Probe::new("variant_c503d8608744", "readonly-true", &[("mountpoint", "\"/lurker-disposable/mount\""), ("readonly", "true"), ("source", "\"/lurker-disposable/compat.vault\"")], &[("decode-accepted", "decode", "false", None), ("decoded-defaults", "inspect-defaults", "null", None), ("legacy-refusal", "decode", "true", None), ("readonly-omitted", "serialize", "null", None)]);
    exercise(&probe);
}
