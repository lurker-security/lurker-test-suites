#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{MountCommand, VolumeType};
use serde_json::{Value, json};

fn exercise(probe: &Probe) {
    let (expected_accepted, expected_open_only, expected_readonly_present) = match probe.variant {
        "readonly-omitted" | "readonly-false" => (true, Value::Bool(false), Value::Bool(false)),
        "readonly-true" => (false, Value::Null, Value::Null),
        other => panic!("Unassigned variant: {other}"),
    };

    let mut request: Value = serde_json::from_str(probe.input("base_fields"))
        .expect("base_fields must be a JSON object");
    let fields = request.as_object_mut().expect("base_fields must be an object");
    fields.insert(
        "volume_type".to_owned(),
        serde_json::to_value(VolumeType::Auto).expect("VolumeType serialization failed"),
    );
    match probe.input("legacy_readonly") {
        "\"omitted\"" => {},
        "false" => { fields.insert("readonly".to_owned(), Value::Bool(false)); },
        "true" => { fields.insert("readonly".to_owned(), Value::Bool(true)); },
        other => panic!("Unassigned legacy_readonly input: {other}"),
    }
    probe.capture("decode", "request", &request.to_string());

    let decoded = serde_json::from_value::<MountCommand>(request);
    let decoded_evidence = match &decoded {
        Ok(_) => json!({"is_ok": true}),
        Err(error) => json!({"is_ok": false, "error": error.to_string()}),
    };
    probe.capture("decode", "decoded", &decoded_evidence.to_string());
    let accepted = decoded.is_ok();
    probe.check("decode-accepted", &json!(accepted).to_string(), accepted == expected_accepted);

    let (open_only, readonly_present) = match &decoded {
        Ok(command) => {
            let open_only = Value::Bool(command.open_only);
            let serialized = serde_json::to_value(command)
                .expect("Accepted MountCommand failed to serialize");
            let object = serialized.as_object()
                .expect("MountCommand serialization did not produce an object");
            let readonly_present = Value::Bool(object.contains_key("readonly"));
            probe.capture("inspect-and-serialize", "serialized", &serialized.to_string());
            (open_only, readonly_present)
        },
        Err(_) => (Value::Null, Value::Null),
    };
    probe.check("resolved-open-only", &open_only.to_string(), open_only == expected_open_only);
    probe.check(
        "serialized-readonly-present",
        &readonly_present.to_string(),
        readonly_present == expected_readonly_present,
    );
    drop(decoded);
}


#[test]
fn variant_dab05efb064a() {
    let probe = Probe::new("variant_dab05efb064a", "readonly-false", &[("base_fields", "{\"keyfile\":null,\"mountpoint\":\"synthetic-mount\",\"passphrase\":null,\"source\":\"synthetic-vault.img\",\"tag\":null}"), ("legacy_readonly", "false")], &[("decode-accepted", "decode", "true", None), ("resolved-open-only", "inspect-and-serialize", "false", None), ("serialized-readonly-present", "inspect-and-serialize", "false", None)]);
    exercise(&probe);
}

#[test]
fn variant_1de8dbcd4f6f() {
    let probe = Probe::new("variant_1de8dbcd4f6f", "readonly-omitted", &[("base_fields", "{\"keyfile\":null,\"mountpoint\":\"synthetic-mount\",\"passphrase\":null,\"source\":\"synthetic-vault.img\",\"tag\":null}"), ("legacy_readonly", "\"omitted\"")], &[("decode-accepted", "decode", "true", None), ("resolved-open-only", "inspect-and-serialize", "false", None), ("serialized-readonly-present", "inspect-and-serialize", "false", None)]);
    exercise(&probe);
}

#[test]
fn variant_c503d8608744() {
    let probe = Probe::new("variant_c503d8608744", "readonly-true", &[("base_fields", "{\"keyfile\":null,\"mountpoint\":\"synthetic-mount\",\"passphrase\":null,\"source\":\"synthetic-vault.img\",\"tag\":null}"), ("legacy_readonly", "true")], &[("decode-accepted", "decode", "false", None), ("resolved-open-only", "inspect-and-serialize", "null", None), ("serialized-readonly-present", "inspect-and-serialize", "null", None)]);
    exercise(&probe);
}
