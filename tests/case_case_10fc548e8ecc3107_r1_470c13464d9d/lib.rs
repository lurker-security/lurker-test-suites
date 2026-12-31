#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use std::path::PathBuf;
use lurker_core::{MountCommand, VolumeType};
use serde_json::{json, Value};

fn record_mount_check(probe: &Probe, id: &str, actual: Value) {
    let expected: Value = serde_json::from_str(&probe.expected(id))
        .expect("check expectation must be JSON");
    probe.check(id, &actual.to_string(), actual == expected);
}

fn exercise(probe: &Probe) {
    let command = MountCommand {
        source: PathBuf::from("/synthetic/vault-open/source.img"),
        mountpoint: PathBuf::from("/synthetic/vault-open/mount"),
        tag: None,
        volume_type: VolumeType::Luks,
        passphrase: None,
        keyfile: None,
        privilege_mode: Default::default(),
        open_only: true,
        file_identity: Some((17_u64, 23_u64)),
        readonly: false,
    };
    let mut request = serde_json::to_value(&command)
        .expect("typed baseline must serialize");
    drop(command);
    let request_fields: Value = serde_json::from_str(probe.input("request_fields"))
        .expect("request_fields must be JSON");
    {
        let object = request.as_object_mut().expect("baseline must be an object");
        object.remove("open_only");
        object.remove("file_identity");
        object.remove("readonly");
        for (key, value) in request_fields.as_object()
            .expect("request_fields must be an object")
        {
            object.insert(key.clone(), value.clone());
        }
    }
    probe.capture("prepare-request", "request", &request.to_string());

    let decoded = serde_json::from_value::<MountCommand>(request.clone());
    let fields = match &decoded {
        Ok(command) => json!({
            "open_only": command.open_only,
            "file_identity": command.file_identity,
            "readonly": command.readonly,
        }),
        Err(_) => Value::Null,
    };
    let decoded_evidence = match &decoded {
        Ok(_) => json!({"ok": true, "fields": fields.clone()}),
        Err(error) => json!({"ok": false, "error": error.to_string()}),
    };
    probe.capture("decode-request", "decoded", &decoded_evidence.to_string());
    record_mount_check(probe, "decode-result", json!(decoded.is_ok()));
    record_mount_check(probe, "decoded-fields", fields);

    let serialized_readonly = match &decoded {
        Ok(command) => {
            let emitted = serde_json::to_value(command)
                .expect("decoded MountCommand must serialize");
            let object = emitted.as_object()
                .expect("serialized MountCommand must be an object");
            let contains_readonly = object.contains_key("readonly");
            let keys: Vec<&str> = object.keys().map(String::as_str).collect();
            probe.capture("serialize-request", "emitted", &emitted.to_string());
            probe.capture("serialize-request", "keys", &json!(keys).to_string());
            json!(contains_readonly)
        }
        Err(_) => {
            probe.capture("serialize-request", "emitted", "null");
            Value::Null
        }
    };
    record_mount_check(probe, "serialized-readonly", serialized_readonly);
}


#[test]
fn variant_9516c7084098() {
    let probe = Probe::new("variant_9516c7084098", "current-fields", &[("request_fields", "{\"file_identity\":[17,23],\"open_only\":true}")], &[("decode-result", "decode-request", "true", None), ("decoded-fields", "decode-request", "{\"file_identity\":[17,23],\"open_only\":true,\"readonly\":false}", None), ("serialized-readonly", "serialize-request", "false", None)]);
    exercise(&probe);
}

#[test]
fn variant_67a378e064ed() {
    let probe = Probe::new("variant_67a378e064ed", "default-open-only", &[("request_fields", "{\"file_identity\":[17,23]}")], &[("decode-result", "decode-request", "true", None), ("decoded-fields", "decode-request", "{\"file_identity\":[17,23],\"open_only\":false,\"readonly\":false}", None), ("serialized-readonly", "serialize-request", "false", None)]);
    exercise(&probe);
}

#[test]
fn variant_76599e984ad7() {
    let probe = Probe::new("variant_76599e984ad7", "legacy-false", &[("request_fields", "{\"file_identity\":[17,23],\"open_only\":true,\"readonly\":false}")], &[("decode-result", "decode-request", "true", None), ("decoded-fields", "decode-request", "{\"file_identity\":[17,23],\"open_only\":true,\"readonly\":false}", None), ("serialized-readonly", "serialize-request", "false", None)]);
    exercise(&probe);
}

#[test]
fn variant_c7f7045bb771() {
    let probe = Probe::new("variant_c7f7045bb771", "legacy-true", &[("request_fields", "{\"file_identity\":[17,23],\"open_only\":true,\"readonly\":true}")], &[("decode-result", "decode-request", "false", None), ("decoded-fields", "decode-request", "null", None), ("serialized-readonly", "serialize-request", "null", None)]);
    exercise(&probe);
}

#[test]
fn variant_94aee33c0ce1() {
    let probe = Probe::new("variant_94aee33c0ce1", "omitted-file-identity", &[("request_fields", "{\"open_only\":true}")], &[("decode-result", "decode-request", "true", None), ("decoded-fields", "decode-request", "{\"file_identity\":null,\"open_only\":true,\"readonly\":false}", None), ("serialized-readonly", "serialize-request", "false", None)]);
    exercise(&probe);
}

#[test]
fn variant_c523e6117bf5() {
    let probe = Probe::new("variant_c523e6117bf5", "unknown-field", &[("request_fields", "{\"file_identity\":[17,23],\"open_only\":true,\"unexpected_mount_field\":true}")], &[("decode-result", "decode-request", "false", None), ("decoded-fields", "decode-request", "null", None), ("serialized-readonly", "serialize-request", "null", None)]);
    exercise(&probe);
}
