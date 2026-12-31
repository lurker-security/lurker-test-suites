#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use std::{fs, io::ErrorKind, time::{SystemTime, UNIX_EPOCH}};
use serde_json::{json, Value};

fn exercise(probe: &Probe) {
    let (host, native): (&str, &[&str]) = match probe.variant {
        "freebsd" => ("freebsd", &["mdconfig", "geli", "geom"]),
        "netbsd" => ("netbsd", &["vndconfig", "cgdconfig"]),
        "openbsd" => ("openbsd", &["vnconfig", "bioctl", "disklabel"]),
        "dragonfly" => ("dragonfly", &["vnconfig", "cryptsetup", "dmsetup"]),
        other => panic!("Unassigned variant: {other}"),
    };
    if std::env::consts::OS != host || std::env::consts::ARCH != "x86_64" {
        probe.blocked("probe-return", "Requires the matching native BSD x86_64 build and runner; Linux is not a substitute.");
        return;
    }

    // The worker must independently qualify the native, nonprivileged account
    // and stable installation interval before starting this fresh process.
    let targets = ["/sbin/newfs", "/sbin/mount", "/sbin/umount"];
    let qualified_at = SystemTime::now().duration_since(UNIX_EPOCH)
        .expect("qualification clock precedes Unix epoch").as_millis().to_string();
    let mut expected_paths = Vec::<Value>::new();
    let mut metadata_evidence = Vec::<Value>::new();
    for path in targets {
        match fs::metadata(path) {
            Ok(metadata) => {
                expected_paths.push(if metadata.is_file() { json!(path) } else { Value::Null });
                metadata_evidence.push(json!({
                    "path": path,
                    "regular_file": metadata.is_file(),
                    "metadata": format!("{metadata:?}")
                }));
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                expected_paths.push(Value::Null);
                metadata_evidence.push(json!({"path": path, "lookup_error": error.to_string(), "kind": "NotFound"}));
            }
            Err(error) => {
                probe.blocked("probe-return", &format!("Independent following-symlink metadata qualification failed for {path}: {error}"));
                return;
            }
        }
    }
    let expected_paths = json!(expected_paths);
    probe.capture("record-installation", "installation-evidence", &json!({
        "qualified_at_unix_ms": qualified_at,
        "host": std::env::consts::OS,
        "architecture": std::env::consts::ARCH,
        "source_revision": "9f4ef2ce8a03875d8ae64d88ee6fd5c30cde7165",
        "metadata": metadata_evidence
    }).to_string());
    probe.capture("record-installation", "expected_common_paths", &expected_paths.to_string());

    let result = lurker_core::probe_system();
    let returned = match &result {
        Ok(value) => json!({"Ok": serde_json::to_value(value).expect("serialize public SystemProbe")}),
        Err(error) => json!({"Err": {"message": &error.message, "exit_code": error.exit_code}}),
    };
    probe.capture("probe", "complete-return", &returned.to_string());
    if let Ok(value) = &result {
        probe.capture("probe", "remaining-tools", &serde_json::to_value(
            value.tools.iter().skip(native.len() + 3).collect::<Vec<_>>()
        ).expect("serialize remaining tools").to_string());
    }
    let ok = result.is_ok();
    probe.check("probe-return", &json!(ok).to_string(), ok);
    let value = match result {
        Ok(value) => value,
        Err(_) => return,
    };
    let host_names = json!(value.tools.iter().take(native.len()).map(|tool| tool.name.as_str()).collect::<Vec<_>>());
    probe.check("host-tools", &host_names.to_string(), host_names == json!(native));
    let common_names = json!(value.tools.iter().skip(native.len()).take(3).map(|tool| tool.name.as_str()).collect::<Vec<_>>());
    probe.check("common-tools", &common_names.to_string(), common_names == json!(["newfs", "mount", "umount"]));
    let common_paths = serde_json::to_value(value.tools.iter().skip(native.len()).take(3).map(|tool| &tool.path).collect::<Vec<_>>())
        .expect("serialize common paths");
    probe.check("common-paths", &common_paths.to_string(), common_paths == expected_paths);
    // All observations are owned values; unwinding also releases them. No
    // child processes, filesystem writes or environment changes are created.
}


#[test]
fn variant_e2ca6aec5255() {
    let probe = Probe::new("variant_e2ca6aec5255", "dragonfly", &[("common_targets", "[\"/sbin/newfs\",\"/sbin/mount\",\"/sbin/umount\"]"), ("host", "\"dragonfly\""), ("native_names", "[\"vnconfig\",\"cryptsetup\",\"dmsetup\"]")], &[("common-paths", "probe", "{\"$output\":\"record-installation.expected_common_paths\"}", Some("record-installation.expected_common_paths")), ("common-tools", "probe", "[\"newfs\",\"mount\",\"umount\"]", None), ("host-tools", "probe", "[\"vnconfig\",\"cryptsetup\",\"dmsetup\"]", None), ("probe-return", "probe", "true", None)]);
    exercise(&probe);
}
