#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::actions::{Action, Request, Route, Secrets};
use lurker_core::CommandAction;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};

fn snapshot(root: &Path) -> Value {
    fn visit(root: &Path, directory: &Path, entries: &mut BTreeMap<String, Value>) {
        for entry in fs::read_dir(directory).expect("read disposable directory") {
            let path = entry.expect("read disposable entry").path();
            let relative = path.strip_prefix(root).expect("owned path")
                .to_str().expect("synthetic UTF-8 path").to_owned();
            let metadata = fs::symlink_metadata(&path).expect("inspect disposable entry");
            if metadata.is_dir() {
                entries.insert(relative, json!({"type": "directory"}));
                visit(root, &path, entries);
            } else if metadata.is_file() {
                entries.insert(relative, json!({
                    "type": "regular-file",
                    "bytes": fs::read(&path).expect("read disposable file")
                }));
            } else {
                panic!("unexpected disposable entry type");
            }
        }
    }
    let mut entries = BTreeMap::new();
    visit(root, root, &mut entries);
    serde_json::to_value(entries).expect("encode structural snapshot")
}

fn exercise(probe: &Probe) {
    assert_eq!(probe.variant, "explicit-mode-file");
    assert_eq!(probe.input("source_kind"), "\"regular-file\"");
    let root = probe.tmp.join("explicit-mode-inputs");
    fs::create_dir(&root).expect("create owned disposable root");
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let source_file = root.join("source-file");
        let source_directory = root.join("source-directory");
        let mountpoint = root.join("mountpoint");
        fs::write(&source_file, b"regular-file-control\n").expect("prepare regular file");
        fs::create_dir(&source_directory).expect("prepare directory");
        fs::write(source_directory.join("marker.txt"), b"directory-control\n")
            .expect("prepare directory marker");
        fs::create_dir(&mountpoint).expect("prepare empty mountpoint");
        assert!(fs::symlink_metadata(&source_file).expect("inspect selected source").is_file());

        let arguments = vec![
            OsString::from("open"),
            OsString::from("--method"), OsString::from("veracrypt"),
            OsString::from("--mode"), OsString::from("privileged"),
            source_file.as_os_str().to_owned(),
            mountpoint.as_os_str().to_owned(),
        ];
        let request = Request::parse(&arguments)
            .unwrap_or_else(|error| panic!("request preparation failed: {}", error.message));
        assert_eq!(request.action, Action::Open);
        assert!(request.has("mode"));
        assert!(!request.has("no-mount"));
        assert!(!request.has("tag"));
        assert!(!request.has("key-file"));
        let secrets = Secrets::default();
        let baseline = snapshot(&root);
        probe.capture("prepare", "baseline", &baseline.to_string());
        let mut handoffs: Vec<CommandAction> = Vec::new();

        // This consumer retains returned commands but never executes them.
        let returned = request.route(&secrets);
        let projection = match &returned {
            Ok(Route::Storage(CommandAction::Mount(_))) =>
                json!({"result": "storage-mount", "message": null}),
            Err(error) => json!({"result": "error", "message": error.message}),
            Ok(Route::Storage(_)) =>
                json!({"result": "other-storage", "message": null}),
            Ok(_) => json!({"result": "other-route", "message": null}),
        };
        if let Ok(Route::Storage(command @ CommandAction::Mount(_))) = returned {
            handoffs.push(command);
        }
        probe.capture("route", "route-result", &projection.to_string());
        let expected: Value = serde_json::from_str(&probe.expected("mode-gate"))
            .expect("mode-gate expectation JSON");
        probe.check("mode-gate", &projection.to_string(), projection == expected);
        let count = json!(handoffs.len());
        let expected_count: Value = serde_json::from_str(&probe.expected("adapter-handoff"))
            .expect("adapter-handoff expectation JSON");
        probe.check("adapter-handoff", &count.to_string(), count == expected_count);

        let after = snapshot(&root);
        probe.check("unchanged-inputs", &after.to_string(), after == baseline);
    }));
    // All requests, secrets and retained commands have dropped before removal,
    // including when an observation terminates the exercise by unwinding.
    fs::remove_dir_all(&root).expect("remove owned disposable root");
    if let Err(payload) = outcome {
        resume_unwind(payload);
    }
}


#[test]
fn variant_04f36b52022c() {
    let probe = Probe::new("variant_04f36b52022c", "explicit-mode-file", &[("source_kind", "\"regular-file\"")], &[("adapter-handoff", "route", "1", None), ("mode-gate", "route", "{\"message\":null,\"result\":\"storage-mount\"}", None), ("unchanged-inputs", "inspect-inputs", "{\"$output\":\"prepare.baseline\"}", Some("prepare.baseline"))]);
    exercise(&probe);
}
