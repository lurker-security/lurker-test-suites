#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use std::ffi::OsString;
use std::fs;
use std::io;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::Path;
use lurker_core::actions::{Request, Route, Secrets};
use lurker_core::{CommandAction, MountCommand};
use serde_json::{json, Value};

fn snapshot(root: &Path) -> io::Result<Value> {
    fn visit(root: &Path, directory: &Path, entries: &mut Vec<Value>) -> io::Result<()> {
        let mut children = fs::read_dir(directory)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<io::Result<Vec<_>>>()?;
        children.sort();
        for path in children {
            let metadata = fs::symlink_metadata(&path)?;
            let relative = path.strip_prefix(root).expect("owned descendant")
                .to_str().expect("synthetic UTF-8 path").to_owned();
            if metadata.is_dir() {
                entries.push(json!({"path": relative, "type": "directory"}));
                visit(root, &path, entries)?;
            } else if metadata.is_file() {
                entries.push(json!({"path": relative, "type": "file", "bytes": fs::read(&path)?}));
            } else if metadata.file_type().is_symlink() {
                entries.push(json!({"path": relative, "type": "symlink", "target": fs::read_link(&path)?}));
            } else {
                entries.push(json!({"path": relative, "type": "other"}));
            }
        }
        Ok(())
    }
    let mut entries = Vec::new();
    visit(root, root, &mut entries)?;
    Ok(Value::Array(entries))
}

#[derive(Default)]
struct NonactivatingConsumer {
    commands: Vec<MountCommand>,
}

impl NonactivatingConsumer {
    fn receive(&mut self, command: MountCommand) {
        self.commands.push(command);
    }
}

fn exercise(probe: &Probe) {
    assert_eq!(probe.variant, "explicit-mode-directory");
    assert_eq!(probe.input("source_kind"), "\"directory\"");
    let root = probe.tmp.join("explicit-open-mode");
    fs::create_dir(&root).expect("create owned disposable root");
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let source_file = root.join("source-file");
        let source_directory = root.join("source-directory");
        let mountpoint = root.join("mountpoint");
        fs::write(&source_file, b"regular-file-control\n").unwrap();
        fs::create_dir(&source_directory).unwrap();
        fs::write(source_directory.join("marker.txt"), b"directory-control\n").unwrap();
        fs::create_dir(&mountpoint).unwrap();
        assert!(fs::symlink_metadata(&source_directory).unwrap().is_dir());
        assert!(fs::symlink_metadata(&source_file).unwrap().is_file());

        let args = vec![
            OsString::from("open"),
            OsString::from("--method"), OsString::from("veracrypt"),
            OsString::from("--mode"), OsString::from("privileged"),
            source_directory.as_os_str().to_owned(),
            mountpoint.as_os_str().to_owned(),
        ];
        let request = match Request::parse(&args) {
            Ok(request) => request,
            Err(error) => panic!("request preparation failed: {}", error.message),
        };
        let secrets = Secrets::default();
        let baseline = snapshot(&root).unwrap();
        probe.capture("prepare", "baseline", &baseline.to_string());
        let mut consumer = NonactivatingConsumer::default();

        // The returned command is recorded only; no core execution or adapter is invoked.
        let result = request.route(&secrets);
        let projection = match result {
            Err(error) => json!({"result": "error", "message": error.message}),
            Ok(Route::Storage(CommandAction::Mount(command))) => {
                consumer.receive(command);
                json!({"result": "storage-mount", "message": null})
            }
            Ok(Route::Storage(_)) => json!({"result": "other-storage-command", "message": null}),
            Ok(_) => json!({"result": "other-route", "message": null}),
        };
        probe.capture("route", "route-result", &projection.to_string());
        let expected = json!({"result": "error", "message": "--mode requires a regular file vault."});
        probe.check("mode-gate", &projection.to_string(), projection == expected);
        let handoffs = consumer.commands.len();
        probe.check("adapter-handoff", &json!(handoffs).to_string(), handoffs == 0);

        let after = snapshot(&root).unwrap();
        probe.check("unchanged-inputs", &after.to_string(), after == baseline);
    }));
    // Request, Secrets and recorder have been dropped before filesystem cleanup,
    // including when an observation panics.
    let cleanup = fs::remove_dir_all(&root);
    if let Err(error) = cleanup {
        panic!("owned disposable-root cleanup failed: {error}; prior observation failure: {}", outcome.is_err());
    }
    if let Err(payload) = outcome {
        resume_unwind(payload);
    }
}


#[test]
fn variant_78e94e16962e() {
    let probe = Probe::new("variant_78e94e16962e", "explicit-mode-directory", &[("source_kind", "\"directory\"")], &[("adapter-handoff", "route", "0", None), ("mode-gate", "route", "{\"message\":\"--mode requires a regular file vault.\",\"result\":\"error\"}", None), ("unchanged-inputs", "inspect-inputs", "{\"$output\":\"prepare.baseline\"}", Some("prepare.baseline"))]);
    exercise(&probe);
}
