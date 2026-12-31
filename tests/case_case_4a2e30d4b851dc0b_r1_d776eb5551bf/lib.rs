#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{ActiveVolume, PrivilegeMode, actions::Request};
use std::{env, ffi::OsString, fs, path::{Path, PathBuf}};
use std::os::unix::fs::MetadataExt;

fn js(s: &str) -> String { Probe::string(s) }
fn optional_path(p: &Option<PathBuf>) -> String {
    p.as_ref().map(|p| js(p.to_str().expect("UTF-8 fixture path"))).unwrap_or_else(|| "null".into())
}
fn optional_text(s: &Option<String>) -> String {
    s.as_ref().map(|s| js(s)).unwrap_or_else(|| "null".into())
}
// Independent snapshot encoding of every exported ActiveVolume field.
// Authority is encoded by its Debug name; this is not a session-output schema assertion.
fn row_json(v: &ActiveVolume) -> String {
    format!("{{\"method\":{},\"suspended\":{},\"backend\":{},\"privilege_mode\":{},\"source_path\":{},\"readonly\":{},\"mapper_name\":{},\"mapper_path\":{},\"mountpoint\":{},\"filesystem_type\":{}}}",
        js(&v.method), v.suspended, optional_text(&v.backend), js(&format!("{:?}", v.privilege_mode)),
        optional_path(&v.source_path), v.readonly, js(&v.mapper_name),
        js(v.mapper_path.to_str().expect("UTF-8 fixture path")), optional_path(&v.mountpoint), optional_text(&v.filesystem_type))
}
fn collection_json(rows: &[ActiveVolume]) -> String {
    format!("[{}]", rows.iter().map(row_json).collect::<Vec<_>>().join(","))
}
fn snapshot(root: &Path) -> String {
    fn walk(root: &Path, dir: &Path, entries: &mut Vec<String>) {
        let mut paths = fs::read_dir(dir).expect("read fixtures").map(|e| e.expect("entry").path()).collect::<Vec<_>>();
        paths.sort();
        for path in paths {
            let m = fs::symlink_metadata(&path).expect("fixture metadata");
            let kind = if m.is_dir() { "directory" } else if m.is_file() { "file" } else if m.file_type().is_symlink() { "symlink" } else { "other" };
            let bytes = if m.is_file() {
                format!("[{}]", fs::read(&path).expect("read fixture").iter().map(|b| b.to_string()).collect::<Vec<_>>().join(","))
            } else { "null".into() };
            let link = if m.file_type().is_symlink() { js(fs::read_link(&path).expect("link").to_str().expect("UTF-8 link")) } else { "null".into() };
            entries.push(format!("{{\"name\":{},\"type\":{},\"bytes\":{},\"link_target\":{},\"device\":{},\"inode\":{}}}",
                js(path.strip_prefix(root).expect("relative fixture").to_str().expect("UTF-8 name")), js(kind), bytes, link, m.dev(), m.ino()));
            if m.is_dir() { walk(root, &path, entries); }
        }
    }
    let mut entries = Vec::new();
    walk(root, root, &mut entries);
    format!("[{}]", entries.join(","))
}
struct Scratch { root: PathBuf, previous: PathBuf }
impl Drop for Scratch {
    fn drop(&mut self) {
        let restore = env::set_current_dir(&self.previous);
        let remove = fs::remove_dir_all(&self.root);
        if let Err(e) = restore.and(remove) {
            if std::thread::panicking() { eprintln!("Fixture cleanup failed: {e}"); }
            else { panic!("Fixture cleanup failed: {e}"); }
        }
    }
}
fn volume(suffix: &str) -> ActiveVolume {
    ActiveVolume {
        method: "fixture".into(), suspended: false, backend: None,
        privilege_mode: PrivilegeMode::Privileged,
        source_path: Some(PathBuf::from(format!("source-{suffix}"))), readonly: false,
        mapper_name: format!("map-{suffix}"), mapper_path: PathBuf::from(format!("mapper-{suffix}")),
        mountpoint: Some(PathBuf::from(format!("mount-{suffix}"))), filesystem_type: None,
    }
}
fn exercise(probe: &Probe) {
    let root = probe.tmp.join("session-refusal");
    fs::create_dir(&root).expect("create private fixture directory");
    let _scratch = Scratch { root: root.clone(), previous: env::current_dir().expect("current directory") };
    env::set_current_dir(&root).expect("enter private fixture directory");
    for name in ["shared", "source-a", "source-b", "mount-a", "mount-b", "mapper-a", "mapper-b"] {
        fs::write(name, format!("{name}\n")).expect("create fixture");
    }
    let names = ["shared", "source-a", "source-b", "mount-a", "mount-b", "mapper-a", "mapper-b"];
    let identities = names.iter().map(|p| { let m = fs::metadata(p).expect("metadata"); (m.dev(), m.ino()) }).collect::<Vec<_>>();
    for i in 0..identities.len() { for j in 0..i { assert_ne!(identities[i], identities[j], "distinct fixture inodes"); } }
    let mut a = volume("a");
    let mut b = volume("b");
    let canonical = match probe.variant {
        "empty-collection" => vec![],
        "unrelated-row" => vec![a],
        "same-field-ambiguity" => { a.source_path = Some("shared".into()); b.source_path = Some("shared".into()); vec![a, b] },
        "cross-field-ambiguity" => { a.source_path = Some("shared".into()); b.mountpoint = Some("shared".into()); vec![a, b] },
        _ => panic!("Unassigned variant"),
    };
    // Production cli.rs:196,212 passes &[OsString] to this public parser.
    let args = [OsString::from("session"), OsString::from("status"), OsString::from("shared")];
    let request = Request::parse(&args).unwrap_or_else(|_| panic!("Fixture request parsing failed before sessions"));
    assert_eq!(request.paths, vec![PathBuf::from("status"), PathBuf::from("shared")]);
    let baseline_collection = collection_json(&canonical);
    let baseline_files = snapshot(&root);
    probe.capture("baseline", "collection", &baseline_collection);
    probe.capture("baseline", "files", &baseline_files);
    let result = request.sessions(canonical.clone());
    let (refused, reason, status) = match result {
        Err(error) => (true, error.message, "null".to_string()),
        Ok(text) => (false, String::new(), js(&text)),
    };
    probe.check("refused", &refused.to_string(), refused);
    let reason_json = js(&reason);
    let expected_reason = match probe.variant {
        "empty-collection" | "unrelated-row" => "Target is untracked.",
        _ => "Ambiguous session target.",
    };
    probe.check("refusal-reason", &reason_json, reason == expected_reason);
    probe.check("no-status-result", &status, status == "null");
    let after_collection = collection_json(&canonical);
    probe.check("collection-preserved", &after_collection, after_collection == baseline_collection);
    let after_files = snapshot(&root);
    probe.check("files-preserved", &after_files, after_files == baseline_files);
}


#[test]
fn variant_9b82d835ba5f() {
    let probe = Probe::new("variant_9b82d835ba5f", "cross-field-ambiguity", &[("collection_shape", "\"cross-field\""), ("rows", "[{\"overrides\":{\"source_path\":\"shared\"},\"row\":\"A\"},{\"overrides\":{\"mountpoint\":\"shared\"},\"row\":\"B\"}]")], &[("collection-preserved", "inspect-state", "{\"$output\":\"baseline.collection\"}", Some("baseline.collection")), ("files-preserved", "inspect-state", "{\"$output\":\"baseline.files\"}", Some("baseline.files")), ("no-status-result", "match-target", "null", None), ("refusal-reason", "match-target", "\"Ambiguous session target.\"", None), ("refused", "match-target", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_bc42ddc488bf() {
    let probe = Probe::new("variant_bc42ddc488bf", "empty-collection", &[("collection_shape", "\"empty\""), ("rows", "[]")], &[("collection-preserved", "inspect-state", "{\"$output\":\"baseline.collection\"}", Some("baseline.collection")), ("files-preserved", "inspect-state", "{\"$output\":\"baseline.files\"}", Some("baseline.files")), ("no-status-result", "match-target", "null", None), ("refusal-reason", "match-target", "\"Target is untracked.\"", None), ("refused", "match-target", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_f8af6a010410() {
    let probe = Probe::new("variant_f8af6a010410", "same-field-ambiguity", &[("collection_shape", "\"same-field\""), ("rows", "[{\"overrides\":{\"source_path\":\"shared\"},\"row\":\"A\"},{\"overrides\":{\"source_path\":\"shared\"},\"row\":\"B\"}]")], &[("collection-preserved", "inspect-state", "{\"$output\":\"baseline.collection\"}", Some("baseline.collection")), ("files-preserved", "inspect-state", "{\"$output\":\"baseline.files\"}", Some("baseline.files")), ("no-status-result", "match-target", "null", None), ("refusal-reason", "match-target", "\"Ambiguous session target.\"", None), ("refused", "match-target", "true", None)]);
    exercise(&probe);
}

#[test]
fn variant_252d69810974() {
    let probe = Probe::new("variant_252d69810974", "unrelated-row", &[("collection_shape", "\"unrelated\""), ("rows", "[{\"overrides\":{},\"row\":\"A\"}]")], &[("collection-preserved", "inspect-state", "{\"$output\":\"baseline.collection\"}", Some("baseline.collection")), ("files-preserved", "inspect-state", "{\"$output\":\"baseline.files\"}", Some("baseline.files")), ("no-status-result", "match-target", "null", None), ("refusal-reason", "match-target", "\"Target is untracked.\"", None), ("refused", "match-target", "true", None)]);
    exercise(&probe);
}
