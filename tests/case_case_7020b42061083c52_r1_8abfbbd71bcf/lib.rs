#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{actions::Request, ActiveVolume, PrivilegeMode};
use std::{collections::BTreeMap, ffi::OsString, fs, io, os::unix::fs::MetadataExt, path::{Path, PathBuf}, panic::{catch_unwind, AssertUnwindSafe, resume_unwind}};

#[derive(Debug, PartialEq)]
enum Json { Null, Bool(bool), Number(String), String(String), Array(Vec<Json>), Object(BTreeMap<String, Json>) }
struct Parser<'a> { text: &'a str, at: usize }
impl<'a> Parser<'a> {
    fn ws(&mut self) { while self.text.as_bytes().get(self.at).is_some_and(|c| matches!(c, b' ' | b'\n' | b'\r' | b'\t')) { self.at += 1; } }
    fn eat(&mut self, c: u8) { self.ws(); assert_eq!(self.text.as_bytes().get(self.at), Some(&c), "Malformed JSON"); self.at += 1; }
    fn hex(&mut self) -> u16 { let end = self.at + 4; let s = self.text.get(self.at..end).expect("Truncated JSON escape"); let n = u16::from_str_radix(s, 16).expect("Invalid JSON escape"); self.at = end; n }
    fn string(&mut self) -> String {
        self.eat(b'"'); let mut out = String::new();
        loop {
            let c = self.text[self.at..].chars().next().expect("Unterminated JSON string"); self.at += c.len_utf8();
            match c {
                '"' => return out,
                '\\' => {
                    let e = *self.text.as_bytes().get(self.at).expect("Truncated escape"); self.at += 1;
                    match e {
                        b'"' => out.push('"'), b'\\' => out.push('\\'), b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'), b'f' => out.push('\u{c}'), b'n' => out.push('\n'), b'r' => out.push('\r'), b't' => out.push('\t'),
                        b'u' => {
                            let high = self.hex();
                            let scalar = if (0xd800..=0xdbff).contains(&high) {
                                assert!(self.text[self.at..].starts_with("\\u")); self.at += 2;
                                let low = self.hex(); assert!((0xdc00..=0xdfff).contains(&low));
                                0x10000 + (((high as u32) - 0xd800) << 10) + (low as u32 - 0xdc00)
                            } else { high as u32 };
                            out.push(char::from_u32(scalar).expect("Invalid Unicode scalar"));
                        },
                        _ => panic!("Invalid JSON escape"),
                    }
                },
                c if (c as u32) < 32 => panic!("Unescaped JSON control"),
                c => out.push(c),
            }
        }
    }
    fn value(&mut self) -> Json {
        self.ws(); let c = *self.text.as_bytes().get(self.at).expect("Missing JSON value");
        match c {
            b'"' => Json::String(self.string()),
            b'[' => {
                self.at += 1; self.ws(); let mut a = Vec::new();
                if self.text.as_bytes().get(self.at) != Some(&b']') {
                    loop { a.push(self.value()); self.ws(); if self.text.as_bytes().get(self.at) != Some(&b',') { break; } self.at += 1; }
                }
                self.eat(b']'); Json::Array(a)
            },
            b'{' => {
                self.at += 1; self.ws(); let mut o = BTreeMap::new();
                if self.text.as_bytes().get(self.at) != Some(&b'}') {
                    loop { let key = self.string(); self.eat(b':'); assert!(o.insert(key, self.value()).is_none(), "Duplicate JSON key"); self.ws(); if self.text.as_bytes().get(self.at) != Some(&b',') { break; } self.at += 1; }
                }
                self.eat(b'}'); Json::Object(o)
            },
            b'n' | b't' | b'f' => {
                let (word, value) = match c { b'n' => ("null", Json::Null), b't' => ("true", Json::Bool(true)), _ => ("false", Json::Bool(false)) };
                assert!(self.text[self.at..].starts_with(word)); self.at += word.len(); value
            },
            b'-' | b'0'..=b'9' => {
                let start = self.at;
                if c == b'-' { self.at += 1; }
                match self.text.as_bytes().get(self.at) {
                    Some(b'0') => self.at += 1,
                    Some(b'1'..=b'9') => { self.at += 1; while self.text.as_bytes().get(self.at).is_some_and(u8::is_ascii_digit) { self.at += 1; } },
                    _ => panic!("Invalid JSON number"),
                }
                if self.text.as_bytes().get(self.at) == Some(&b'.') { self.at += 1; let begin = self.at; while self.text.as_bytes().get(self.at).is_some_and(u8::is_ascii_digit) { self.at += 1; } assert!(self.at > begin); }
                if matches!(self.text.as_bytes().get(self.at), Some(b'e' | b'E')) { self.at += 1; if matches!(self.text.as_bytes().get(self.at), Some(b'+' | b'-')) { self.at += 1; } let begin = self.at; while self.text.as_bytes().get(self.at).is_some_and(u8::is_ascii_digit) { self.at += 1; } assert!(self.at > begin); }
                Json::Number(self.text[start..self.at].to_owned())
            },
            _ => panic!("Invalid JSON value"),
        }
    }
}
fn parse(text: &str) -> Json { let mut p = Parser { text, at: 0 }; let result = p.value(); p.ws(); assert_eq!(p.at, text.len(), "Trailing JSON data"); result }
fn string_field<'a>(o: &'a BTreeMap<String, Json>, key: &str) -> &'a str { match o.get(key) { Some(Json::String(s)) => s, _ => panic!("Missing or non-string field: {key}") } }
fn path_json(p: &Path) -> String { Probe::string(p.to_str().expect("Fixture path is not UTF-8")) }
fn optional_path(p: Option<&Path>) -> String { p.map(path_json).unwrap_or_else(|| "null".into()) }
fn optional_text(s: Option<&str>) -> String { s.map(Probe::string).unwrap_or_else(|| "null".into()) }
fn mode_name(mode: PrivilegeMode) -> &'static str { match mode { PrivilegeMode::Unprivileged => "Unprivileged", PrivilegeMode::Privileged => "Privileged", PrivilegeMode::Unknown => "Unknown" } }
fn records_snapshot(rows: &[ActiveVolume]) -> String {
    let items: Vec<String> = rows.iter().map(|r| format!(
        "{{\"method\":{},\"suspended\":{},\"backend\":{},\"privilege_mode\":{},\"source_path\":{},\"readonly\":{},\"mapper_name\":{},\"mapper_path\":{},\"mountpoint\":{},\"filesystem_type\":{}}}",
        Probe::string(&r.method), r.suspended, optional_text(r.backend.as_deref()), Probe::string(mode_name(r.privilege_mode)), optional_path(r.source_path.as_deref()), r.readonly, Probe::string(&r.mapper_name), path_json(&r.mapper_path), optional_path(r.mountpoint.as_deref()), optional_text(r.filesystem_type.as_deref())
    )).collect();
    format!("[{}]", items.join(","))
}
fn file_snapshot(root: &Path) -> String {
    let items: Vec<String> = ["a.img", "b.img", "decoy.img", "alias.img"].into_iter().map(|name| {
        let p = root.join(name);
        match fs::symlink_metadata(&p) {
            Ok(m) => {
                assert!(m.is_file(), "Fixture file changed type");
                let bytes = fs::read(&p).expect("Read fixture snapshot");
                let bytes = bytes.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
                format!("{{\"name\":{},\"exists\":true,\"bytes\":[{}],\"device\":{},\"inode\":{},\"mode\":{},\"links\":{}}}", Probe::string(name), bytes, m.dev(), m.ino(), m.mode(), m.nlink())
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => format!("{{\"name\":{},\"exists\":false}}", Probe::string(name)),
            Err(e) => panic!("Snapshot metadata failed: {e}"),
        }
    }).collect();
    format!("[{}]", items.join(","))
}
fn record(root: &Path, label: &str, image: &str) -> ActiveVolume {
    ActiveVolume { method: "veracrypt".into(), suspended: false, backend: Some("display-only".into()), privilege_mode: PrivilegeMode::Unprivileged,
        source_path: Some(root.join(image)), readonly: false, mapper_name: format!("mapper-{label}"), mapper_path: root.join(format!("mapper-{label}")),
        mountpoint: Some(root.join(format!("mount-{label}"))), filesystem_type: None }
}
fn tuple_matches(o: &BTreeMap<String, Json>, r: &ActiveVolume) -> bool {
    o.get("source_path") == Some(&parse(&optional_path(r.source_path.as_deref()))) &&
    o.get("mountpoint") == Some(&parse(&optional_path(r.mountpoint.as_deref()))) &&
    o.get("mapper_path") == Some(&parse(&path_json(&r.mapper_path))) &&
    string_field(o, "mapper_name") == r.mapper_name
}
fn exercise(probe: &Probe) {
    let root = probe.tmp.join("session-target-workspace");
    fs::create_dir(&root).expect("Create private workspace");
    let root = fs::canonicalize(&root).expect("Resolve private workspace");
    let original_cwd = std::env::current_dir().expect("Read working directory");
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        std::env::set_current_dir(&root).expect("Enter private workspace");
        let route = match probe.input("route") {
            "\"source\"" => "source", "\"mountpoint\"" => "mountpoint", "\"mapper-path\"" => "mapper-path", "\"mapper-name\"" => "mapper-name", "\"inode\"" => "inode", _ => panic!("Unexpected route"),
        };
        let count = match probe.input("match_count") { "0" => 0, "1" => 1, "2" => 2, _ => panic!("Unexpected match count") };
        fs::write(root.join("a.img"), b"alpha-v1\n").expect("Write a");
        fs::write(root.join("b.img"), b"beta-v1\n").expect("Write b");
        fs::write(root.join("decoy.img"), b"decoy-v1\n").expect("Write decoy");
        fs::hard_link(root.join("a.img"), root.join("alias.img")).expect("Create alias hard link");
        let a = record(&root, "a", "a.img"); let mut b = record(&root, "b", "b.img"); let d = record(&root, "decoy", "decoy.img");
        if count == 2 {
            match route {
                "source" => b.source_path = a.source_path.clone(),
                "mountpoint" => b.mountpoint = a.mountpoint.clone(),
                "mapper-path" => b.mapper_path = a.mapper_path.clone(),
                "mapper-name" => b.mapper_name = a.mapper_name.clone(),
                "inode" => { fs::remove_file(root.join("b.img")).expect("Replace b"); fs::hard_link(root.join("a.img"), root.join("b.img")).expect("Link b"); },
                _ => unreachable!(),
            }
        }
        let target = match route {
            "source" => root.join("a.img"), "mountpoint" => root.join("mount-a"), "mapper-path" => root.join("mapper-a"), "mapper-name" => PathBuf::from("mapper-a"), "inode" => root.join("alias.img"), _ => unreachable!(),
        };
        for name in ["mount-a", "mount-b", "mount-decoy", "mapper-a", "mapper-b", "mapper-decoy"] { assert!(!root.join(name).try_exists().expect("Inspect nonexistent identity path")); }
        let ma = fs::metadata(root.join("a.img")).unwrap(); let mb = fs::metadata(root.join("b.img")).unwrap(); let md = fs::metadata(root.join("decoy.img")).unwrap(); let alias = fs::metadata(root.join("alias.img")).unwrap();
        assert_eq!((ma.dev(), ma.ino()), (alias.dev(), alias.ino()));
        assert_eq!((ma.dev(), ma.ino()) == (mb.dev(), mb.ino()), route == "inode" && count == 2);
        assert_ne!((ma.dev(), ma.ino()), (md.dev(), md.ino()));
        assert_ne!(a.mapper_name, d.mapper_name);
        if route == "mountpoint" { assert_ne!(a.mapper_name, b.mapper_name); } else { assert_ne!(a.mountpoint, b.mountpoint); }
        let rows = if count == 0 { vec![d] } else { vec![d, a, b] };
        let before_records = records_snapshot(&rows); let before_files = file_snapshot(&root);
        probe.capture("prepare-and-snapshot", "records_before", &before_records);
        probe.capture("prepare-and-snapshot", "files_before", &before_files);
        let args = vec![OsString::from("session"), OsString::from("status"), target.into_os_string(), OsString::from("--json")];
        let req = Request::parse(&args).unwrap_or_else(|e| panic!("Request construction failed: {}", e.message));
        assert_eq!(req.paths.len(), 2); assert!(req.has("json"));
        let result = req.sessions(rows.clone());
        let actual = match result {
            Err(e) => {
                probe.capture("resolve-target", "raw-result", &format!("{{\"error\":{}}}", Probe::string(&e.message)));
                format!("{{\"kind\":\"error\",\"message\":{}}}", Probe::string(&e.message))
            },
            Ok(raw) => {
                probe.capture("resolve-target", "raw-result", &format!("{{\"ok\":{}}}", Probe::string(&raw)));
                let object = match parse(&raw) { Json::Object(o) => o, _ => panic!("Single-target result must be an object") };
                let identities: Vec<&str> = rows.iter().enumerate().filter(|(_, r)| tuple_matches(&object, r)).map(|(i, _)| if count == 0 { "D" } else { ["D", "A", "B"][i] }).collect();
                assert_eq!(identities.len(), 1, "Unidentified or ambiguous returned identity");
                format!("{{\"kind\":\"selected\",\"record\":{}}}", Probe::string(identities[0]))
            },
        };
        let after_records = records_snapshot(&rows); let after_files = file_snapshot(&root);
        probe.check("target-result", &actual, parse(&actual) == parse(&probe.expected("target-result")));
        probe.check("records-unchanged", &after_records, parse(&after_records) == parse(&before_records));
        probe.check("files-unchanged", &after_files, parse(&after_files) == parse(&before_files));
    }));
    let restored = std::env::set_current_dir(&original_cwd);
    let removed = fs::remove_dir_all(&root);
    restored.expect("Restore original working directory");
    removed.expect("Remove owned disposable workspace");
    if let Err(payload) = outcome { resume_unwind(payload); }
}


#[test]
fn variant_8e1e5fd9cd10() {
    let probe = Probe::new("variant_8e1e5fd9cd10", "inode-many", &[("match_count", "2"), ("route", "\"inode\"")], &[("files-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.files_before\"}", Some("prepare-and-snapshot.files_before")), ("records-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.records_before\"}", Some("prepare-and-snapshot.records_before")), ("target-result", "resolve-target", "{\"kind\":\"error\",\"message\":\"Ambiguous session target.\"}", None)]);
    exercise(&probe);
}

#[test]
fn variant_10aff9a535d0() {
    let probe = Probe::new("variant_10aff9a535d0", "inode-one", &[("match_count", "1"), ("route", "\"inode\"")], &[("files-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.files_before\"}", Some("prepare-and-snapshot.files_before")), ("records-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.records_before\"}", Some("prepare-and-snapshot.records_before")), ("target-result", "resolve-target", "{\"kind\":\"selected\",\"record\":\"A\"}", None)]);
    exercise(&probe);
}

#[test]
fn variant_c3f377f8152e() {
    let probe = Probe::new("variant_c3f377f8152e", "inode-zero", &[("match_count", "0"), ("route", "\"inode\"")], &[("files-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.files_before\"}", Some("prepare-and-snapshot.files_before")), ("records-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.records_before\"}", Some("prepare-and-snapshot.records_before")), ("target-result", "resolve-target", "{\"kind\":\"error\",\"message\":\"Target is untracked.\"}", None)]);
    exercise(&probe);
}

#[test]
fn variant_ef2aeb8cc0ac() {
    let probe = Probe::new("variant_ef2aeb8cc0ac", "mapper-name-many", &[("match_count", "2"), ("route", "\"mapper-name\"")], &[("files-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.files_before\"}", Some("prepare-and-snapshot.files_before")), ("records-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.records_before\"}", Some("prepare-and-snapshot.records_before")), ("target-result", "resolve-target", "{\"kind\":\"error\",\"message\":\"Ambiguous session target.\"}", None)]);
    exercise(&probe);
}

#[test]
fn variant_0f9f5eed7abb() {
    let probe = Probe::new("variant_0f9f5eed7abb", "mapper-name-one", &[("match_count", "1"), ("route", "\"mapper-name\"")], &[("files-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.files_before\"}", Some("prepare-and-snapshot.files_before")), ("records-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.records_before\"}", Some("prepare-and-snapshot.records_before")), ("target-result", "resolve-target", "{\"kind\":\"selected\",\"record\":\"A\"}", None)]);
    exercise(&probe);
}

#[test]
fn variant_bd7534724561() {
    let probe = Probe::new("variant_bd7534724561", "mapper-name-zero", &[("match_count", "0"), ("route", "\"mapper-name\"")], &[("files-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.files_before\"}", Some("prepare-and-snapshot.files_before")), ("records-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.records_before\"}", Some("prepare-and-snapshot.records_before")), ("target-result", "resolve-target", "{\"kind\":\"error\",\"message\":\"Target is untracked.\"}", None)]);
    exercise(&probe);
}

#[test]
fn variant_cc8df09e8aa4() {
    let probe = Probe::new("variant_cc8df09e8aa4", "mapper-path-many", &[("match_count", "2"), ("route", "\"mapper-path\"")], &[("files-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.files_before\"}", Some("prepare-and-snapshot.files_before")), ("records-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.records_before\"}", Some("prepare-and-snapshot.records_before")), ("target-result", "resolve-target", "{\"kind\":\"error\",\"message\":\"Ambiguous session target.\"}", None)]);
    exercise(&probe);
}

#[test]
fn variant_8d186aa90e1b() {
    let probe = Probe::new("variant_8d186aa90e1b", "mapper-path-one", &[("match_count", "1"), ("route", "\"mapper-path\"")], &[("files-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.files_before\"}", Some("prepare-and-snapshot.files_before")), ("records-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.records_before\"}", Some("prepare-and-snapshot.records_before")), ("target-result", "resolve-target", "{\"kind\":\"selected\",\"record\":\"A\"}", None)]);
    exercise(&probe);
}

#[test]
fn variant_491c121b9786() {
    let probe = Probe::new("variant_491c121b9786", "mapper-path-zero", &[("match_count", "0"), ("route", "\"mapper-path\"")], &[("files-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.files_before\"}", Some("prepare-and-snapshot.files_before")), ("records-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.records_before\"}", Some("prepare-and-snapshot.records_before")), ("target-result", "resolve-target", "{\"kind\":\"error\",\"message\":\"Target is untracked.\"}", None)]);
    exercise(&probe);
}

#[test]
fn variant_ecf89fb49c39() {
    let probe = Probe::new("variant_ecf89fb49c39", "mountpoint-many", &[("match_count", "2"), ("route", "\"mountpoint\"")], &[("files-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.files_before\"}", Some("prepare-and-snapshot.files_before")), ("records-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.records_before\"}", Some("prepare-and-snapshot.records_before")), ("target-result", "resolve-target", "{\"kind\":\"error\",\"message\":\"Ambiguous session target.\"}", None)]);
    exercise(&probe);
}

#[test]
fn variant_7676c2afadf8() {
    let probe = Probe::new("variant_7676c2afadf8", "mountpoint-one", &[("match_count", "1"), ("route", "\"mountpoint\"")], &[("files-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.files_before\"}", Some("prepare-and-snapshot.files_before")), ("records-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.records_before\"}", Some("prepare-and-snapshot.records_before")), ("target-result", "resolve-target", "{\"kind\":\"selected\",\"record\":\"A\"}", None)]);
    exercise(&probe);
}

#[test]
fn variant_131b07188cfe() {
    let probe = Probe::new("variant_131b07188cfe", "mountpoint-zero", &[("match_count", "0"), ("route", "\"mountpoint\"")], &[("files-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.files_before\"}", Some("prepare-and-snapshot.files_before")), ("records-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.records_before\"}", Some("prepare-and-snapshot.records_before")), ("target-result", "resolve-target", "{\"kind\":\"error\",\"message\":\"Target is untracked.\"}", None)]);
    exercise(&probe);
}

#[test]
fn variant_d1ae352efc62() {
    let probe = Probe::new("variant_d1ae352efc62", "source-many", &[("match_count", "2"), ("route", "\"source\"")], &[("files-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.files_before\"}", Some("prepare-and-snapshot.files_before")), ("records-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.records_before\"}", Some("prepare-and-snapshot.records_before")), ("target-result", "resolve-target", "{\"kind\":\"error\",\"message\":\"Ambiguous session target.\"}", None)]);
    exercise(&probe);
}

#[test]
fn variant_bbe23121ca7b() {
    let probe = Probe::new("variant_bbe23121ca7b", "source-one", &[("match_count", "1"), ("route", "\"source\"")], &[("files-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.files_before\"}", Some("prepare-and-snapshot.files_before")), ("records-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.records_before\"}", Some("prepare-and-snapshot.records_before")), ("target-result", "resolve-target", "{\"kind\":\"selected\",\"record\":\"A\"}", None)]);
    exercise(&probe);
}

#[test]
fn variant_dddb6d21a261() {
    let probe = Probe::new("variant_dddb6d21a261", "source-zero", &[("match_count", "0"), ("route", "\"source\"")], &[("files-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.files_before\"}", Some("prepare-and-snapshot.files_before")), ("records-unchanged", "resolve-target", "{\"$output\":\"prepare-and-snapshot.records_before\"}", Some("prepare-and-snapshot.records_before")), ("target-result", "resolve-target", "{\"kind\":\"error\",\"message\":\"Target is untracked.\"}", None)]);
    exercise(&probe);
}
