#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{ActiveVolume, PrivilegeMode};
use lurker_core::actions::Request;
use std::{collections::BTreeMap, ffi::OsString, fs, path::Path, panic::{catch_unwind, AssertUnwindSafe, resume_unwind}};

#[derive(Clone, Debug, PartialEq, Eq)]
enum J { Null, Bool(bool), Num(String), Str(String), Arr(Vec<J>), Obj(BTreeMap<String,J>) }
impl J {
    fn json(&self) -> String {
        match self {
            J::Null => "null".into(), J::Bool(b) => b.to_string(), J::Num(n) => n.clone(),
            J::Str(s) => Probe::string(s),
            J::Arr(a) => format!("[{}]", a.iter().map(J::json).collect::<Vec<_>>().join(",")),
            J::Obj(o) => format!("{{{}}}", o.iter().map(|(k,v)| format!("{}:{}",Probe::string(k),v.json())).collect::<Vec<_>>().join(",")),
        }
    }
    fn get(&self, key: &str) -> J {
        match self { J::Obj(o) => o.get(key).cloned().unwrap_or(J::Null), _ => J::Null }
    }
}
fn s(v: &str) -> J { J::Str(v.into()) }
fn obj(entries: Vec<(&str,J)>) -> J {
    J::Obj(entries.into_iter().map(|(k,v)|(k.into(),v)).collect())
}
fn strings(items: Vec<&str>) -> J { J::Arr(items.into_iter().map(s).collect()) }

// Independent JSON decoding for observations; no additional Cargo dependency.
struct Decoder { chars: Vec<char>, pos: usize }
impl Decoder {
    fn ws(&mut self) { while self.chars.get(self.pos).is_some_and(|c| matches!(c,' '| '\n' | '\r' | '\t')) { self.pos += 1; } }
    fn take(&mut self) -> Result<char,()> { let c = *self.chars.get(self.pos).ok_or(())?; self.pos += 1; Ok(c) }
    fn want(&mut self, c: char) -> Result<(),()> { if self.take()? == c { Ok(()) } else { Err(()) } }
    fn hex(&mut self) -> Result<u32,()> {
        let mut n = 0;
        for _ in 0..4 { n = n * 16 + self.take()?.to_digit(16).ok_or(())?; }
        Ok(n)
    }
    fn string(&mut self) -> Result<String,()> {
        self.want('"')?;
        let mut out = String::new();
        loop {
            let c = self.take()?;
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let escaped = self.take()?;
                    match escaped {
                        '"' | '\\' | '/' => out.push(escaped),
                        'b' => out.push('\u{0008}'), 'f' => out.push('\u{000c}'),
                        'n' => out.push('\n'), 'r' => out.push('\r'), 't' => out.push('\t'),
                        'u' => {
                            let mut n = self.hex()?;
                            if (0xd800..=0xdbff).contains(&n) {
                                self.want('\\')?; self.want('u')?;
                                let low = self.hex()?;
                                if !(0xdc00..=0xdfff).contains(&low) { return Err(()); }
                                n = 0x10000 + ((n-0xd800)<<10) + low-0xdc00;
                            }
                            out.push(char::from_u32(n).ok_or(())?);
                        }
                        _ => return Err(()),
                    }
                }
                c if c < '\u{0020}' => return Err(()),
                c => out.push(c),
            }
        }
    }
    fn literal(&mut self, word: &str, value: J) -> Result<J,()> {
        for c in word.chars() { self.want(c)?; }
        Ok(value)
    }
    fn value(&mut self) -> Result<J,()> {
        self.ws();
        match *self.chars.get(self.pos).ok_or(())? {
            '"' => Ok(J::Str(self.string()?)),
            'n' => self.literal("null",J::Null),
            't' => self.literal("true",J::Bool(true)),
            'f' => self.literal("false",J::Bool(false)),
            '[' => {
                self.pos += 1; self.ws(); let mut a = vec![];
                if self.chars.get(self.pos) == Some(&']') { self.pos += 1; return Ok(J::Arr(a)); }
                loop {
                    a.push(self.value()?); self.ws();
                    match self.take()? { ']' => return Ok(J::Arr(a)), ',' => (), _ => return Err(()) }
                }
            }
            '{' => {
                self.pos += 1; self.ws(); let mut o = BTreeMap::new();
                if self.chars.get(self.pos) == Some(&'}') { self.pos += 1; return Ok(J::Obj(o)); }
                loop {
                    self.ws(); let key = self.string()?; self.ws(); self.want(':')?;
                    let value = self.value()?;
                    if o.insert(key,value).is_some() { return Err(()); }
                    self.ws();
                    match self.take()? { '}' => return Ok(J::Obj(o)), ',' => (), _ => return Err(()) }
                }
            }
            '-' | '0'..='9' => {
                let start = self.pos;
                if self.chars.get(self.pos) == Some(&'-') { self.pos += 1; }
                match self.take()? {
                    '0' => (),
                    '1'..='9' => while self.chars.get(self.pos).is_some_and(char::is_ascii_digit) { self.pos += 1; },
                    _ => return Err(()),
                }
                if self.chars.get(self.pos) == Some(&'.') {
                    self.pos += 1; let before = self.pos;
                    while self.chars.get(self.pos).is_some_and(char::is_ascii_digit) { self.pos += 1; }
                    if before == self.pos { return Err(()); }
                }
                if self.chars.get(self.pos).is_some_and(|c| matches!(c,'e'|'E')) {
                    self.pos += 1;
                    if self.chars.get(self.pos).is_some_and(|c| matches!(c,'+'|'-')) { self.pos += 1; }
                    let before = self.pos;
                    while self.chars.get(self.pos).is_some_and(char::is_ascii_digit) { self.pos += 1; }
                    if before == self.pos { return Err(()); }
                }
                Ok(J::Num(self.chars[start..self.pos].iter().collect()))
            }
            _ => Err(()),
        }
    }
}
fn decode(text: &str) -> Result<J,()> {
    let mut d = Decoder { chars: text.chars().collect(), pos: 0 };
    let value = d.value()?; d.ws();
    if d.pos == d.chars.len() { Ok(value) } else { Err(()) }
}
fn check(probe: &Probe, id: &str, actual: J) {
    let expected = decode(&probe.expected(id)).expect("invalid expected JSON");
    probe.check(id,&actual.json(),actual == expected);
}
fn path(p: &Path) -> J { s(p.to_str().expect("synthetic path must be expressible as JSON")) }
fn optional_path(p: &Option<std::path::PathBuf>) -> J { p.as_ref().map_or(J::Null,|p|path(p)) }
fn optional_string(v: &Option<String>) -> J { v.as_ref().map_or(J::Null,|v|s(v)) }
fn record(v: &ActiveVolume) -> J {
    obj(vec![
        ("method",s(&v.method)),("suspended",J::Bool(v.suspended)),
        ("backend",optional_string(&v.backend)),("privilege_mode",s(v.privilege_mode.as_str())),
        ("source_path",optional_path(&v.source_path)),("readonly",J::Bool(v.readonly)),
        ("mapper_name",s(&v.mapper_name)),("mapper_path",path(&v.mapper_path)),
        ("mountpoint",optional_path(&v.mountpoint)),("filesystem_type",optional_string(&v.filesystem_type)),
    ])
}
fn entries(root: &Path, current: &Path, out: &mut Vec<J>) {
    let mut children = fs::read_dir(current).unwrap().map(|e|e.unwrap().path()).collect::<Vec<_>>();
    children.sort();
    for child in children {
        let meta = fs::symlink_metadata(&child).unwrap();
        let name = path(child.strip_prefix(root).unwrap());
        let kind;
        let contents;
        if meta.is_file() {
            kind = "file";
            contents = J::Arr(fs::read(&child).unwrap().into_iter().map(|b|J::Num(b.to_string())).collect());
        } else if meta.is_dir() { kind = "directory"; contents = J::Null; }
        else if meta.file_type().is_symlink() { kind = "symlink"; contents = path(&fs::read_link(&child).unwrap()); }
        else { kind = "other"; contents = J::Null; }
        out.push(obj(vec![("name",name),("type",s(kind)),("contents",contents)]));
        if meta.is_dir() { entries(root,&child,out); }
    }
}
fn snapshot(root: &Path, retained: &[ActiveVolume]) -> J {
    let mut files = vec![]; entries(root,root,&mut files);
    obj(vec![("records",J::Arr(retained.iter().map(record).collect())),("entries",J::Arr(files))])
}
fn identity(row: &J, retained: &[ActiveVolume]) -> &'static str {
    for (i,v) in retained.iter().enumerate() {
        if row.get("source_path") == optional_path(&v.source_path)
            || row.get("mapper_name") == s(&v.mapper_name)
            || row.get("mapper_path") == path(&v.mapper_path) {
            return if i == 0 { "a" } else { "b" };
        }
    }
    "unrecognized"
}

fn exercise(probe: &Probe) {
    let (json, population, target) = match probe.variant {
        "json-empty" => (true,0,false), "json-one" => (true,1,false),
        "json-many" => (true,2,false), "json-target" => (true,2,true),
        "text-empty" => (false,0,false), "text-one" => (false,1,false),
        "text-many" => (false,2,false), "text-target" => (false,2,true),
        _ => panic!("unassigned variant"),
    };
    let root = probe.tmp.join("session-view");
    fs::create_dir(&root).unwrap();
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        fs::write(root.join("source-a"),b"session-a-marker\n").unwrap();
        fs::write(root.join("source-b"),b"session-b-marker\n").unwrap();
        fs::create_dir(root.join("point-a")).unwrap();
        fs::create_dir(root.join("point-b")).unwrap();
        let retained = ["a","b"].into_iter().enumerate().map(|(i,id)| ActiveVolume {
            method: "luks2".into(), suspended: false, backend: Some("lurker-luks".into()),
            privilege_mode: PrivilegeMode::Unprivileged,
            source_path: Some(root.join(format!("source-{id}"))), readonly: false,
            mapper_name: format!("mapper-{id}"), mapper_path: root.join(format!("mapper-{id}")),
            mountpoint: if i == 0 { None } else { Some(root.join("point-b")) },
            filesystem_type: Some("btrfs".into()),
        }).collect::<Vec<_>>();
        let mut args = vec![OsString::from("session")];
        if target { args.push("status".into()); args.push(root.join("source-b").into_os_string()); }
        else { args.push("list".into()); }
        if json { args.push("--json".into()); }
        let request = Request::parse(&args).expect("session request construction failed");
        let baseline = snapshot(&root,&retained);
        probe.capture("prepare","baseline",&baseline.json());
        let result = request.sessions(retained[..population].to_vec());
        let evidence = match &result {
            Ok(text) => obj(vec![("ok",J::Bool(true)),("text",s(text))]),
            Err(e) => obj(vec![("ok",J::Bool(false)),("message",s(&e.message))]),
        };
        probe.capture("render","result",&evidence.json());
        let rendered_checks = catch_unwind(AssertUnwindSafe(|| {
            let parsed = if json { result.as_ref().ok().and_then(|t|decode(t).ok()) } else { None };
            let shape = if result.is_err() { "error" } else if !json { "text" }
                else { match &parsed { Some(J::Arr(_)) => "json-array", Some(J::Obj(_)) => "json-object", _ => "invalid-json" } };
            check(probe,"output-shape",s(shape));
            let text = result.as_ref().expect("formatter refused valid synthetic records");
            let rows = match parsed { Some(J::Arr(a)) => a, Some(v @ J::Obj(_)) => vec![v], _ => vec![] };
            let mut ids: Vec<&str> = if json { rows.iter().map(|r|identity(r,&retained)).collect() }
                else { retained.iter().enumerate().filter_map(|(i,v)| {
                    let source = v.source_path.as_ref().unwrap().to_str().unwrap();
                    let mapping = v.mapper_path.to_str().unwrap();
                    (text.contains(source) || text.contains(&v.mapper_name) || text.contains(mapping))
                        .then_some(if i == 0 { "a" } else { "b" })
                }).collect() };
            ids.sort();
            check(probe,"selected-identities",strings(ids));
            if json {
                let fields = ["backend","effective_mode","filesystem_authority","kind","state"];
                let present = if rows.is_empty() { vec![] } else {
                    fields.into_iter().filter(|key|rows.iter().all(|row|match row { J::Obj(o) => o.contains_key(*key), _ => false })).collect()
                };
                check(probe,"detail-fields",strings(present));
                let mut projections = rows.iter().map(|row| {
                    let id = identity(row,&retained);
                    (id,obj(vec![("identity",s(id)),("backend",row.get("backend")),
                        ("mode",row.get("effective_mode")),("authority",row.get("filesystem_authority"))]))
                }).collect::<Vec<_>>();
                projections.sort_by_key(|(id,_)|*id);
                check(probe,"rendered-values",J::Arr(projections.into_iter().map(|(_,v)|v).collect()));
            } else if !target {
                check(probe,"detail-fields",J::Arr(vec![]));
                check(probe,"rendered-values",J::Arr(vec![]));
            }
            let notice = if !json && population == 0 && text.to_lowercase().contains("no active sessions") {
                s("no active sessions")
            } else { J::Null };
            check(probe,"empty-notice",notice);
        }));
        // Observe state even when a render assertion interrupted the preceding checks.
        let after = snapshot(&root,&retained);
        let state_check = catch_unwind(AssertUnwindSafe(|| {
            probe.check("unchanged-state",&after.json(),after == baseline);
        }));
        if let Err(e) = rendered_checks { resume_unwind(e); }
        if let Err(e) = state_check { resume_unwind(e); }
    }));
    let cleanup = fs::remove_dir_all(&root);
    cleanup.expect("failed to remove owned session-view state");
    if let Err(e) = outcome { resume_unwind(e); }
}


#[test]
fn variant_68265906deba() {
    let probe = Probe::new("variant_68265906deba", "json-empty", &[("format", "\"json\""), ("population", "\"empty\""), ("selection", "\"list\"")], &[("detail-fields", "render", "[]", None), ("empty-notice", "render", "null", None), ("output-shape", "render", "\"json-array\"", None), ("rendered-values", "render", "[]", None), ("selected-identities", "render", "[]", None), ("unchanged-state", "inspect-state", "{\"$output\":\"prepare.baseline\"}", Some("prepare.baseline"))]);
    exercise(&probe);
}

#[test]
fn variant_0d8428d96355() {
    let probe = Probe::new("variant_0d8428d96355", "json-many", &[("format", "\"json\""), ("population", "\"many\""), ("selection", "\"list\"")], &[("detail-fields", "render", "[\"backend\",\"effective_mode\",\"filesystem_authority\",\"kind\",\"state\"]", None), ("empty-notice", "render", "null", None), ("output-shape", "render", "\"json-array\"", None), ("rendered-values", "render", "[{\"authority\":\"none\",\"backend\":\"lurker-luks\",\"identity\":\"a\",\"mode\":\"unprivileged\"},{\"authority\":\"login-user\",\"backend\":\"lurker-luks\",\"identity\":\"b\",\"mode\":\"unprivileged\"}]", None), ("selected-identities", "render", "[\"a\",\"b\"]", None), ("unchanged-state", "inspect-state", "{\"$output\":\"prepare.baseline\"}", Some("prepare.baseline"))]);
    exercise(&probe);
}

#[test]
fn variant_1bb3457bed38() {
    let probe = Probe::new("variant_1bb3457bed38", "json-one", &[("format", "\"json\""), ("population", "\"one\""), ("selection", "\"list\"")], &[("detail-fields", "render", "[\"backend\",\"effective_mode\",\"filesystem_authority\",\"kind\",\"state\"]", None), ("empty-notice", "render", "null", None), ("output-shape", "render", "\"json-array\"", None), ("rendered-values", "render", "[{\"authority\":\"none\",\"backend\":\"lurker-luks\",\"identity\":\"a\",\"mode\":\"unprivileged\"}]", None), ("selected-identities", "render", "[\"a\"]", None), ("unchanged-state", "inspect-state", "{\"$output\":\"prepare.baseline\"}", Some("prepare.baseline"))]);
    exercise(&probe);
}

#[test]
fn variant_fc83dc81a070() {
    let probe = Probe::new("variant_fc83dc81a070", "json-target", &[("format", "\"json\""), ("population", "\"many\""), ("selection", "\"target\"")], &[("detail-fields", "render", "[\"backend\",\"effective_mode\",\"filesystem_authority\",\"kind\",\"state\"]", None), ("empty-notice", "render", "null", None), ("output-shape", "render", "\"json-object\"", None), ("rendered-values", "render", "[{\"authority\":\"login-user\",\"backend\":\"lurker-luks\",\"identity\":\"b\",\"mode\":\"unprivileged\"}]", None), ("selected-identities", "render", "[\"b\"]", None), ("unchanged-state", "inspect-state", "{\"$output\":\"prepare.baseline\"}", Some("prepare.baseline"))]);
    exercise(&probe);
}

#[test]
fn variant_522eed5e02c3() {
    let probe = Probe::new("variant_522eed5e02c3", "text-empty", &[("format", "\"text\""), ("population", "\"empty\""), ("selection", "\"list\"")], &[("detail-fields", "render", "[]", None), ("empty-notice", "render", "\"no active sessions\"", None), ("output-shape", "render", "\"text\"", None), ("rendered-values", "render", "[]", None), ("selected-identities", "render", "[]", None), ("unchanged-state", "inspect-state", "{\"$output\":\"prepare.baseline\"}", Some("prepare.baseline"))]);
    exercise(&probe);
}

#[test]
fn variant_8111cc6eeb30() {
    let probe = Probe::new("variant_8111cc6eeb30", "text-many", &[("format", "\"text\""), ("population", "\"many\""), ("selection", "\"list\"")], &[("detail-fields", "render", "[]", None), ("empty-notice", "render", "null", None), ("output-shape", "render", "\"text\"", None), ("rendered-values", "render", "[]", None), ("selected-identities", "render", "[\"a\",\"b\"]", None), ("unchanged-state", "inspect-state", "{\"$output\":\"prepare.baseline\"}", Some("prepare.baseline"))]);
    exercise(&probe);
}

#[test]
fn variant_0fcf62bba0db() {
    let probe = Probe::new("variant_0fcf62bba0db", "text-one", &[("format", "\"text\""), ("population", "\"one\""), ("selection", "\"list\"")], &[("detail-fields", "render", "[]", None), ("empty-notice", "render", "null", None), ("output-shape", "render", "\"text\"", None), ("rendered-values", "render", "[]", None), ("selected-identities", "render", "[\"a\"]", None), ("unchanged-state", "inspect-state", "{\"$output\":\"prepare.baseline\"}", Some("prepare.baseline"))]);
    exercise(&probe);
}

#[test]
fn variant_977f51cdcec9() {
    let probe = Probe::new("variant_977f51cdcec9", "text-target", &[("format", "\"text\""), ("population", "\"many\""), ("selection", "\"target\"")], &[("empty-notice", "render", "null", None), ("output-shape", "render", "\"text\"", None), ("selected-identities", "render", "[\"b\"]", None), ("unchanged-state", "inspect-state", "{\"$output\":\"prepare.baseline\"}", Some("prepare.baseline"))]);
    exercise(&probe);
}
