#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{actions::Request, ActiveVolume, PrivilegeMode};
use std::{collections::BTreeMap, ffi::OsString, path::PathBuf};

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

fn exercise(probe: &Probe) {
    let mode = match probe.input("mode") {
        "\"Unprivileged\"" => PrivilegeMode::Unprivileged,
        "\"Privileged\"" => PrivilegeMode::Privileged,
        other => panic!("Unexpected mode input: {other}"),
    };
    let backend = match parse(probe.input("backend")) { Json::Null => None, Json::String(s) => Some(s), _ => panic!("Invalid backend input") };
    let mounted = match probe.input("mountpoint_present") { "true" => true, "false" => false, _ => panic!("Invalid mountpoint input") };
    let row = ActiveVolume {
        method: "veracrypt".into(), suspended: false, backend, privilege_mode: mode,
        source_path: Some(PathBuf::from("/synthetic/session-a.img")), readonly: false,
        mapper_name: "session-a".into(), mapper_path: PathBuf::from("/synthetic/mapper-a"),
        mountpoint: mounted.then(|| PathBuf::from("/synthetic/session-a")), filesystem_type: None,
    };
    let args: Vec<OsString> = ["session", "list", "--json"].into_iter().map(OsString::from).collect();
    let req = Request::parse(&args).unwrap_or_else(|e| panic!("Request construction failed: {}", e.message));
    assert_eq!(req.paths.len(), 1); assert!(req.has("json"));
    let raw = req.sessions(vec![row]).unwrap_or_else(|e| panic!("Formatter failed: {}", e.message));
    probe.capture("render-json", "returned-json", &Probe::string(&raw));
    let parsed = parse(&raw);
    let object = match &parsed { Json::Array(a) if a.len() == 1 => match &a[0] { Json::Object(o) => o, _ => panic!("Expected one object") }, _ => panic!("Expected singleton array") };
    let authority = Probe::string(string_field(object, "filesystem_authority"));
    probe.check("authority", &authority, parse(&authority) == parse(&probe.expected("authority")));
    let backend = Probe::string(string_field(object, "backend"));
    probe.check("backend-preserved", &backend, parse(&backend) == parse(&probe.expected("backend-preserved")));
}


#[test]
fn variant_82f8b869a465() {
    let probe = Probe::new("variant_82f8b869a465", "admin-cryptsetup", &[("backend", "\"cryptsetup\""), ("mode", "\"Privileged\""), ("mountpoint_present", "true")], &[("authority", "render-json", "\"administrator\"", None), ("backend-preserved", "render-json", "\"cryptsetup\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_df554d123f87() {
    let probe = Probe::new("variant_df554d123f87", "admin-md", &[("backend", "\"veracrypt-md\""), ("mode", "\"Privileged\""), ("mountpoint_present", "true")], &[("authority", "render-json", "\"administrator\"", None), ("backend-preserved", "render-json", "\"veracrypt-md\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_11519c83d703() {
    let probe = Probe::new("variant_11519c83d703", "admin-tcplay", &[("backend", "\"tcplay\""), ("mode", "\"Privileged\""), ("mountpoint_present", "true")], &[("authority", "render-json", "\"administrator\"", None), ("backend-preserved", "render-json", "\"tcplay\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_743c8a5a7d17() {
    let probe = Probe::new("variant_743c8a5a7d17", "admin-tcrypt", &[("backend", "\"cryptsetup-tcrypt\""), ("mode", "\"Privileged\""), ("mountpoint_present", "true")], &[("authority", "render-json", "\"administrator\"", None), ("backend-preserved", "render-json", "\"cryptsetup-tcrypt\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_d95a64600a85() {
    let probe = Probe::new("variant_d95a64600a85", "admin-vnd", &[("backend", "\"veracrypt-vnd\""), ("mode", "\"Privileged\""), ("mountpoint_present", "true")], &[("authority", "render-json", "\"administrator\"", None), ("backend-preserved", "render-json", "\"veracrypt-vnd\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_0e432a1c5688() {
    let probe = Probe::new("variant_0e432a1c5688", "missing-backend", &[("backend", "null"), ("mode", "\"Privileged\""), ("mountpoint_present", "true")], &[("authority", "render-json", "\"unknown\"", None), ("backend-preserved", "render-json", "\"unknown\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_5603ec1aa538() {
    let probe = Probe::new("variant_5603ec1aa538", "no-point-admin", &[("backend", "\"cryptsetup\""), ("mode", "\"Privileged\""), ("mountpoint_present", "false")], &[("authority", "render-json", "\"none\"", None), ("backend-preserved", "render-json", "\"cryptsetup\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_a3b18184dc5f() {
    let probe = Probe::new("variant_a3b18184dc5f", "no-point-unknown", &[("backend", "\"display-only\""), ("mode", "\"Privileged\""), ("mountpoint_present", "false")], &[("authority", "render-json", "\"none\"", None), ("backend-preserved", "render-json", "\"display-only\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_f481f1148668() {
    let probe = Probe::new("variant_f481f1148668", "no-point-user", &[("backend", "\"lurker-luks\""), ("mode", "\"Unprivileged\""), ("mountpoint_present", "false")], &[("authority", "render-json", "\"none\"", None), ("backend-preserved", "render-json", "\"lurker-luks\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_8025e431716c() {
    let probe = Probe::new("variant_8025e431716c", "unlisted-backend", &[("backend", "\"display-only\""), ("mode", "\"Privileged\""), ("mountpoint_present", "true")], &[("authority", "render-json", "\"unknown\"", None), ("backend-preserved", "render-json", "\"display-only\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_0eacd3d4e253() {
    let probe = Probe::new("variant_0eacd3d4e253", "user-luks", &[("backend", "\"lurker-luks\""), ("mode", "\"Unprivileged\""), ("mountpoint_present", "true")], &[("authority", "render-json", "\"login-user\"", None), ("backend-preserved", "render-json", "\"lurker-luks\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_7597f8cae53a() {
    let probe = Probe::new("variant_7597f8cae53a", "user-veracrypt", &[("backend", "\"lurker-veracrypt\""), ("mode", "\"Unprivileged\""), ("mountpoint_present", "true")], &[("authority", "render-json", "\"login-user\"", None), ("backend-preserved", "render-json", "\"lurker-veracrypt\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_8bb7e0a238d9() {
    let probe = Probe::new("variant_8bb7e0a238d9", "wrong-mode-cryptsetup", &[("backend", "\"cryptsetup\""), ("mode", "\"Unprivileged\""), ("mountpoint_present", "true")], &[("authority", "render-json", "\"unknown\"", None), ("backend-preserved", "render-json", "\"cryptsetup\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_a73c225dbaa2() {
    let probe = Probe::new("variant_a73c225dbaa2", "wrong-mode-luks", &[("backend", "\"lurker-luks\""), ("mode", "\"Privileged\""), ("mountpoint_present", "true")], &[("authority", "render-json", "\"unknown\"", None), ("backend-preserved", "render-json", "\"lurker-luks\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_f97a28b77865() {
    let probe = Probe::new("variant_f97a28b77865", "wrong-mode-md", &[("backend", "\"veracrypt-md\""), ("mode", "\"Unprivileged\""), ("mountpoint_present", "true")], &[("authority", "render-json", "\"unknown\"", None), ("backend-preserved", "render-json", "\"veracrypt-md\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_7942c8b06e18() {
    let probe = Probe::new("variant_7942c8b06e18", "wrong-mode-tcplay", &[("backend", "\"tcplay\""), ("mode", "\"Unprivileged\""), ("mountpoint_present", "true")], &[("authority", "render-json", "\"unknown\"", None), ("backend-preserved", "render-json", "\"tcplay\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_b9c50488cb7d() {
    let probe = Probe::new("variant_b9c50488cb7d", "wrong-mode-tcrypt", &[("backend", "\"cryptsetup-tcrypt\""), ("mode", "\"Unprivileged\""), ("mountpoint_present", "true")], &[("authority", "render-json", "\"unknown\"", None), ("backend-preserved", "render-json", "\"cryptsetup-tcrypt\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_cb9c1d7d64c3() {
    let probe = Probe::new("variant_cb9c1d7d64c3", "wrong-mode-veracrypt", &[("backend", "\"lurker-veracrypt\""), ("mode", "\"Privileged\""), ("mountpoint_present", "true")], &[("authority", "render-json", "\"unknown\"", None), ("backend-preserved", "render-json", "\"lurker-veracrypt\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_1b2daf273328() {
    let probe = Probe::new("variant_1b2daf273328", "wrong-mode-vnd", &[("backend", "\"veracrypt-vnd\""), ("mode", "\"Unprivileged\""), ("mountpoint_present", "true")], &[("authority", "render-json", "\"unknown\"", None), ("backend-preserved", "render-json", "\"veracrypt-vnd\"", None)]);
    exercise(&probe);
}
