#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{CreateFilesystem, SourceKind, VolumeType};

fn names_json(names: &[&str]) -> String {
    format!("[{}]", names.iter().map(|s| Probe::string(s)).collect::<Vec<_>>().join(","))
}

fn exercise(probe: &Probe) {
    let os = match probe.input("os") {
        "\"linux\"" => "linux",
        "\"freebsd\"" => "freebsd",
        "\"macos\"" => "macos",
        other => panic!("Unexpected OS input: {other}"),
    };
    let method = match probe.input("method") {
        "\"auto\"" => VolumeType::Auto,
        "\"gocryptfs\"" => VolumeType::Gocryptfs,
        "\"cryfs\"" => VolumeType::Cryfs,
        "\"cryptomator\"" => VolumeType::Cryptomator,
        "\"pefs\"" => VolumeType::Pefs,
        "\"luks2\"" => VolumeType::Luks,
        "\"apple\"" => VolumeType::Apple,
        "\"veracrypt\"" => VolumeType::Veracrypt,
        other => panic!("Unexpected method input: {other}"),
    };
    let target = match probe.input("target") {
        "\"regular-file\"" => SourceKind::File,
        "\"directory\"" => SourceKind::Directory,
        "\"block\"" => SourceKind::Block,
        other => panic!("Unexpected target input: {other}"),
    };
    // These assigned arrays contain only unescaped lowercase filesystem names.
    let permitted_json = probe.input("permitted_names").trim();
    let body = permitted_json.strip_prefix('[').and_then(|s| s.strip_suffix(']')).expect("Expected an array").trim();
    let permitted: Vec<&str> = if body.is_empty() {
        Vec::new()
    } else {
        body.split(',').map(|s| {
            let name = s.trim().strip_prefix('"').and_then(|s| s.strip_suffix('"')).expect("Expected a name");
            assert!(name.bytes().all(|b| b.is_ascii_lowercase()));
            name
        }).collect()
    };
    probe.capture("enumerate", "inputs", &format!(
        "{{\"os\":{},\"method\":{},\"target\":{},\"permitted_names\":{}}}",
        probe.input("os"), probe.input("method"), probe.input("target"), permitted_json));
    probe.capture("enumerate", "resolved-enums", &format!(
        "{{\"method\":{},\"target\":{}}}",
        Probe::string(&format!("{method:?}")), Probe::string(&format!("{target:?}"))));

    let choices = CreateFilesystem::for_vault(os, method, target);
    let returned: Vec<&str> = choices.iter().map(|choice| (*choice).as_str()).collect();
    let forbidden: Vec<&str> = returned.iter().copied().filter(|name| !permitted.contains(name)).collect();
    probe.capture("enumerate", "returned-names", &names_json(&returned));
    probe.capture("enumerate", "forbidden_choices", &names_json(&forbidden));
    probe.check("vault-filter", &names_json(&forbidden), forbidden.is_empty());
}


#[test]
fn variant_c7415ff3ca1c() {
    let probe = Probe::new("variant_c7415ff3ca1c", "auto-method", &[("method", "\"auto\""), ("os", "\"linux\""), ("permitted_names", "[]"), ("target", "\"regular-file\"")], &[("vault-filter", "enumerate", "[]", None)]);
    exercise(&probe);
}

#[test]
fn variant_ecd636cb3d2c() {
    let probe = Probe::new("variant_ecd636cb3d2c", "cryfs-method", &[("method", "\"cryfs\""), ("os", "\"linux\""), ("permitted_names", "[]"), ("target", "\"regular-file\"")], &[("vault-filter", "enumerate", "[]", None)]);
    exercise(&probe);
}

#[test]
fn variant_a5b1d5d65a18() {
    let probe = Probe::new("variant_a5b1d5d65a18", "cryptomator-method", &[("method", "\"cryptomator\""), ("os", "\"linux\""), ("permitted_names", "[]"), ("target", "\"regular-file\"")], &[("vault-filter", "enumerate", "[]", None)]);
    exercise(&probe);
}

#[test]
fn variant_74934d6908cd() {
    let probe = Probe::new("variant_74934d6908cd", "directory-target", &[("method", "\"luks2\""), ("os", "\"linux\""), ("permitted_names", "[]"), ("target", "\"directory\"")], &[("vault-filter", "enumerate", "[]", None)]);
    exercise(&probe);
}

#[test]
fn variant_2a944533fca4() {
    let probe = Probe::new("variant_2a944533fca4", "gocryptfs-method", &[("method", "\"gocryptfs\""), ("os", "\"linux\""), ("permitted_names", "[]"), ("target", "\"regular-file\"")], &[("vault-filter", "enumerate", "[]", None)]);
    exercise(&probe);
}

#[test]
fn variant_0f96c36c2d13() {
    let probe = Probe::new("variant_0f96c36c2d13", "macos-apple-block", &[("method", "\"apple\""), ("os", "\"macos\""), ("permitted_names", "[\"apfs\"]"), ("target", "\"block\"")], &[("vault-filter", "enumerate", "[]", None)]);
    exercise(&probe);
}

#[test]
fn variant_18de2db4749d() {
    let probe = Probe::new("variant_18de2db4749d", "macos-veracrypt-block", &[("method", "\"veracrypt\""), ("os", "\"macos\""), ("permitted_names", "[\"exfat\"]"), ("target", "\"block\"")], &[("vault-filter", "enumerate", "[]", None)]);
    exercise(&probe);
}

#[test]
fn variant_17e96c815de6() {
    let probe = Probe::new("variant_17e96c815de6", "pefs-method", &[("method", "\"pefs\""), ("os", "\"freebsd\""), ("permitted_names", "[]"), ("target", "\"regular-file\"")], &[("vault-filter", "enumerate", "[]", None)]);
    exercise(&probe);
}
