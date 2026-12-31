#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::actions::size_gib;

fn exact_decimal_bytes(text: &str) -> Option<(u128, u128, u128)> {
    let (whole, fraction) = match text.split_once('.') {
        Some((whole, fraction)) if !fraction.is_empty() => (whole, fraction),
        Some(_) => return None,
        None => (text, ""),
    };
    if whole.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !fraction.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let mut numerator = 0u128;
    for digit in whole.bytes().chain(fraction.bytes()) {
        numerator = numerator.checked_mul(10)?.checked_add(u128::from(digit - b'0'))?;
    }
    let mut denominator = 1u128;
    for _ in fraction.bytes() {
        denominator = denominator.checked_mul(10)?;
    }
    let scaled = numerator.checked_mul(1_073_741_824)?;
    if scaled % denominator != 0 {
        return None;
    }
    Some((numerator, denominator, scaled / denominator))
}

fn exercise(probe: &Probe) {
    let size = match probe.input("size") {
        "\"0MiB\"" => "0MiB",
        "\"1MiB\"" => "1MiB",
        "\"17592186044414MiB\"" => "17592186044414MiB",
        "\"17592186044415MiB\"" => "17592186044415MiB",
        "\"17592186044416MiB\"" => "17592186044416MiB",
        "\"1.5MiB\"" => "1.5MiB",
        _ => panic!("Unassigned size input"),
    };
    let expected: Option<(&str, u128)> = match probe.variant {
        "zero" | "maximum-plus-one" | "fractional-mib" => None,
        "one-mib" => Some(("0.0009765625", 1_048_576)),
        "maximum-minus-one" => Some(("17179869183.998046875", 18_446_744_073_707_454_464)),
        "maximum" => Some(("17179869183.9990234375", 18_446_744_073_708_503_040)),
        _ => panic!("Unassigned variant"),
    };
    probe.capture("convert", "input", &Probe::string(size));
    let result = size_gib(size);
    let (actual, matches) = match result {
        Err(error) => {
            probe.capture(
                "convert",
                "raw_return",
                &format!("{{\"err\":{}}}", Probe::string(&error.message)),
            );
            (String::from("{\"accepted\":false}"), expected.is_none())
        }
        Ok(gib) => {
            let encoded_gib = Probe::string(&gib);
            probe.capture(
                "convert",
                "raw_return",
                &format!("{{\"ok\":{encoded_gib}}}"),
            );
            match exact_decimal_bytes(&gib) {
                Some((numerator, denominator, bytes)) => {
                    probe.capture(
                        "convert",
                        "rational_to_bytes",
                        &format!(
                            "{{\"numerator\":{numerator},\"denominator\":{denominator},\"multiplier\":1073741824,\"bytes\":{bytes}}}"
                        ),
                    );
                    let matches = expected.is_some_and(|(text, count)| gib == text && bytes == count);
                    (
                        format!("{{\"accepted\":true,\"gib\":{encoded_gib},\"bytes\":{bytes}}}"),
                        matches,
                    )
                }
                None => (
                    format!("{{\"accepted\":true,\"gib\":{encoded_gib},\"bytes\":null}}"),
                    false,
                ),
            }
        }
    };
    probe.check("conversion", &actual, matches);
}


#[test]
fn variant_79e67f4ab4df() {
    let probe = Probe::new("variant_79e67f4ab4df", "fractional-mib", &[("size", "\"1.5MiB\"")], &[("conversion", "convert", "{\"accepted\":false}", None)]);
    exercise(&probe);
}

#[test]
fn variant_8a64ff09886c() {
    let probe = Probe::new("variant_8a64ff09886c", "maximum", &[("size", "\"17592186044415MiB\"")], &[("conversion", "convert", "{\"accepted\":true,\"bytes\":18446744073708503040,\"gib\":\"17179869183.9990234375\"}", None)]);
    exercise(&probe);
}

#[test]
fn variant_a93fe0c4b2e6() {
    let probe = Probe::new("variant_a93fe0c4b2e6", "maximum-minus-one", &[("size", "\"17592186044414MiB\"")], &[("conversion", "convert", "{\"accepted\":true,\"bytes\":18446744073707454464,\"gib\":\"17179869183.998046875\"}", None)]);
    exercise(&probe);
}

#[test]
fn variant_16f3ee1b0c53() {
    let probe = Probe::new("variant_16f3ee1b0c53", "maximum-plus-one", &[("size", "\"17592186044416MiB\"")], &[("conversion", "convert", "{\"accepted\":false}", None)]);
    exercise(&probe);
}

#[test]
fn variant_80e36eaa57b1() {
    let probe = Probe::new("variant_80e36eaa57b1", "one-mib", &[("size", "\"1MiB\"")], &[("conversion", "convert", "{\"accepted\":true,\"bytes\":1048576,\"gib\":\"0.0009765625\"}", None)]);
    exercise(&probe);
}

#[test]
fn variant_f9194e73f9e9() {
    let probe = Probe::new("variant_f9194e73f9e9", "zero", &[("size", "\"0MiB\"")], &[("conversion", "convert", "{\"accepted\":false}", None)]);
    exercise(&probe);
}
