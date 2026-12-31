#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

pub use lurker_core::{AppError, AppResult};

// Compile the supplied standalone module unchanged, using the real public error
// types. This does not make the product's private module publicly accessible.
#[path = "/source/lurker/crates/lurker-core/src/size.rs"]
mod actual_size;

const MAX128: &str = "340282366920938463463374607431768211455";
const MAX64: &str = "18446744073709551615";

struct Oracle {
    mib: Option<String>,
    reason: &'static str,
    fraction_length: usize,
}

fn normalized(value: &str) -> String {
    let value = value.trim_start_matches('0');
    if value.is_empty() { "0".to_owned() } else { value.to_owned() }
}

fn exceeds(value: &str, maximum: &str) -> bool {
    let value = normalized(value);
    value.len() > maximum.len() || (value.len() == maximum.len() && value.as_str() > maximum)
}

// Arbitrary-precision decimal arithmetic: no floating point or fixed-width
// representation of the complete input numerator or denominator.
fn multiply_1024(value: &str) -> String {
    let mut digits = Vec::new();
    let mut carry = 0u32;
    for digit in value.bytes().rev() {
        let next = u32::from(digit - b'0') * 1024 + carry;
        digits.push(b'0' + (next % 10) as u8);
        carry = next / 10;
    }
    while carry != 0 {
        digits.push(b'0' + (carry % 10) as u8);
        carry /= 10;
    }
    digits.reverse();
    normalized(&String::from_utf8(digits).unwrap())
}

fn oracle(raw: &str) -> Oracle {
    let fraction_length = raw.split_once('.').map_or(0, |(_, f)| f.len());
    let fail = |reason| Oracle { mib: None, reason, fraction_length };
    let mut pieces = raw.split('.');
    let whole = pieces.next().unwrap_or("");
    let fraction = pieces.next();
    if pieces.next().is_some() {
        return fail("invalid ASCII decimal grammar");
    }
    let decimal = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !((decimal(whole) || (whole.is_empty() && fraction.is_some()))
        && fraction.is_none_or(decimal)) {
        return fail("invalid ASCII decimal grammar");
    }
    let whole_digits = if whole.is_empty() { "0" } else { whole };
    if exceeds(whole_digits, MAX128) || exceeds(&multiply_1024(whole_digits), MAX128) {
        return fail("whole-part u128 capacity");
    }
    if let Some(f) = fraction {
        let denominator = format!("1{}", "0".repeat(f.len()));
        if exceeds(&denominator, MAX128) {
            return fail("denominator u128 capacity");
        }
        if exceeds(f, MAX128) {
            return fail("fraction parsing u128 capacity");
        }
        if exceeds(&multiply_1024(f), MAX128) {
            return fail("fraction product u128 capacity");
        }
    }
    // Exact rational oracle: concatenate the input digits, multiply its entire
    // numerator, then divide by 10^fraction_length using decimal truncation.
    let numerator = format!("{}{}", whole_digits, fraction.unwrap_or(""));
    let scaled = multiply_1024(&numerator);
    let quotient = if scaled.len() <= fraction_length {
        "0".to_owned()
    } else {
        normalized(&scaled[..scaled.len() - fraction_length])
    };
    if exceeds(&quotient, MAX128) {
        return fail("sum u128 capacity");
    }
    if quotient == "0" {
        return fail("converted result below 1 MiB");
    }
    if exceeds(&quotient, MAX64) {
        return fail("final result exceeds u64");
    }
    Oracle { mib: Some(quotient), reason: "accepted exact truncated rational", fraction_length }
}

fn input_string(text: &str) -> String {
    // All assigned string inputs are literal JSON strings without escapes.
    let inner = text.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
        .expect("Expected assigned JSON string input");
    assert!(!inner.contains('\\') && !inner.contains('"'), "Unexpected input encoding");
    inner.to_owned()
}

fn exercise(probe: &Probe) {
    let prefix = input_string(probe.input("prefix"));
    let suffix = input_string(probe.input("suffix"));
    let zero_count = probe.input("zero_count").parse::<usize>().expect("Integer zero_count");
    let raw = format!("{}{}{}", prefix, "0".repeat(zero_count), suffix);
    probe.capture("construct-input", "raw", &Probe::string(&raw));
    let reference = oracle(&raw);
    probe.capture("construct-input", "fraction-length", &reference.fraction_length.to_string());
    probe.capture("construct-input", "oracle-reason", &Probe::string(reference.reason));
    let expected_status = probe.expected("return-status");
    let expected_mib = probe.expected("return-mib");
    let reference_status = Probe::string(if reference.mib.is_some() { "ok" } else { "error" });
    let reference_mib = reference.mib.unwrap_or_else(|| "null".to_owned());
    assert_eq!(reference_status, expected_status, "Oracle disagrees with resolved status");
    assert_eq!(reference_mib, expected_mib, "Oracle disagrees with resolved MiB");

    // Exactly one actual converter invocation. A panic propagates as failure.
    let result = actual_size::size_gb_to_mib(&raw);
    let (status, mib) = match result {
        Ok(value) => {
            let json = value.to_string();
            probe.capture("convert", "native-result", &json);
            ("ok", json)
        }
        Err(error) => {
            probe.capture("convert", "native-error", &Probe::string(&error.message));
            ("error", "null".to_owned())
        }
    };
    let actual_status = Probe::string(status);
    probe.check("return-status", &actual_status, actual_status == expected_status);
    probe.check("return-mib", &mib, mib == expected_mib);
}


#[test]
fn variant_c36546d08c23() {
    let probe = Probe::new("variant_c36546d08c23", "bare-dot", &[("prefix", "\".\""), ("suffix", "\"\""), ("zero_count", "0")], &[("return-mib", "convert", "null", None), ("return-status", "convert", "\"error\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_5cf412a9a5a2() {
    let probe = Probe::new("variant_5cf412a9a5a2", "denominator-37", &[("prefix", "\"1.\""), ("suffix", "\"\""), ("zero_count", "37")], &[("return-mib", "convert", "1024", None), ("return-status", "convert", "\"ok\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_236c3e3bb2ea() {
    let probe = Probe::new("variant_236c3e3bb2ea", "denominator-38", &[("prefix", "\"1.\""), ("suffix", "\"\""), ("zero_count", "38")], &[("return-mib", "convert", "1024", None), ("return-status", "convert", "\"ok\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_12d8a1eb6170() {
    let probe = Probe::new("variant_12d8a1eb6170", "denominator-39", &[("prefix", "\"1.\""), ("suffix", "\"\""), ("zero_count", "39")], &[("return-mib", "convert", "null", None), ("return-status", "convert", "\"error\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_2e1cfa82b035() {
    let probe = Probe::new("variant_2e1cfa82b035", "empty", &[("prefix", "\"\""), ("suffix", "\"\""), ("zero_count", "0")], &[("return-mib", "convert", "null", None), ("return-status", "convert", "\"error\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_27189634949e() {
    let probe = Probe::new("variant_27189634949e", "exponent", &[("prefix", "\"1e0\""), ("suffix", "\"\""), ("zero_count", "0")], &[("return-mib", "convert", "null", None), ("return-status", "convert", "\"error\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_0423283cfefb() {
    let probe = Probe::new("variant_0423283cfefb", "fraction-product-overflow", &[("prefix", "\"1.5\""), ("suffix", "\"\""), ("zero_count", "37")], &[("return-mib", "convert", "null", None), ("return-status", "convert", "\"error\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_b2d67565ec07() {
    let probe = Probe::new("variant_b2d67565ec07", "half-gb", &[("prefix", "\".5\""), ("suffix", "\"\""), ("zero_count", "0")], &[("return-mib", "convert", "512", None), ("return-status", "convert", "\"ok\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_2509d92f127e() {
    let probe = Probe::new("variant_2509d92f127e", "leading-space", &[("prefix", "\" 1\""), ("suffix", "\"\""), ("zero_count", "0")], &[("return-mib", "convert", "null", None), ("return-status", "convert", "\"error\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_2479ca2efb5d() {
    let probe = Probe::new("variant_2479ca2efb5d", "mib-above", &[("prefix", "\".0009765626\""), ("suffix", "\"\""), ("zero_count", "0")], &[("return-mib", "convert", "1", None), ("return-status", "convert", "\"ok\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_2ba546119255() {
    let probe = Probe::new("variant_2ba546119255", "mib-at", &[("prefix", "\".0009765625\""), ("suffix", "\"\""), ("zero_count", "0")], &[("return-mib", "convert", "1", None), ("return-status", "convert", "\"ok\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_855d2e309c77() {
    let probe = Probe::new("variant_855d2e309c77", "mib-below", &[("prefix", "\".0009765624\""), ("suffix", "\"\""), ("zero_count", "0")], &[("return-mib", "convert", "null", None), ("return-status", "convert", "\"error\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_afa13d6374c1() {
    let probe = Probe::new("variant_afa13d6374c1", "multiple-dots", &[("prefix", "\"1.0.0\""), ("suffix", "\"\""), ("zero_count", "0")], &[("return-mib", "convert", "null", None), ("return-status", "convert", "\"error\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_976b6cc7ae51() {
    let probe = Probe::new("variant_976b6cc7ae51", "negative-sign", &[("prefix", "\"-1\""), ("suffix", "\"\""), ("zero_count", "0")], &[("return-mib", "convert", "null", None), ("return-status", "convert", "\"error\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_10e771a482b3() {
    let probe = Probe::new("variant_10e771a482b3", "non-ascii-digit", &[("prefix", "\"１\""), ("suffix", "\"\""), ("zero_count", "0")], &[("return-mib", "convert", "null", None), ("return-status", "convert", "\"error\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_4cd2b65c832d() {
    let probe = Probe::new("variant_4cd2b65c832d", "positive-sign", &[("prefix", "\"+1\""), ("suffix", "\"\""), ("zero_count", "0")], &[("return-mib", "convert", "null", None), ("return-status", "convert", "\"error\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_337d79583e2c() {
    let probe = Probe::new("variant_337d79583e2c", "trailing-dot", &[("prefix", "\"1.\""), ("suffix", "\"\""), ("zero_count", "0")], &[("return-mib", "convert", "null", None), ("return-status", "convert", "\"error\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_7ddec2b5225c() {
    let probe = Probe::new("variant_7ddec2b5225c", "trailing-space", &[("prefix", "\"1 \""), ("suffix", "\"\""), ("zero_count", "0")], &[("return-mib", "convert", "null", None), ("return-status", "convert", "\"error\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_6bf8352f6257() {
    let probe = Probe::new("variant_6bf8352f6257", "u64-above", &[("prefix", "\"18014398509481984\""), ("suffix", "\"\""), ("zero_count", "0")], &[("return-mib", "convert", "null", None), ("return-status", "convert", "\"error\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_b6a4c0134911() {
    let probe = Probe::new("variant_b6a4c0134911", "u64-at", &[("prefix", "\"18014398509481983.9990234375\""), ("suffix", "\"\""), ("zero_count", "0")], &[("return-mib", "convert", "18446744073709551615", None), ("return-status", "convert", "\"ok\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_5292ed96e6f8() {
    let probe = Probe::new("variant_5292ed96e6f8", "u64-below", &[("prefix", "\"18014398509481983.998046875\""), ("suffix", "\"\""), ("zero_count", "0")], &[("return-mib", "convert", "18446744073709551614", None), ("return-status", "convert", "\"ok\"", None)]);
    exercise(&probe);
}

#[test]
fn variant_f9194e73f9e9() {
    let probe = Probe::new("variant_f9194e73f9e9", "zero", &[("prefix", "\"0\""), ("suffix", "\"\""), ("zero_count", "0")], &[("return-mib", "convert", "null", None), ("return-status", "convert", "\"error\"", None)]);
    exercise(&probe);
}
