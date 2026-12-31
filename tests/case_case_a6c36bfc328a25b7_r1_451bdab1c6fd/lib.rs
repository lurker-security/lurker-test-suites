#[path = "../support/probe_894c1dc1892f.rs"]
mod evidence;
use evidence::Probe;

use lurker_core::{Output, OutputBuffer};

fn check_entries(probe: &Probe, id: &'static str, buffer: &OutputBuffer) {
    let entries = buffer.entries();
    let actual = serde_json::to_string(&entries).expect("serialize public OutputEntry values");
    let actual_value: serde_json::Value = serde_json::from_str(&actual).unwrap();
    let expected_value: serde_json::Value = serde_json::from_str(&probe.expected(id)).unwrap();
    probe.check(id, &actual, actual_value == expected_value);
}

fn exercise(probe: &Probe) {
    assert_eq!(probe.variant, "buffered");
    let (output, buffer) = Output::buffered();

    check_entries(probe, "initial-entries", &buffer);

    output.msg("message-A");
    output.msg2("detail-B");
    output.success("success-C");
    output.warn("warning-D");
    output.error("error-E");
    check_entries(probe, "formatted-entries", &buffer);

    output.raw_stdout("");
    output.raw_stdout("raw-out\nsegment");
    output.raw_stderr("");
    output.raw_stderr("raw-err\nsegment");
    check_entries(probe, "raw-entries", &buffer);

    output.progress("progress-F");
    check_entries(probe, "progress-entries", &buffer);

    output.finish_progress();
    check_entries(probe, "finish-entries", &buffer);

    // Both public handles are also released by Rust unwinding on assertion failure.
    drop(output);
    drop(buffer);
}


#[test]
fn variant_f7e81bdca562() {
    let probe = Probe::new("variant_f7e81bdca562", "buffered", &[("final_expected", "[{\"level\":\"message\",\"message\":\"message-A\"},{\"level\":\"detail\",\"message\":\"detail-B\"},{\"level\":\"success\",\"message\":\"success-C\"},{\"level\":\"warning\",\"message\":\"warning-D\"},{\"level\":\"error\",\"message\":\"error-E\"},{\"level\":\"raw_stdout\",\"message\":\"\"},{\"level\":\"raw_stdout\",\"message\":\"raw-out\\nsegment\"},{\"level\":\"raw_stderr\",\"message\":\"\"},{\"level\":\"raw_stderr\",\"message\":\"raw-err\\nsegment\"},{\"level\":\"progress\",\"message\":\"progress-F\"}]"), ("formatted", "[{\"method\":\"msg\",\"value\":\"message-A\"},{\"method\":\"msg2\",\"value\":\"detail-B\"},{\"method\":\"success\",\"value\":\"success-C\"},{\"method\":\"warn\",\"value\":\"warning-D\"},{\"method\":\"error\",\"value\":\"error-E\"}]"), ("formatted_expected", "[{\"level\":\"message\",\"message\":\"message-A\"},{\"level\":\"detail\",\"message\":\"detail-B\"},{\"level\":\"success\",\"message\":\"success-C\"},{\"level\":\"warning\",\"message\":\"warning-D\"},{\"level\":\"error\",\"message\":\"error-E\"}]"), ("progress", "\"progress-F\""), ("raw", "[{\"method\":\"raw_stdout\",\"value\":\"\"},{\"method\":\"raw_stdout\",\"value\":\"raw-out\\nsegment\"},{\"method\":\"raw_stderr\",\"value\":\"\"},{\"method\":\"raw_stderr\",\"value\":\"raw-err\\nsegment\"}]"), ("raw_expected", "[{\"level\":\"message\",\"message\":\"message-A\"},{\"level\":\"detail\",\"message\":\"detail-B\"},{\"level\":\"success\",\"message\":\"success-C\"},{\"level\":\"warning\",\"message\":\"warning-D\"},{\"level\":\"error\",\"message\":\"error-E\"},{\"level\":\"raw_stdout\",\"message\":\"\"},{\"level\":\"raw_stdout\",\"message\":\"raw-out\\nsegment\"},{\"level\":\"raw_stderr\",\"message\":\"\"},{\"level\":\"raw_stderr\",\"message\":\"raw-err\\nsegment\"}]")], &[("finish-entries", "finish-progress", "[{\"level\":\"message\",\"message\":\"message-A\"},{\"level\":\"detail\",\"message\":\"detail-B\"},{\"level\":\"success\",\"message\":\"success-C\"},{\"level\":\"warning\",\"message\":\"warning-D\"},{\"level\":\"error\",\"message\":\"error-E\"},{\"level\":\"raw_stdout\",\"message\":\"\"},{\"level\":\"raw_stdout\",\"message\":\"raw-out\\nsegment\"},{\"level\":\"raw_stderr\",\"message\":\"\"},{\"level\":\"raw_stderr\",\"message\":\"raw-err\\nsegment\"},{\"level\":\"progress\",\"message\":\"progress-F\"}]", None), ("formatted-entries", "emit-formatted", "[{\"level\":\"message\",\"message\":\"message-A\"},{\"level\":\"detail\",\"message\":\"detail-B\"},{\"level\":\"success\",\"message\":\"success-C\"},{\"level\":\"warning\",\"message\":\"warning-D\"},{\"level\":\"error\",\"message\":\"error-E\"}]", None), ("initial-entries", "inspect-initial", "[]", None), ("progress-entries", "emit-progress", "[{\"level\":\"message\",\"message\":\"message-A\"},{\"level\":\"detail\",\"message\":\"detail-B\"},{\"level\":\"success\",\"message\":\"success-C\"},{\"level\":\"warning\",\"message\":\"warning-D\"},{\"level\":\"error\",\"message\":\"error-E\"},{\"level\":\"raw_stdout\",\"message\":\"\"},{\"level\":\"raw_stdout\",\"message\":\"raw-out\\nsegment\"},{\"level\":\"raw_stderr\",\"message\":\"\"},{\"level\":\"raw_stderr\",\"message\":\"raw-err\\nsegment\"},{\"level\":\"progress\",\"message\":\"progress-F\"}]", None), ("raw-entries", "emit-raw", "[{\"level\":\"message\",\"message\":\"message-A\"},{\"level\":\"detail\",\"message\":\"detail-B\"},{\"level\":\"success\",\"message\":\"success-C\"},{\"level\":\"warning\",\"message\":\"warning-D\"},{\"level\":\"error\",\"message\":\"error-E\"},{\"level\":\"raw_stdout\",\"message\":\"\"},{\"level\":\"raw_stdout\",\"message\":\"raw-out\\nsegment\"},{\"level\":\"raw_stderr\",\"message\":\"\"},{\"level\":\"raw_stderr\",\"message\":\"raw-err\\nsegment\"}]", None)]);
    exercise(&probe);
}
