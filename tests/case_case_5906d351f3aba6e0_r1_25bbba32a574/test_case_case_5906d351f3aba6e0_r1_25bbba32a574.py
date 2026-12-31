import os
import re
import subprocess
import tempfile
from pathlib import Path


def _invoke(executable, arguments, cwd, environment, timeout):
    __tracebackhide__ = True
    child = subprocess.Popen(
        [str(executable), *arguments],
        cwd=cwd,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    stdout = stderr = b""
    try:
        try:
            stdout, stderr = child.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate(timeout=5)
            raise AssertionError("CLI did not complete within the assigned deadline") from None
        if child.returncode < 0:
            raise AssertionError("CLI terminated by signal; no completed policy refusal")
        return child.returncode, stdout, stderr
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)
        if child.stdout is not None:
            child.stdout.close()
        if child.stderr is not None:
            child.stderr.close()
        stdout = stderr = b""


def exercise(probe):
    __tracebackhide__ = True
    lengths = {
        "empty-length": "",
        "minus-sign": "-1",
        "plus-sign": "+1",
        "leading-whitespace": " 12",
        "trailing-whitespace": "12 ",
        "fractional-length": "1.5",
        "non-ascii-digits": "１２",
        "usize-overflow": "18446744073709551616",
    }
    if probe.variant not in lengths:
        raise AssertionError("Variant has no assigned automated binding")
    length = probe.inputs["length"]
    if length != lengths[probe.variant] or probe.inputs["sets"] != []:
        raise AssertionError("Resolved policy inputs differ from this binding")

    executable = probe.product / "lurker"
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked("refusal-status", "Required built executable /product/lurker is unavailable or not executable")
    if os.geteuid() == 0:
        return probe.blocked("refusal-status", "This procedure requires an unprivileged process identity")

    stdout = stderr = b""
    reply = None
    with tempfile.TemporaryDirectory(prefix="invalid-policy-", dir=probe.tmp) as directory:
        root = Path(directory)
        directories = {}
        for name in ("work", "home", "config", "data", "cache", "runtime", "temporary"):
            path = root / name
            path.mkdir(mode=0o700)
            directories[name] = path
        environment = {
            "HOME": str(directories["home"]),
            "XDG_CONFIG_HOME": str(directories["config"]),
            "XDG_DATA_HOME": str(directories["data"]),
            "XDG_CACHE_HOME": str(directories["cache"]),
            "XDG_RUNTIME_DIR": str(directories["runtime"]),
            "TMPDIR": str(directories["temporary"]),
            "PATH": "/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        }
        try:
            # Confirm the public registration using the evidenced help interface.
            status, help_stdout, help_stderr = _invoke(
                executable, ["help", "generatePassphrase"],
                directories["work"], environment, 5,
            )
            if status != 0 or help_stderr:
                raise AssertionError("Public passphrase help failed; policy action was not attempted")
            lines = help_stdout.splitlines()
            usage = re.fullmatch(rb"lurker ([^\s]+) \[OPTIONS\](?: .*)?", lines[0]) if lines else None
            if usage is None or usage.group(1) != b"generatePassphrase":
                raise AssertionError("Public help did not confirm the passphrase action spelling")
            if not any(line.startswith(b"  --length ") for line in lines):
                raise AssertionError("Public help did not confirm the length option")
            notice = b"The default is a URL-safe password. Choose character sets to include at least one character from each and exclude all others. Combine --space with another set."
            if notice not in lines:
                raise AssertionError("Public help did not identify the passphrase-generation action")
            action = usage.group(1).decode("ascii")
            del help_stdout, help_stderr, lines, usage

            # Preserve the explicitly present value, including empty content.
            arguments = [action, "--color=never", "--length", length]
            status, stdout, stderr = _invoke(
                executable, arguments, directories["work"], environment, 5,
            )
            required_message = (
                b"--length needs a value"
                if length == ""
                else b"Choose a length from 1 to 4096 characters"
            )
            classification = (
                "explicit-policy-refusal"
                if stderr.startswith(b"lurker: ") and required_message in stderr
                else "unclassified-reply"
            )
            # The public generation result is written to stdout. Retain only
            # presence metadata; never send accidentally generated text to Probe.
            value_present = bool(stdout.removesuffix(b"\n"))
            reply = {
                "exit_status": status,
                "error_classification": classification,
                "contains_generated_value": value_present,
                "length": length,
                "sets": [],
                "length_explicitly_present": True,
            }
            probe.capture("submit-invalid-policy", "reply", reply)
            probe.check("refusal-status", status, status != probe.expected("refusal-status"))
            probe.check("policy-error", classification)
            probe.check("no-generated-value", value_present)
        finally:
            stdout = stderr = b""
            reply = None


import json as _json
from pathlib import Path as _Path
import sys as _sys
import pytest as _pytest

_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "support"))
from probe_2df251d101a2 import Probe as _Probe

_rows = _json.loads(_Path(__file__).with_name("rows.json").read_text(encoding="utf-8"))


@_pytest.mark.parametrize("variant", list(_rows))
def test_case(variant, request, tmp_path):
    exercise(_Probe(request.node.nodeid, _rows[variant], tmp_path))
