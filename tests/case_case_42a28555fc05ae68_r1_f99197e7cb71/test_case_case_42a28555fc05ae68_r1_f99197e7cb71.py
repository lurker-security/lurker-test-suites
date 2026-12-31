import os
import platform
import re
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path


def _group_exists(pid):
    try:
        os.killpg(pid, 0)
        return True
    except ProcessLookupError:
        return False


def _release(processes, probe):
    before = [{"pid": p.pid, "status": p.poll(), "group_present": _group_exists(p.pid)} for p in processes]
    probe.capture("cleanup-owned-state", "before_release", before)
    for p in processes:
        if _group_exists(p.pid):
            try:
                os.killpg(p.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
    deadline = time.monotonic() + 0.5
    while time.monotonic() < deadline:
        for p in processes:
            p.poll()
        if not any(_group_exists(p.pid) for p in processes):
            break
        time.sleep(0.02)
    for p in processes:
        if _group_exists(p.pid):
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            p.communicate(timeout=1)
        finally:
            if p.stdout is not None:
                p.stdout.close()
            if p.stderr is not None:
                p.stderr.close()
    deadline = time.monotonic() + 1
    while time.monotonic() < deadline:
        if not any(_group_exists(p.pid) for p in processes):
            break
        time.sleep(0.02)
    after = [{"pid": p.pid, "status": p.poll(), "group_present": _group_exists(p.pid)} for p in processes]
    probe.capture("cleanup-owned-state", "after_release", after)
    if any(row["group_present"] for row in after):
        raise AssertionError("Owned process-group release is uncertain; disposable state retained")


def _run(executable, argv, root, env, processes, probe, step):
    command = [str(executable), *argv]
    p = subprocess.Popen(command, cwd=root, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         start_new_session=True, close_fds=True)
    processes.append(p)
    try:
        stdout, stderr = p.communicate(timeout=5)
    except subprocess.TimeoutExpired as error:
        probe.capture(step, "process_result", {
            "argv": command, "status": p.poll(), "timed_out": True,
            "stdout": (error.output or b"").decode("utf-8", "replace"),
            "stderr": (error.stderr or b"").decode("utf-8", "replace")})
        raise AssertionError("Invocation exceeded 5000 ms; mountpoint behavior is unverified") from error
    result = {"argv": command, "status": p.returncode, "timed_out": False,
              "stdout": stdout.decode("utf-8", "replace"),
              "stderr": stderr.decode("utf-8", "replace")}
    probe.capture(step, "process_result", result)
    return result


def _classify(result):
    text = result["stderr"] + "\n" + result["stdout"]
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    lines = text.splitlines()
    missing_patterns = [
        r"(?:missing|required|requires|expected|expects|must (?:supply|provide|specify)).*mount[ -]?point",
        r"mount[ -]?point.*(?:missing|required|must be (?:supplied|provided|specified))",
        r"(?:expected|expects|requires|missing|required).*\b(?:two|2)\s+(?:positional\s+)?paths?\b",
        r"(?:expected|expects|requires|missing|required).*\bSOURCE\b.*\bMOUNTPOINT\b",
    ]
    if result["status"] != 0:
        for line in lines:
            if any(re.search(pattern, line, re.I) for pattern in missing_patterns):
                return "argument-error-missing-mountpoint", line
    # These require affirmative downstream diagnostics, never mere absence of
    # a positional error. Missing execution prerequisites are not acceptance.
    unavailable = re.search(
        r"(?:not found|not installed|unavailable|missing|requires?).*(?:tool|helper|executable|dependency)|"
        r"(?:tool|helper|executable|dependency).*(?:not found|not installed|unavailable|missing)",
        text, re.I)
    if unavailable:
        return None, unavailable.group(0)
    downstream_patterns = [
        r"Unprivileged mode must run as your login user, without sudo\.",
        r"Unprivileged mode supports file containers only\.",
        r"Unprivileged mode requires a supported LUKS or VeraCrypt file vault\.",
        r"(?:invalid|unrecognized|unsupported|unknown|not a valid).*(?:vault|LUKS|container|header|format)",
        r"(?:vault|LUKS|container|header|format).*(?:invalid|unrecognized|unsupported|not valid)",
        r"(?:cannot|could not|failed to|unable to) (?:open|read|inspect|detect).*source\.bin",
        r"(?:credential|passphrase|password).*(?:terminal|required|incorrect|empty|unavailable)",
    ]
    for line in lines:
        if any(re.search(pattern, line, re.I) for pattern in downstream_patterns):
            return "past-mountpoint-validation", line
    return None, None


def exercise(probe):
    executable = Path("/product/lurker")
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "amd64"):
        return probe.blocked("mountpoint-contract", "Requires the assigned Linux x86-64 build")
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked("mountpoint-contract", "Assigned executable /product/lurker is absent or not executable")
    rows = {
        "without-no-mount": ["open", "--method", "luks2", "--mode", "unprivileged", "source.bin"],
        "with-no-mount": ["open", "--method", "luks2", "--mode", "unprivileged", "--no-mount", "source.bin"],
    }
    argv = list(probe.inputs["argv"])
    assert argv == rows[probe.variant], "Resolved argv conflict"
    assert probe.inputs["source"] == "source.bin"
    assert probe.inputs["no_mount"] == (probe.variant == "with-no-mount")
    root = Path(tempfile.mkdtemp(prefix="open-arguments-", dir=probe.tmp))
    processes = []
    source = root / "source.bin"
    invoked = False
    read_recorded = False
    try:
        paths = {name: root / name for name in ("home", "config", "data", "cache", "state", "runtime", "tmp")}
        for path in paths.values():
            path.mkdir(mode=0o700)
        env = {
            "PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "TERM": "dumb",
            "HOME": str(paths["home"]), "XDG_CONFIG_HOME": str(paths["config"]),
            "XDG_DATA_HOME": str(paths["data"]), "XDG_CACHE_HOME": str(paths["cache"]),
            "XDG_STATE_HOME": str(paths["state"]), "XDG_RUNTIME_DIR": str(paths["runtime"]),
            "TMPDIR": str(paths["tmp"]),
        }
        source.write_bytes(b"LURKER_ARGUMENT_SENTINEL\n")
        help_result = _run(executable, ["open", "--help"], root, env, processes, probe, "help")
        help_text = help_result["stdout"] + "\n" + help_result["stderr"]
        assert help_result["status"] == 0, "Public open help failed; evidence conflict"
        for spelling in ("--method", "--mode", "--no-mount"):
            assert spelling in help_text, "Public help contradicts required option: " + spelling
        assert "lurker open [OPTIONS] --no-mount SOURCE" in help_text, "Public help lacks the contracted unlock-only syntax"
        assert "Omit the mountpoint to unlock only with --no-mount." in help_text, "Public help contradicts the omission contract"
        invoked = True
        result = _run(executable, argv, root, env, processes, probe, "invoke")
        classification, passage = _classify(result)
        probe.capture("invoke", "classification_passage", passage)
        try:
            probe.check("mountpoint-contract", classification)
        finally:
            content = source.read_bytes()
            probe.capture("reread-source", "observer_read", {"path": str(source), "byte_length": len(content), "bytes": list(content)})
            read_recorded = True
            probe.check("source-preserved", content.decode("ascii"))
    finally:
        try:
            _release(processes, probe)
            if invoked and not read_recorded:
                content = source.read_bytes()
                probe.capture("cleanup-owned-state", "source_read_after_interruption", {
                    "path": str(source), "byte_length": len(content), "bytes": list(content)})
        except BaseException:
            # Do not dispose of state when release or evidence preservation failed.
            raise
        else:
            shutil.rmtree(root)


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
