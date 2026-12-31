import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def _complete_file(path):
    evidence = {"opened": False, "regular": False, "byte_count": None}
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as reader:
            evidence["opened"] = True
            evidence["regular"] = stat.S_ISREG(os.fstat(reader.fileno()).st_mode)
            if not evidence["regular"]:
                return False, evidence
            count = 0
            while True:
                chunk = reader.read(65536)
                if not chunk:
                    del chunk
                    break
                count += len(chunk)
                del chunk
            evidence["byte_count"] = count
        return count == 32, evidence
    except OSError as exc:
        evidence["errno"] = exc.errno
        return False, evidence


def _collect(child, deadline):
    stdout, stderr = child.communicate(timeout=max(0.001, deadline - time.monotonic()))
    return {
        "pid": child.pid,
        "returncode": child.returncode,
        "stdout": stdout.decode("utf-8", errors="replace"),
        "stderr": stderr.decode("utf-8", errors="replace"),
    }


def exercise(probe):
    first_check = "2.publication-outcomes"
    executable = probe.product / "lurker"
    if sys.platform != "linux":
        return probe.blocked(first_check, "This implementation requires the supplied revision-matched Linux executable and Linux process-control runner.")
    if not executable.is_file() or not os.access(executable, os.X_OK):
        return probe.blocked(first_check, "Missing executable revision-matched product artifact: " + str(executable))
    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        return probe.blocked(first_check, "A nonprivileged process-control worker is required.")

    root = None
    children = []
    output = None
    try:
        try:
            root = Path(tempfile.mkdtemp(prefix="publication-", dir=probe.tmp))
            directories = {name: root / name for name in ("output", "home", "config", "data", "cache", "temporary")}
            for directory in directories.values():
                directory.mkdir(mode=0o700)
            output = directories["output"]
            destination = probe.inputs["1.destination"]
            try:
                (output / destination).lstat()
            except FileNotFoundError:
                pass
            else:
                raise RuntimeError("Fresh destination is unexpectedly occupied")
            if list(output.iterdir()):
                raise RuntimeError("Fresh output directory is not empty")
        except OSError as exc:
            return probe.blocked(first_check, "Cannot prepare writable private local filesystem state: " + str(exc))

        environment = {
            "HOME": str(directories["home"]),
            "XDG_CONFIG_HOME": str(directories["config"]),
            "XDG_DATA_HOME": str(directories["data"]),
            "XDG_CACHE_HOME": str(directories["cache"]),
            "TMPDIR": str(directories["temporary"]),
            "LC_ALL": "C",
        }
        argv = [str(executable), "generateKeyFile", destination]
        options = dict(cwd=output, env=environment, stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        # Step 1: keep the actual handles locally; capture their non-secret identities.
        publishers = []
        publisher_a = subprocess.Popen(argv, **options)
        children.append(publisher_a)
        publishers.append(publisher_a)
        publisher_b = subprocess.Popen(argv, **options)
        children.append(publisher_b)
        publishers.append(publisher_b)
        probe.capture("1", "publishers", [{"actor": label, "pid": child.pid}
                                             for label, child in zip(("A", "B"), publishers)])

        # Step 2: classify the loser only after both completions are collected.
        deadline = time.monotonic() + 20
        records = [_collect(child, deadline) for child in publishers]
        probe.capture("2", "completions", records)
        successes = sorted(record["returncode"] == 0 for record in records)
        probe.check("2.publication-outcomes", successes)
        losers = [record for record in records if record["returncode"] != 0]
        if len(losers) != 1:
            raise AssertionError("Expected exactly one unsuccessful publisher")
        diagnostic = losers[0]["stdout"] + losers[0]["stderr"]
        probe.check("2.loser-refusal", diagnostic,
                    re.fullmatch(probe.expected("2.loser-refusal"), diagnostic) is not None)

        # Step 3: new reader and enumeration, without retaining credential bytes.
        complete, evidence = _complete_file(output / probe.inputs["3.destination"])
        probe.capture("3", "file-inspection", evidence)
        probe.check("3.complete-file", complete)
        remnants = sorted(path.name for path in output.iterdir() if path.name.startswith(".lurker-key-"))
        probe.check("3.staging-released", remnants)

        # Step 4: retain the same filesystem and environment for the retry.
        replay_argv = [str(executable), "generateKeyFile", probe.inputs["4.destination"]]
        replay = subprocess.Popen(replay_argv, **options)
        children.append(replay)
        replay_record = _collect(replay, time.monotonic() + 15)
        probe.capture("4", "completion", replay_record)
        probe.check("4.replay-refused", replay_record["returncode"] == 0)
        replay_diagnostic = replay_record["stdout"] + replay_record["stderr"]
        probe.check("4.refusal-reason", replay_diagnostic,
                    probe.expected("4.refusal-reason") in replay_diagnostic)

        # Step 5: inspect again through a distinct fresh reader.
        complete, evidence = _complete_file(output / probe.inputs["5.destination"])
        probe.capture("5", "file-inspection", evidence)
        probe.check("5.complete-file", complete)
        remnants = sorted(path.name for path in output.iterdir() if path.name.startswith(".lurker-key-"))
        probe.check("5.staging-released", remnants)
    finally:
        # Step 6: evidence recording cannot prevent resource cleanup.
        try:
            if root is not None:
                snapshot = {
                    "children": [{"pid": child.pid, "returncode": child.poll()} for child in children],
                    "output_entries": sorted(path.name for path in output.iterdir())
                        if output is not None and output.is_dir() else [],
                }
                probe.capture("6", "before-cleanup", snapshot)
        finally:
            errors = []
            for child in children:
                try:
                    if child.poll() is None:
                        try:
                            child.terminate()
                        except ProcessLookupError:
                            pass
                        try:
                            child.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            child.kill()
                            child.wait(timeout=3)
                    else:
                        child.wait(timeout=2)
                except BaseException as exc:
                    errors.append(exc)
                finally:
                    for stream in (child.stdout, child.stderr):
                        if stream is not None:
                            try:
                                stream.close()
                            except BaseException as exc:
                                errors.append(exc)
            if root is not None:
                try:
                    shutil.rmtree(root)
                except BaseException as exc:
                    errors.append(exc)
            if errors:
                raise RuntimeError("Owned-state cleanup failed") from errors[0]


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
