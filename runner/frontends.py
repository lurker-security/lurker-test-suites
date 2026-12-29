"""Operator-bound probes of an installed CLI or a prepared native desktop."""

import argparse
import json
import math
import os
import platform
import re
import subprocess
import tempfile
from pathlib import Path

# Pin the public surface independently of the binary under test (S01 and A01).
ACTIONS = [
    "create",
    "open",
    "close",
    "encrypt",
    "decrypt",
    "session",
    "addKey",
    "removeKey",
    "changeKey",
    "testKey",
    "generatePassphrase",
    "generateKeyFile",
    "generateKeyPair",
    "metadataDump",
    "metadataBackup",
    "metadataRestore",
    "metadataRepair",
    "recipientExport",
    "recipientSet",
    "signatureCreate",
    "signatureVerify",
    "benchmark",
    "check",
    "scramble",
    "shred",
]


class Failure(Exception):
    """Only pass fixed probe diagnostics to AirStrike, never program output."""


def check(condition, reason):
    if not condition:
        raise Failure(reason)


def executable(path):
    check(
        path.is_absolute() and path.is_file() and os.access(path, os.X_OK),
        "executable-required",
    )


def invoke(binary, args, *, timeout=15, expect_empty=False):
    """Isolate ambient credentials, private drafts and working files per invocation."""
    executable(binary)
    with tempfile.TemporaryDirectory(prefix="frontend-") as root:
        scratch = Path(root).resolve()
        work, home, tmp = (scratch / name for name in ("payload", "home", "tmp"))
        for path in (work, home, tmp):
            path.mkdir(mode=0o700)
        env = {
            "PATH": "/usr/bin:/bin:/usr/local/bin:/usr/pkg/bin",
            "HOME": str(home),
            "TMPDIR": str(tmp),
            "NO_COLOR": "1",
        }
        with (
            tempfile.TemporaryFile(dir=root) as out,
            tempfile.TemporaryFile(dir=root) as err,
        ):
            result = subprocess.run(
                [binary, *args],
                cwd=work,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                timeout=timeout,
                check=False,
            )
            captured = []
            for stream in (out, err):
                stream.seek(0)
                data = stream.read(65537)
                check(len(data) <= 65536, "unexpected-output-size")
                captured.append(data.decode("utf-8"))
        if expect_empty:
            check(
                not any(any(p.iterdir()) for p in (work, home, tmp)), "unexpected-file"
            )
        return result.returncode, *captured


def cli_contract(binary):
    def success(*args):
        code, out, err = invoke(binary, args, expect_empty=True)
        check(code == 0 and not err, "cli-help-exit")
        return out

    help_text = success("--help")
    names = re.findall(r"^  ([a-z][A-Za-z0-9]*)[ \t]{2,}\S", help_text, re.MULTILINE)
    check(sorted(names) == sorted(ACTIONS), "public-action-set")
    print("PASS cli-catalog")
    check(
        re.fullmatch(r"lurker \d+\.\d+\.\d+[-+\w.]*\n", success("--version")),
        "version-format",
    )
    print("PASS cli-version")
    for action, alias in (("open", "mount"), ("close", "unmount")):
        canonical = success(action, "--help")
        check(canonical.startswith(f"lurker {action} [OPTIONS] "), "action-usage")
        check(success(alias, "--help") == canonical, "alias-help")
    print("PASS cli-aliases")

    unknown = "lurker-lab-unrecognized-subcommand"
    for name, args, message in (
        ("unknown", [unknown], f'Unknown action "{unknown}". Run lurker help.'),
        ("slot", ["testKey", "--key-slot", "-1", "missing"], "Slot must be in 0–31."),
    ):
        code, out, err = invoke(binary, args, expect_empty=True)
        check(
            code == 1 and not out and err == f"lurker: {message}\n",
            f"{name}-diagnostic",
        )
        print(f"PASS cli-{name}")


def cli_age(binary):
    # A02 checks one verified file operation. Throughput varies across hosts.
    code, out, err = invoke(
        binary, ["benchmark", "--method", "age", "--json"], timeout=180
    )
    check(code == 0 and not err, "benchmark-exit")
    rows = json.loads(out)
    check(
        isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict),
        "benchmark-rows",
    )
    row = rows[0]
    system = platform.system()
    host = "macos" if system == "Darwin" else system.lower()
    check(
        set(row) == {"host", "method", "workload", "seconds", "MiB_per_second"},
        "benchmark-fields",
    )
    check(row["host"] == host and row["method"] == "age", "benchmark-identity")
    check(
        row["workload"] == "4 MiB round trip including setup and verification",
        "benchmark-workload",
    )
    seconds, rate = row["seconds"], row["MiB_per_second"]
    check(
        all(type(v) is float and math.isfinite(v) and v > 0 for v in (seconds, rate)),
        "benchmark-units",
    )
    check(math.isclose(seconds * rate, 8.0), "benchmark-amount")
    print("PASS cli-age")


PROBES = {"cli-contract": cli_contract, "cli-age": cli_age}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("probe", choices=PROBES)
    parser.add_argument("artifact", type=Path)
    options = parser.parse_args()
    try:
        check(os.geteuid() != 0, "login-user-required")
        PROBES[options.probe](options.artifact)
    except Failure as error:
        print(f"FAIL {options.probe} {error}")
        return 1
    except (ValueError, OSError, subprocess.TimeoutExpired) as error:
        print(f"FAIL {options.probe} {type(error).__name__}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
