"""Operator-bound probes of an installed CLI or a prepared native desktop."""

import argparse
import configparser
import json
import math
import os
import platform
import plistlib
import re
import stat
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


# These are display-free Slint tests in lurker-desktop/src/main.rs. They drive
# real components via the software renderer. No product CLI emulates the UI.
COMPONENTS = {
    "desktop-views": "main_window_renders_all_views_with_software_renderer",
    "desktop-methods": "method_buttons_and_unified_pages_follow_the_catalog",
    "desktop-slots": "key_slot_stepper_filters_input_and_stops_at_method_limits",
    "desktop-credentials": "credential_selectors_keep_drafts_and_submit_only_the_visible_choice",
    "desktop-theme": "theme_button_changes_only_the_workspace_on_all_tabs",
    "desktop-age": "desktop_file_round_trip_uses_only_the_active_credential",
}


def desktop_components(binary):
    failed = []
    for key, name in COMPONENTS.items():
        selector = f"tests::{name}"
        code, out, _ = invoke(
            binary,
            [
                "--exact",
                selector,
                "--format=pretty",
                "--test-threads=1",
                "--color=never",
            ],
            timeout=180,
        )
        # Libtest also exits zero for a renamed, filtered or ignored test.
        lines = [line for line in out.splitlines() if line]
        if (
            code == 0
            and len(lines) == 3
            and lines[0] == "running 1 test"
            and lines[1] == f"test {selector} ... ok"
            and lines[2].startswith(
                "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured;"
            )
        ):
            print(f"PASS {key}", flush=True)
        else:
            failed.append(key)
            print(f"FAIL {key} expected-single-passing-test", flush=True)
    check(not failed, "component-errors")


def asset(path, limit=1 << 20):
    meta = path.lstat()
    check(stat.S_ISREG(meta.st_mode) and not meta.st_mode & 0o111, "asset-type")
    check(0 < meta.st_size <= limit, "asset-size")
    return path.read_bytes()


def desktop_package(root):
    """Inspect the installed launcher. Do not launch a graphical session over SSH."""
    check(root.is_absolute() and root.is_dir(), "installation-required")
    system = platform.system()
    if system == "Darwin":
        contents = root / "Contents"
        info = plistlib.loads(asset(contents / "Info.plist"))
        expected = {
            "CFBundleIdentifier": "org.lurker.desktop",
            "CFBundlePackageType": "APPL",
            "CFBundleExecutable": "lurker-desktop",
            "CFBundleIconFile": "Lurker.icns",
        }
        check(
            isinstance(info, dict) and expected.items() <= info.items(), "app-identity"
        )
        programs = contents / "MacOS"
    else:
        entry = root / "share/applications/io.lurker.desktop.desktop"
        config = configparser.ConfigParser(interpolation=None)
        config.optionxform = str
        config.read_string(asset(entry).decode("utf-8"))
        expected = {
            "Type": "Application",
            "Name": "Lurker",
            "Terminal": "false",
            "Exec": "lurker-desktop",
            "Icon": "io.lurker.desktop",
            "StartupWMClass": "io.lurker.desktop",
        }
        check(
            config.has_section("Desktop Entry")
            and expected.items() <= config["Desktop Entry"].items(),
            "desktop-entry",
        )
        programs = root / "bin"
        if system == "Linux":
            check(
                os.readlink(programs / "lurker-desktop")
                == "../lib/lurker/bin/lurker-desktop",
                "public-launcher",
            )
            programs = root / "lib/lurker/bin"
    for name in ("lurker-desktop", "lurker-helper"):
        path = programs / name
        check(not path.is_symlink(), "native-program-required")
        executable(path)
    print("PASS desktop-launcher")

    if system == "Darwin":
        icon = asset(contents / "Resources/Lurker.icns", 16 << 20)
        check(
            len(icon) > 8
            and icon[:4] == b"icns"
            and int.from_bytes(icon[4:8], "big") == len(icon),
            "app-icon",
        )
    else:
        icons = root / "share/icons/hicolor"
        check(
            b"<svg" in asset(icons / "scalable/apps/io.lurker.desktop.svg"),
            "scalable-icon",
        )
        for size in (16, 22, 24, 32, 48, 64, 96, 128, 256, 512, 1024):
            scale = "512x512@2" if size == 1024 else f"{size}x{size}"
            png = asset(icons / scale / "apps/io.lurker.desktop.png", 16 << 20)
            check(
                png.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
                and png[16:24] == size.to_bytes(4, "big") * 2,
                f"icon-{size}",
            )
    print("PASS desktop-icons")


PROBES = {
    "cli-contract": cli_contract,
    "cli-age": cli_age,
    "desktop-components": desktop_components,
    "desktop-package": desktop_package,
}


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
    except (
        ValueError,
        OSError,
        configparser.Error,
        plistlib.InvalidFileException,
        subprocess.TimeoutExpired,
    ) as error:
        print(f"FAIL {options.probe} {type(error).__name__}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
