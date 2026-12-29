"""Exercise the independent observers using local fixtures only."""

import contextlib
import io
import json
import os
import plistlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from runner import frontends as runner
from suite import frontends
from suite.lifecycle import HOSTS
from suite.model import Suite


def observe(probe, *args):
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream):
        probe(*args)
    return stream.getvalue().splitlines()


class CliProbes(unittest.TestCase):
    def test_coverage_is_opt_in_and_scoped_to_each_host(self):
        suite = Suite()
        frontends.register(suite)
        definition = suite.definition()
        matrix = next(m for m in definition["matrices"] if m["key"] == "cli-interface")
        cases = [c for c in definition["cases"] if "cli" in c["tags"]]
        self.assertEqual({c["key"] for c in cases}, {"cli-contract", "cli-age"})
        self.assertTrue(
            all(c["disabled"] and c["when"] == {"frontend": ["CLI"]} for c in cases)
        )
        self.assertEqual(
            {v["config"]["host"] for v in matrix["variants"]}, {h.key for h in HOSTS}
        )
        self.assertEqual(
            set(matrix["columns"]),
            {
                f"behavior:{key}"
                for case in cases
                for step in case["steps"]
                for key in step["behaviors"]
            },
        )

    @staticmethod
    def responses(_binary, args, **kwargs):
        if args == ("--help",):
            return 0, "".join(f"  {name:21} Purpose\n" for name in runner.ACTIONS), ""
        if args == ("--version",):
            return 0, "lurker 0.1.0\n", ""
        if args[-1] == "--help":
            action = {"mount": "open", "unmount": "close"}.get(args[0], args[0])
            return 0, f"lurker {action} [OPTIONS] SOURCE\n", ""
        if args == ["testKey", "--key-slot", "-1", "missing"]:
            return 1, "", "lurker: Slot must be in 0–31.\n"
        if args == ["lurker-lab-unrecognized-subcommand"]:
            return (
                1,
                "",
                'lurker: Unknown action "lurker-lab-unrecognized-subcommand". Run lurker help.\n',
            )
        raise AssertionError("unexpected command")

    def test_contract(self):
        with patch.object(runner, "invoke", self.responses):
            results = observe(runner.cli_contract, None)
        self.assertEqual(
            results,
            [
                f"PASS cli-{k}"
                for k in ("catalog", "version", "aliases", "unknown", "slot")
            ],
        )

    def test_wrong_diagnostic_or_extra_action_cannot_pass(self):
        for command, wrong in (
            (
                "--help",
                (0, self.responses(None, ("--help",))[1] + "  fake     Purpose\n", ""),
            ),
            ("testKey", (1, "", "lurker: unrelated refusal\n")),
            ("unmount", (0, "lurker open [OPTIONS] SOURCE\n", "")),
        ):

            def altered(binary, args, command=command, wrong=wrong, **kwargs):
                return (
                    wrong
                    if args[0] == command
                    else self.responses(binary, args, **kwargs)
                )

            with (
                self.subTest(command=command),
                patch.object(runner, "invoke", altered),
                self.assertRaises(runner.Failure),
            ):
                observe(runner.cli_contract, None)

    def test_child_is_isolated_and_written_files_are_detected(self):
        with tempfile.TemporaryDirectory() as root:
            binary = Path(root) / "demo"
            binary.write_text(
                f"#!{sys.executable}\nimport os,sys\n"
                "if 'SENSITIVE' in os.environ: sys.exit(2)\n"
                "if sys.argv[1] == 'write': open('leftover', 'w').close()\n"
            )
            binary.chmod(0o700)
            with patch.dict(os.environ, {"SENSITIVE": "never-inherit"}):
                self.assertEqual(
                    runner.invoke(binary, ["read"], expect_empty=True), (0, "", "")
                )
                with self.assertRaisesRegex(runner.Failure, "unexpected-file"):
                    runner.invoke(binary, ["write"], expect_empty=True)
            self.assertEqual(list(Path(root).iterdir()), [binary])

    def test_benchmark_matches_host_units_and_workload(self):
        row = {
            "method": "age",
            "host": "macos",
            "seconds": 2.0,
            "MiB_per_second": 4.0,
            "workload": "4 MiB round trip including setup and verification",
        }
        with (
            patch.object(runner.platform, "system", return_value="Darwin"),
            patch.object(runner, "invoke") as call,
        ):
            call.return_value = (0, json.dumps([row]), "")
            self.assertEqual(observe(runner.cli_age, None), ["PASS cli-age"])
            call.assert_called_once_with(
                None, ["benchmark", "--method", "age", "--json"], timeout=180
            )
            for changes in (
                {"host": "linux"},
                {"seconds": True},
                {"seconds": 1.0},
                {"method": "other"},
            ):
                call.return_value = (0, json.dumps([row | changes]), "")
                with self.assertRaises(runner.Failure):
                    runner.cli_age(None)


class DesktopPackage(unittest.TestCase):
    @staticmethod
    def programs(path):
        path.mkdir(parents=True)
        for name in ("lurker-desktop", "lurker-helper"):
            binary = path / name
            binary.write_text("launcher placeholder")
            binary.chmod(0o700)

    def test_mac_bundle_requires_matching_launcher_and_icon_header(self):
        with (
            tempfile.TemporaryDirectory() as name,
            patch.object(runner.platform, "system", return_value="Darwin"),
        ):
            root = Path(name)
            contents = root / "Contents"
            self.programs(contents / "MacOS")
            info = {
                "CFBundleIdentifier": "org.lurker.desktop",
                "CFBundlePackageType": "APPL",
                "CFBundleExecutable": "lurker-desktop",
                "CFBundleIconFile": "Lurker.icns",
            }
            (contents / "Info.plist").write_bytes(plistlib.dumps(info))
            icon = contents / "Resources/Lurker.icns"
            icon.parent.mkdir()
            icon.write_bytes(b"icns\0\0\0\x09X")
            self.assertEqual(
                observe(runner.desktop_package, root),
                ["PASS desktop-launcher", "PASS desktop-icons"],
            )
            icon.write_bytes(b"icns\0\0\0\x09")
            with self.assertRaisesRegex(runner.Failure, "app-icon"):
                observe(runner.desktop_package, root)

    def test_unix_launchers_use_platform_layout_and_expected_dimensions(self):
        for system in ("FreeBSD", "Linux"):
            with (
                self.subTest(system=system),
                tempfile.TemporaryDirectory() as name,
                patch.object(runner.platform, "system", return_value=system),
            ):
                root = Path(name)
                if system == "Linux":
                    (root / "bin").mkdir()
                    (root / "bin/lurker-desktop").symlink_to(
                        "../lib/lurker/bin/lurker-desktop"
                    )
                    self.programs(root / "lib/lurker/bin")
                else:
                    self.programs(root / "bin")
                entry = root / "share/applications/io.lurker.desktop.desktop"
                entry.parent.mkdir(parents=True)
                entry.write_text(
                    "[Desktop Entry]\nType=Application\nName=Lurker\nTerminal=false\nExec=lurker-desktop\nIcon=io.lurker.desktop\nStartupWMClass=io.lurker.desktop\n"
                )
                icons = root / "share/icons/hicolor"
                (icons / "scalable/apps").mkdir(parents=True)
                (icons / "scalable/apps/io.lurker.desktop.svg").write_text("<svg/>")
                for size in (16, 22, 24, 32, 48, 64, 96, 128, 256, 512, 1024):
                    scale = "512x512@2" if size == 1024 else f"{size}x{size}"
                    png = icons / scale / "apps/io.lurker.desktop.png"
                    png.parent.mkdir(parents=True)
                    png.write_bytes(
                        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
                        + size.to_bytes(4, "big") * 2
                    )
                self.assertEqual(
                    observe(runner.desktop_package, root),
                    ["PASS desktop-launcher", "PASS desktop-icons"],
                )
                png.write_bytes(b"wrong header")
                with self.assertRaisesRegex(runner.Failure, "icon-1024"):
                    observe(runner.desktop_package, root)


class DesktopComponents(unittest.TestCase):
    @staticmethod
    def receipt(selected):
        return (
            f"\nrunning 1 test\ntest {selected} ... ok\n\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
            "77 filtered out; finished in 0.02s\n\n"
        )

    def test_every_checked_behavior_runs_its_native_test_exactly_once(self):
        suite = Suite()
        frontends.register(suite)
        definition = suite.definition()
        case = next(c for c in definition["cases"] if c["key"] == "desktop-components")
        self.assertTrue(case["disabled"])
        self.assertEqual(case["when"], {"frontend": ["Desktop"]})
        selectors = []

        def run(_binary, args, **_):
            self.assertEqual(args[0], "--exact")
            selectors.append(args[1])
            return 0, self.receipt(args[1]), ""

        with patch.object(runner, "invoke", run):
            results = observe(runner.desktop_components, None)
        self.assertEqual(
            selectors, [f"tests::{name}" for name in runner.COMPONENTS.values()]
        )
        self.assertEqual(
            results, [f"PASS {key}" for key in case["steps"][0]["behaviors"]]
        )

    def test_renamed_or_skipped_test_is_a_failure_without_leaking_output(self):
        for raw in (
            "running 0 tests\ntest result: ok. 0 passed",
            self.receipt("tests::other"),
            self.receipt("tests::example").replace("... ok", "... ignored"),
            self.receipt("tests::example").replace("1 passed", "0 passed"),
        ):
            stream = io.StringIO()
            with (
                self.subTest(raw=raw),
                contextlib.redirect_stdout(stream),
                patch.object(runner, "COMPONENTS", {"desktop-views": "example"}),
                patch.object(runner, "invoke", return_value=(0, raw, "private")),
                self.assertRaises(runner.Failure),
            ):
                runner.desktop_components(None)
            self.assertEqual(
                stream.getvalue(), "FAIL desktop-views expected-single-passing-test\n"
            )
