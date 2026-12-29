"""Exercise the independent observers using local fixtures only."""

import contextlib
import io
import json
import os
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
