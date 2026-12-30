import re
import unittest

from suite.model import Suite, exit_code, marker, step


class DeclarationTest(unittest.TestCase):
    def test_command_is_a_fixed_reference_and_cases_default_to_disabled(self):
        with self.assertRaises(ValueError):
            step("do", "Run", "check", [], "action --args")
        call = step("do", "Run", "check", ["exit"], "check-runner")
        self.assertEqual(call["task"], {"kind": "command", "command": "check-runner"})
        suite = Suite()
        suite.action("check", "Check", "")
        suite.behavior("exit", "check", "Exit", "", check=exit_code(0))
        suite.case("checked", "Checked", "", steps=[call])
        self.assertTrue(suite.definition()["cases"][0]["disabled"])
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            suite.case("checked", "Checked again", "", steps=[call])

    def test_literal_markers_need_their_own_line(self):
        expected = re.compile(marker("PASS write [v1.0]")["value"])
        self.assertRegex("diagnostic\nPASS write [v1.0]\r\nmore", expected)
        for other in (
            "FAIL PASS write [v1.0]",
            "PASS write 1",
            "PASS write [v1.0] failed",
        ):
            self.assertNotRegex(other, expected)
        with self.assertRaises(ValueError):
            marker("PASS\nFAIL")

    def test_command_map_requires_named_commands_with_explicit_filters(self):
        selector = {"fs": ["ext4"]}
        call = step("do", "Run", "check", [], [("verify-ext4", selector)])
        self.assertEqual(
            call["task"],
            {
                "kind": "command_map",
                "routes": [{"command": "verify-ext4", "when": selector}],
            },
        )
        for invalid in (
            [],
            [("verify --fs ext4", selector)],
            [("verify-{{fs}}", selector)],
            [("verify", {})],
            [("verify", {"fs": []})],
            [("verify", {"fs": "ext4"})],
        ):
            with self.subTest(routes=invalid), self.assertRaises(ValueError):
                step("do", "Run", "check", [], invalid)

    def test_value_subsets_and_ticks_survive_dimension_sharing(self):
        suite = Suite()
        for key, platforms in (
            ("first", ["Linux", "macOS"]),
            ("other", ["macOS", "FreeBSD"]),
        ):
            suite.matrix(
                key,
                key,
                "",
                dimensions=["os"],
                columns=["action:test"],
                rows=[({"os": os}, {"action:test": "off"}) for os in platforms],
            )
        output = suite.definition()
        self.assertEqual(
            output["dimensions"][0]["values"], ["Linux", "macOS", "FreeBSD"]
        )
        self.assertEqual(output["matrices"][0]["values"], {"os": ["Linux", "macOS"]})
        self.assertEqual(output["matrices"][1]["values"], {"os": ["macOS", "FreeBSD"]})
        output["matrices"][0]["variants"][0]["cells"] = {}
        self.assertEqual(
            suite.definition()["matrices"][0]["variants"][0]["cells"],
            {"action:test": "off"},
        )

    def test_inconsistent_rows_are_rejected(self):
        valid = ({"os": "Linux"}, {"action:test": "required"})
        for rows in (
            [valid, valid],
            [({}, {})],
            [({"os": "Linux"}, {"action:missing": "off"})],
            [({"os": "Linux"}, {"action:test": "pass"})],
        ):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                Suite().matrix(
                    "one",
                    "One",
                    "",
                    dimensions=["os"],
                    columns=["action:test"],
                    rows=rows,
                )

    def test_use_all_keeps_scoped_support_even_when_shared_values_grow(self):
        suite = Suite()
        suite.matrix(
            "write",
            "Write",
            "",
            dimensions=["host", "os", "fs"],
            columns=[],
            rows=[
                ({"host": host, "os": "Linux", "fs": fs}, {})
                for host, fs in (("a", "ext4"), ("a", "XFS"), ("b", "ext4"))
            ],
            use_all=["fs"],
        )
        suite.matrix(
            "read",
            "Read",
            "",
            dimensions=["fs"],
            columns=[],
            rows=[({"fs": "APFS"}, {})],
        )
        result = suite.definition()
        write, read = result["matrices"]
        self.assertNotIn("fs", write["values"])
        self.assertEqual(read["values"]["fs"], ["APFS"])
        self.assertEqual(result["dimensions"][2]["values"], ["ext4", "XFS", "APFS"])
        self.assertEqual(
            [profile["when"] for profile in write["profiles"]],
            [
                {"host": ["a", "b"], "os": ["Linux"], "fs": ["ext4"]},
                {"host": ["a"], "os": ["Linux"], "fs": ["XFS"]},
            ],
        )
