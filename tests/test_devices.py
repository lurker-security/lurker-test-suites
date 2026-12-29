"""Validate the device plans in memory. No hardware is needed or queried."""

import json
import unittest

from suite.devices import register
from suite.model import Suite


class PhysicalDrivePlans(unittest.TestCase):
    def setUp(self):
        suite = Suite()
        register(suite)
        self.definition = suite.definition()
        (self.matrix,) = self.definition["matrices"]

    def test_nothing_is_selected_or_bound(self):
        self.assertEqual([], self.definition["hosts"])
        self.assertEqual([], self.definition["campaigns"])
        self.assertIn("/dev/sdx", self.matrix.pop("description"))
        self.assertNotIn("/dev/", json.dumps(self.definition))
        expected = dict.fromkeys(self.matrix["columns"], "off")
        self.assertEqual(10, len(expected))
        for row in self.matrix["variants"]:
            self.assertEqual(expected, row["cells"])
        for case in self.definition["cases"]:
            self.assertTrue(case["disabled"])
            self.assertTrue(case["exclusive"])
            self.assertIn("device-class", case["when"])
            self.assertEqual([], case["hosts"])
            self.assertFalse(case.get("build") or case.get("fixture"))
            for phase in case["steps"]:
                self.assertEqual(
                    {"kind": "command", "command": "device-unavailable-no-worker"},
                    phase["task"],
                )

    def test_only_native_profiles_are_present(self):
        rows = [row["config"] for row in self.matrix["variants"]]
        self.assertEqual(12, len(rows))
        self.assertEqual(
            {
                ("Linux", "LUKS2"),
                ("Linux", "LUKS1"),
                ("Linux", "VeraCrypt"),
                ("FreeBSD", "GELI"),
                ("FreeBSD", "VeraCrypt"),
                ("NetBSD", "CGD"),
                ("OpenBSD", "softraid CRYPTO"),
                ("OpenBSD", "VeraCrypt"),
                ("DragonFly BSD", "LUKS1"),
                ("DragonFly BSD", "VeraCrypt"),
                ("macOS", "Apple"),
                ("macOS", "VeraCrypt"),
            },
            {(row["os"], row["method"]) for row in rows},
        )
        for row in rows:
            if row["os"] == "macOS":
                self.assertEqual(
                    "APFS" if row["method"] == "Apple" else "exFAT", row["fs"]
                )
            if row["method"] == "softraid CRYPTO":
                self.assertEqual("Whole scratch disk", row["device-class"])

    def test_refusals_are_independent_and_release_follows_readback(self):
        cases = {c["key"]: c for c in self.definition["cases"]}
        checks = {b["key"]: b for b in self.definition["behaviors"]}
        lifecycle = cases.pop("device-lifecycle")["steps"]
        self.assertEqual(
            ["create", "open", "write", "close", "reopen", "read", "release"],
            [p["key"] for p in lifecycle],
        )
        previous = []
        for phase in lifecycle:
            self.assertEqual(previous, phase["requires"])
            previous = [phase["key"]]
            self.assertEqual("allow", checks[phase["behaviors"][0]]["expectation"])
        self.assertEqual(
            {"device-confirmation", "device-size", "device-busy"}, cases.keys()
        )
        for case in cases.values():
            (phase,) = case["steps"]
            self.assertEqual([], phase["requires"])
            check = checks[phase["behaviors"][0]]
            self.assertEqual("refuse", check["expectation"])
            self.assertEqual("stdout", check["check"]["field"])
            self.assertIn(phase["action"], check["check"]["value"])
