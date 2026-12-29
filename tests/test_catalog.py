import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from suite import devices
from suite.__main__ import build


class CatalogTest(unittest.TestCase):
    def test_export_produces_reproducible_json_and_only_one_active_case(self):
        for args in ([], ["--smoke-only"]):
            with self.subTest(args=args):
                output = subprocess.check_output(
                    [sys.executable, "-B", "-m", "suite", *args]
                )
                result = json.loads(output)
                self.assertEqual(result, build(smoke_only=bool(args)))
                self.assertLess(len(output), 4 * 1024**2)
                self.assertNotIn("agents", result)
                self.assertEqual(
                    [c["key"] for c in result["cases"] if not c["disabled"]],
                    ["vault-smoke"],
                )
                self.assertEqual(len(result["hosts"]), 11)

    def test_smoke_is_identical_inside_the_complete_definition(self):
        smoke, full = build(smoke_only=True), build()
        for section in (
            "hosts",
            "cases",
            "actions",
            "behaviors",
            "campaigns",
            "matrices",
        ):
            for item in smoke[section]:
                self.assertIn(item, full[section])
        self.assertEqual([m["key"] for m in smoke["matrices"]], ["vault-lifecycle"])
        self.assertTrue(
            {"device-vault", "cli-interface", "fs-writable", "key-management"}.issubset(
                m["key"] for m in full["matrices"]
            )
        )

    def test_an_unintentionally_enabled_recipe_aborts_the_export(self):
        def unsafe(suite):
            suite.case("active", "Active by mistake", "", steps=[], disabled=False)

        with patch.object(devices, "register", unsafe), self.assertRaises(ValueError):
            build()
