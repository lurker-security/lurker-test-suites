import json
import subprocess
import sys
import unittest
from itertools import product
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

    def test_default_smoke_checks_are_unchanged_in_the_full_catalog(self):
        smoke, full = build(smoke_only=True), build()
        for section in ("hosts", "actions", "behaviors", "campaigns"):
            for item in smoke[section]:
                self.assertIn(item, full[section])
        [defaults] = smoke["matrices"]
        self.assertEqual(defaults["key"], "vault-lifecycle")
        matrix = full["matrices"][0]
        for key in ("key", "dimensions", "columns"):
            self.assertEqual(defaults[key], matrix[key])
        self.assertEqual(
            defaults["variants"],
            [row for row in matrix["variants"] if "required" in row["cells"].values()],
        )
        self.assertEqual(
            smoke["cases"][0]["steps"][0]["behaviors"],
            full["cases"][0]["steps"][0]["behaviors"],
        )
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

    def test_shared_values_only_generate_supported_tuples_for_each_matrix(self):
        for matrix in build()["matrices"]:
            with self.subTest(matrix=matrix["key"]):
                axes = matrix["dimensions"]
                generated = []
                for profile in matrix["profiles"]:
                    self.assertTrue(profile["name"])
                    self.assertEqual(set(profile["when"]), set(axes))
                    generated.extend(product(*(profile["when"][d] for d in axes)))
                self.assertCountEqual(
                    generated,
                    [
                        tuple(row["config"][d] for d in axes)
                        for row in matrix["variants"]
                    ],
                )

    def test_each_executable_check_reaches_a_required_cell(self):
        definition = build()
        hosts = {host["key"] for host in definition["hosts"]}
        checks = {check["key"]: check for check in definition["behaviors"]}
        variants = {}
        for matrix in definition["matrices"]:
            for row in matrix["variants"]:
                for key, intent in row["cells"].items():
                    if intent == "required":
                        variants.setdefault(key, []).append(row["config"])

        def matches(filters, config):
            return all(config.get(key) in values for key, values in filters.items())

        for case in definition["cases"]:
            self.assertTrue(set(case["hosts"]).issubset(hosts))
            if "physical" in case["tags"]:
                # Device plans deliberately have no eligible cells or operator bindings.
                self.assertTrue(case["disabled"])
                continue
            for step in case["steps"]:
                self.assertEqual(
                    step["task"]["kind"],
                    "command_map" if case["key"] == "vault-smoke" else "command",
                )
                for key in step["behaviors"]:
                    check = checks[key]
                    action = check["action"]
                    self.assertEqual(step["action"], action)
                    rows = variants.get(f"behavior:{key}", []) + variants.get(
                        f"action:{action}", []
                    )
                    self.assertTrue(
                        any(
                            matches(case["when"], config)
                            and matches(check["when"], config)
                            and (
                                "host" not in config
                                or not case["hosts"]
                                or config["host"] in case["hosts"]
                            )
                            for config in rows
                        ),
                        f"{case['key']} cannot reach a ticked cell for {key}",
                    )

    def test_smoke_profile_constraints_do_not_suppress_other_matrices(self):
        definition = build()
        for matrix in definition["matrices"]:
            for row in matrix["variants"]:
                for rule in definition["exclusions"]:
                    self.assertFalse(
                        all(
                            row["config"].get(k) in allowed
                            for k, allowed in rule["when"].items()
                        ),
                        (matrix["key"], row["config"], rule["key"]),
                    )
