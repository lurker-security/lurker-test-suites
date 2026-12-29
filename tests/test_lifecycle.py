import unittest
from itertools import product

from suite.lifecycle import hosts_for, register
from suite.model import Suite


class LifecycleTest(unittest.TestCase):
    def setUp(self):
        suite = Suite()
        register(suite)
        self.definition = suite.definition()

    def test_exactly_one_variant_per_dedicated_host(self):
        hosts = self.definition["hosts"]
        self.assertEqual(len(hosts), 11)
        self.assertTrue(
            all(h["key"] == h["binding"] and h["transport"] == "ssh" for h in hosts)
        )
        self.assertTrue(all(h["test"] and h["parallelism"] == 1 for h in hosts))
        rows = self.definition["matrices"][0]["variants"]
        self.assertCountEqual(
            [row["config"]["host"] for row in rows], [h["key"] for h in hosts]
        )
        for row in rows:
            config = row["config"]
            self.assertIn(config["host"], hosts_for(config["os"]))
            self.assertEqual(
                config["credential"],
                "Keyfile" if config["os"] == "Linux" else "Passphrase",
            )
        self.assertEqual(len(hosts_for("Linux")), 6)
        with self.assertRaises(ValueError):
            hosts_for("linux")

    def test_regeneration_only_allows_true_default_profiles(self):
        [matrix] = self.definition["matrices"]
        dims = matrix["dimensions"]
        rules = self.definition["exclusions"]
        self.assertEqual(self.definition["cases"][0]["when"], matrix["values"])
        self.assertTrue(all(rule["invalid"] for rule in rules))
        self.assertTrue(
            all(set(rule["when"]) in ({"host", "os"}, set(dims)) for rule in rules)
        )
        generated = []
        for values in product(*(matrix["values"][dim] for dim in dims)):
            config = dict(zip(dims, values, strict=True))
            if not any(
                all(config[k] in vs for k, vs in rule["when"].items()) for rule in rules
            ):
                generated.append(config)
        self.assertEqual(generated, [row["config"] for row in matrix["variants"]])

    def test_one_real_command_and_ten_distinct_checks(self):
        [case] = self.definition["cases"]
        [campaign] = self.definition["campaigns"]
        [matrix] = self.definition["matrices"]
        [step] = case["steps"]
        self.assertFalse(case["disabled"])
        self.assertTrue(case["exclusive"])
        self.assertEqual(campaign["key"], "vault-smoke")
        self.assertEqual(campaign["cases"], [case["key"]])
        self.assertEqual(campaign["behaviors"], step["behaviors"])
        self.assertEqual(step["task"], {"kind": "command", "command": "vault-smoke"})
        self.assertEqual(step["timeout_ms"], 900_000)
        checks = self.definition["behaviors"]
        self.assertEqual([b["key"] for b in checks], step["behaviors"])
        stages = (
            "create",
            "open",
            "write",
            "read",
            "close",
            "reopen",
            "persistence",
            "release",
            "cleanup",
        )
        self.assertEqual(len(checks), len(stages) + 1)
        for stage, check in zip(stages, checks[:-1], strict=True):
            self.assertEqual(check["check"]["field"], "stdout")
            self.assertRegex(f"PASS {stage}\n", check["check"]["value"])
            self.assertNotRegex(f"FAIL {stage} interrupted\n", check["check"]["value"])
        self.assertEqual(
            checks[-1]["check"],
            {"field": "exit_code", "comparison": "equals", "value": "0"},
        )
        self.assertEqual(
            matrix["columns"], [f"behavior:{key}" for key in step["behaviors"]]
        )
        for variant in matrix["variants"]:
            self.assertEqual(
                variant["cells"], dict.fromkeys(matrix["columns"], "required")
            )
