import unittest
from itertools import product

from suite.__main__ import build
from suite.filesystems import lifecycle_formats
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
        self.assertTrue(all(set(rule["when"]) == {"host", "os"} for rule in rules))
        generated = []
        for values in product(*(matrix["values"][dim] for dim in dims)):
            config = dict(zip(dims, values, strict=True))
            if any(
                all(config[k] in vs for k, vs in p["when"].items())
                for p in matrix["profiles"]
            ):
                generated.append(config)
        self.assertEqual(generated, [row["config"] for row in matrix["variants"]])

    def test_full_catalog_routes_every_supported_variant_to_one_fixed_command(self):
        full = build()
        matrix = full["matrices"][0]
        [case] = [c for c in full["cases"] if not c["disabled"]]
        [step] = case["steps"]
        routes = step["task"]["routes"]
        defaults = self.definition["matrices"][0]["variants"]
        self.assertEqual(step["task"]["kind"], "command_map")
        self.assertEqual(len(routes), 62)
        self.assertEqual(len(matrix["profiles"]), 11)
        self.assertEqual(len(matrix["variants"]), 132)
        self.assertEqual(set(matrix["values"]), {"host", "os"})
        # The V01 matrix supplies the independent list of stable tuples.
        # Its separate login-user route stays in that disabled matrix.
        writable = next(m for m in full["matrices"] if m["key"] == "fs-writable")
        expected = {
            (c["host"], c["os"], c["method"], c["fs"])
            for row in writable["variants"]
            if (c := row["config"])["fs-mode"] in ("Privileged", "Native")
        }
        routed = {}
        for route in routes:
            when = route["when"]
            self.assertEqual(set(when), set(matrix["dimensions"]))
            for values in product(*(when[d] for d in matrix["dimensions"])):
                self.assertNotIn(values, routed)
                routed[values] = route["command"]
        for row in matrix["variants"]:
            c = row["config"]
            expected.remove((c["host"], c["os"], c["method"], c["fs"]))
            self.assertEqual(
                c["credential"], "Keyfile" if c["os"] == "Linux" else "Passphrase"
            )
            self.assertTrue(all(c[d] in choices for d, choices in case["when"].items()))
            command = routed.pop(tuple(c[d] for d in matrix["dimensions"]))
            if row in defaults:
                self.assertEqual(command, "vault-smoke")
                continue
            self.assertEqual(row["cells"], dict.fromkeys(matrix["columns"], "off"))
            # The existing standalone case for this binding requests exactly
            # the same three labels and the correct authority on this Host.
            recipe = next(r for r in full["cases"] if r["key"] == command)
            self.assertTrue(recipe["disabled"])
            self.assertIn("fs-writable", recipe["tags"])
            self.assertIn(c["host"], recipe["hosts"])
            for dim in ("os", "method", "fs"):
                self.assertEqual(recipe["when"][dim], [c[dim]])
            self.assertEqual(
                recipe["when"]["fs-mode"],
                ["Privileged" if c["os"] == "Linux" else "Native"],
            )
        self.assertFalse(expected)
        self.assertFalse(routed)

    def test_linux_filesystems_use_the_selected_format_and_preserve_default_ticks(self):
        full = build()
        matrix = full["matrices"][0]
        rows = [
            row
            for row in matrix["variants"]
            if row["config"]["host"] == "ubuntu" and row["config"]["method"] == "LUKS2"
        ]
        self.assertEqual(
            [row["config"]["fs"] for row in rows],
            ["Btrfs", "ext4", "XFS", "NTFS", "exFAT", "FAT32", "ZFS"],
        )
        routes = full["cases"][0]["steps"][0]["task"]["routes"]
        for row in rows:
            config = row["config"]
            matching = [
                route["command"]
                for route in routes
                if all(config[d] in values for d, values in route["when"].items())
            ]
            fs = config["fs"]
            self.assertEqual(
                matching,
                [
                    "vault-smoke"
                    if fs == "Btrfs"
                    else f"fs-linux-luks2-{fs.lower()}-privileged"
                ],
            )
            self.assertEqual(
                set(row["cells"].values()), {"required" if fs == "Btrfs" else "off"}
            )

    def test_unknown_platform_or_missing_default_cannot_publish_an_incomplete_case(
        self,
    ):
        formats = lifecycle_formats()
        formats["Unknown", "LUKS2", "Btrfs"] = "unknown"
        with self.assertRaisesRegex(ValueError, "No Lurker profiles"):
            register(Suite(), formats=formats)
        del formats["Linux", "LUKS2", "Btrfs"]
        with self.assertRaisesRegex(ValueError, "Missing default"):
            register(Suite(), formats=formats)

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
