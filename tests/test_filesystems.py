"""Check profile admission and case mapping without running any vault software."""

import unittest
from collections import Counter
from types import SimpleNamespace
from unittest.mock import Mock, patch

from runner import filesystems
from suite.filesystems import register
from suite.model import Suite


class FilesystemTests(unittest.TestCase):
    def setUp(self):
        suite = Suite()
        register(suite)
        definition = suite.definition()
        self.matrices = {m["key"]: m for m in definition["matrices"]}
        self.cases = definition["cases"]

    def test_installed_v01_scope(self):
        rows = [r["config"] for r in self.matrices["fs-writable"]["variants"]]
        self.assertEqual(
            Counter(r["os"] for r in rows),
            {
                "Linux": 156,
                "FreeBSD": 16,
                "OpenBSD": 8,
                "NetBSD": 7,
                "DragonFly BSD": 5,
                "macOS": 12,
            },
        )
        for r in rows:
            if r["os"] == "Linux" and r["fs-mode"] == "Unprivileged":
                self.assertNotEqual(r["fs"], "ZFS")
            if r["os"] == "macOS" and r["fs"] in ("Btrfs", "XFS"):
                self.assertEqual(r["method"], "VeraCrypt")
            if r["os"] == "DragonFly BSD" and r["fs"] == "FAT32":
                self.assertEqual(r["method"], "VeraCrypt")

    def test_one_disabled_command_per_variant(self):
        for matrix in self.matrices.values():
            for row in matrix["variants"]:
                config = row["config"]
                matches = [
                    c
                    for c in self.cases
                    if config["host"] in c["hosts"]
                    and all(config.get(k) in values for k, values in c["when"].items())
                ]
                self.assertEqual(len(matches), 1, config)
                case = matches[0]
                self.assertTrue(case["disabled"])
                (command,) = case["steps"]
                self.assertEqual(
                    command["task"], {"kind": "command", "command": case["key"]}
                )
                self.assertEqual(
                    {f"behavior:{b}" for b in command["behaviors"]},
                    {k for k, v in row["cells"].items() if v == "required"},
                )

    def test_profiles_are_bound_to_fixed_options_on_the_correct_platform(self):
        smoke = Mock()
        smoke.run.return_value = 0
        args = SimpleNamespace()
        for profile in filesystems.profiles(filesystems.WRITABLE):
            with patch(
                "os.uname", return_value=SimpleNamespace(sysname=profile.system)
            ):
                self.assertEqual(filesystems.execute(args, profile, smoke), 0)
            smoke.run.assert_called_with(
                args,
                method=profile.method,
                filesystem=profile.filesystem,
                size_mib=profile.size_mib,
                mode=None if profile.mode == "native" else profile.mode,
            )
        smoke.reset_mock()
        with (
            patch("os.uname", return_value=SimpleNamespace(sysname="Wrong")),
            patch("builtins.print"),
        ):
            self.assertNotEqual(filesystems.execute(args, profile, smoke), 0)
        smoke.run.assert_not_called()

    def test_size_depends_on_filesystem(self):
        self.assertGreater(
            filesystems.Profile("NetBSD", "cgd", "hammer2", "native").size_mib, 1025
        )
        self.assertEqual(
            filesystems.Profile("FreeBSD", "geli", "btrfs", "native").size_mib, 4096
        )

    def test_experiments_require_opt_in_and_never_write_apfs(self):
        experiments = set(filesystems.profiles(filesystems.EXPERIMENTAL))
        self.assertFalse(
            experiments.intersection(filesystems.profiles(filesystems.WRITABLE))
        )
        self.assertEqual(len(self.matrices["fs-experimental"]["variants"]), 48)
        smoke = Mock()
        args = SimpleNamespace(allow_experimental=False)
        for p in experiments:
            self.assertNotEqual(p.filesystem, "apfs")
            with (
                patch("os.uname", return_value=SimpleNamespace(sysname=p.system)),
                patch("builtins.print"),
            ):
                self.assertEqual(filesystems.execute(args, p, smoke), 1)
        smoke.run.assert_not_called()
        args.allow_experimental = True
        with (
            patch("os.uname", return_value=SimpleNamespace(sysname="Linux")),
            patch("builtins.print"),
        ):
            apfs = filesystems.Profile("Linux", "luks2", "apfs", "privileged")
            self.assertEqual(filesystems.execute(args, apfs, smoke), 1)
            smoke.run.assert_not_called()
            hammer = filesystems.Profile("Linux", "luks2", "hammer2", "privileged")
            filesystems.execute(args, hammer, smoke)
            smoke.run.assert_called_once_with(
                args,
                method="luks2",
                filesystem="hammer2",
                size_mib=512,
                mode="privileged",
            )
