"""Exercise the installed-CLI workflow using synthetic files and a fake mount."""

import contextlib
import io
import os
import signal
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "runner"))
import vault_smoke as smoke


class FakeCli:
    def __init__(self, system, fault="", profile=None):
        self.system = system
        self.fault = fault
        self.calls = []
        self.active = False
        self.saved = None
        self.prompt_reply = None
        self.profile = profile or {}

    def __call__(self, argv, env, prompts, password, timeout):
        method, binary, sudo = smoke.PROFILES[self.system]
        expected = ([sudo, "-n", "--"] if sudo else []) + [binary]
        assert argv[: len(expected)] == expected
        action, *options = argv[len(expected) :]
        self.calls.append(action)
        assert "--force" not in options
        if action == "close":
            assert not prompts
            assert self.active
            if self.fault == "close":
                raise smoke.Failure("cli-exit-1")
            payload = Path(options[0]) / "sample.bin"
            if payload.exists():
                self.saved = payload.read_bytes()
                payload.unlink()
            self.active = False
            return

        if self.system == "Linux":
            assert password is None and not prompts
            assert options.pop(0) == "--key-file"
            key = Path(options.pop(0)).read_bytes()
            assert len(key) == 32
        else:
            assert prompts == (
                [b"Passphrase:", b"Confirm passphrase:"]
                if action == "create"
                else [b"Passphrase:"]
            )
            assert len(password) == 43
            key = password
        explicit = []
        if self.profile:
            explicit = ["--method", self.profile["method"]]
            if self.profile.get("mode"):
                explicit += ["--mode", self.profile["mode"]]
        if action == "create":
            self.prompt_reply = key
            size = self.profile.get("size_mib", 512)
            assert options[-1] == f"--size={size}MiB"
            if explicit:
                explicit += ["--filesystem", self.profile["filesystem"]]
            assert options[:-2] == explicit
            image = Path(options[-2])
            assert not image.exists() and image.parent == Path(env["HOME"])
            with image.open("xb") as stream:
                stream.truncate(size * 1024**2)
            if self.system == "NetBSD":
                image.with_suffix(".img.cgdparams").write_bytes(b"params")
            return

        assert action == "open" and self.prompt_reply == key and not self.active
        assert options[:-2] == (
            explicit
            or (["--method", method] if self.saved is None or method == "cgd" else [])
        )
        assert Path(options[-2]).is_file()
        leaf = Path(options[-1])
        assert leaf.is_dir() and not any(leaf.iterdir())
        self.active = self.fault != "absent"
        if self.fault == "cancel":
            # Invoke the runner's handler in-process. No OS signals are sent.
            signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
        if self.saved is not None:
            payload = b"changed" if self.fault == "stale" else self.saved
            (leaf / "sample.bin").write_bytes(payload)


class Lifecycle(unittest.TestCase):
    def scenario(self, system="Linux", fault="", **profile):
        fake = FakeCli(system, fault, profile)
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as scratch:
            args = SimpleNamespace(scratch=scratch, lurker=None)
            old_mask = os.umask(0o027)
            handler = signal.getsignal(signal.SIGTERM)
            try:
                with (
                    patch.object(
                        smoke.os, "uname", return_value=SimpleNamespace(sysname=system)
                    ),
                    patch.object(smoke, "program", side_effect=str),
                    patch.object(smoke, "private_command", fake),
                    patch.object(
                        smoke, "mounted", side_effect=lambda _leaf: fake.active
                    ),
                    contextlib.redirect_stdout(out),
                ):
                    code = smoke.run(args, **profile)
                retained = [p.name for p in Path(scratch).iterdir()]
            finally:
                self.assertEqual(os.umask(old_mask), 0o027)
                self.assertEqual(signal.getsignal(signal.SIGTERM), handler)
        return fake, code, out.getvalue().splitlines(), retained

    def test_native_default_each_os(self):
        stages = [
            "create",
            "open",
            "write",
            "read",
            "close",
            "reopen",
            "persistence",
            "release",
            "cleanup",
        ]
        for platform in smoke.PROFILES:
            with self.subTest(platform=platform):
                fake, code, lines, retained = self.scenario(platform)
                self.assertEqual(lines, ["PASS " + stage for stage in stages])
                self.assertEqual(code, 0)
                self.assertEqual(
                    fake.calls, ["create", "open", "close", "open", "close"]
                )
                self.assertFalse(retained)

    def test_explicit_file_profiles_preserve_mode_and_method(self):
        for platform, profile in (
            (
                "Linux",
                {"method": "luks2", "filesystem": "ext4", "mode": "unprivileged"},
            ),
            (
                "Linux",
                {"method": "veracrypt", "filesystem": "xfs", "mode": "privileged"},
            ),
            ("NetBSD", {"method": "cgd", "filesystem": "hammer2", "size_mib": 1032}),
        ):
            with self.subTest(platform=platform, profile=profile):
                fake, code, lines, retained = self.scenario(platform, **profile)
                self.assertEqual(code, 0, lines)
                self.assertEqual(fake.calls.count("open"), 2)
                self.assertFalse(retained)

    def test_invalid_file_profiles_do_not_allocate_fixtures(self):
        for profile in (
            {"method": "apple", "filesystem": "apfs"},
            {"method": "luks2", "filesystem": "--force"},
            {"method": "luks2", "filesystem": "ext4", "mode": "--force"},
            {"method": "luks2", "filesystem": "ext4", "size_mib": -1},
            {"method": "luks2", "filesystem": "ext4", "size_mib": "512MiB"},
            {"filesystem": "ext4"},
        ):
            with self.subTest(profile=profile):
                fake, code, lines, retained = self.scenario(**profile)
                self.assertEqual(code, 1)
                self.assertTrue(lines[0].startswith("FAIL preflight "))
                self.assertFalse(fake.calls)
                self.assertFalse(retained)

    def test_persistence_failure_does_not_mask_cleanup(self):
        fake, code, lines, retained = self.scenario(fault="stale")
        self.assertEqual(code, 1)
        self.assertEqual(
            lines[-2:], ["FAIL persistence bytes-mismatch", "PASS cleanup"]
        )
        self.assertFalse(fake.active)
        self.assertFalse(retained)

    def test_failed_close_retained_without_retry(self):
        fake, code, lines, retained = self.scenario(fault="close")
        self.assertEqual(code, 1)
        self.assertEqual(
            lines[-3:],
            [
                "FAIL close cli-exit-1",
                "FAIL cleanup release-unconfirmed",
                "RETAINED " + retained[0],
            ],
        )
        self.assertEqual(fake.calls.count("close"), 1)
        self.assertTrue(fake.active)

    def test_stop_during_open_releases_mount_before_exit(self):
        fake, code, lines, retained = self.scenario(fault="cancel")
        self.assertEqual(code, 1)
        self.assertEqual(
            lines,
            ["PASS create", "PASS open", "FAIL write interrupted", "PASS cleanup"],
        )
        self.assertEqual(fake.calls, ["create", "open", "close"])
        self.assertFalse(fake.active)
        self.assertFalse(retained)

    def test_missing_mount_blocks_payload(self):
        fake, code, lines, retained = self.scenario(fault="absent")
        self.assertEqual(code, 1)
        self.assertIn("FAIL open no-mount", lines)
        self.assertNotIn("PASS write", lines)
        self.assertIsNone(fake.saved)
        self.assertEqual(len(retained), 1)

    def test_scratch_rejects_devices_and_aliases(self):
        for value in ("/", "relative", "/dev/sdx", "/tmp/../"):
            with self.assertRaises(smoke.Failure):
                smoke.scratch_root(value)
        with tempfile.TemporaryDirectory() as root:
            alias = Path(root) / "link"
            alias.symlink_to(Path(root))
            with self.assertRaises(smoke.Failure):
                smoke.scratch_root(alias)


if __name__ == "__main__":
    unittest.main()
