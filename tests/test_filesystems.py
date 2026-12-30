"""Check profile admission and case mapping without running any vault software."""

import errno
import hashlib
import os
import signal
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from runner import filesystems, vault_smoke
from suite.filesystems import register
from suite.model import Suite


class FilesystemTests(unittest.TestCase):
    def setUp(self):
        suite = Suite()
        register(suite)
        definition = suite.definition()
        self.matrices = {m["key"]: m for m in definition["matrices"]}
        self.cases = definition["cases"]
        self.behaviors = {b["key"]: b for b in definition["behaviors"]}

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
        for fs, size in (("btrfs", 2176), ("xfs", 640), ("exfat", 512)):
            self.assertEqual(
                filesystems.Profile("Darwin", "veracrypt", fs, "native").size_mib, size
            )

    def test_creation_refusal_requires_exact_reason_and_no_image(self):
        self.assertEqual(len(self.matrices["fs-admission"]["variants"]), 64)
        self.assertEqual(
            self.behaviors["fs-admission-refusal"]["expectation"], "refuse"
        )
        profile = filesystems.Profile("OpenBSD", "veracrypt", "ext4", "refuse")
        refusal = b"lurker: ext4 is unavailable in stable builds on openbsd.\n"
        for code, error, image, expected in (
            (1, refusal, False, 0),
            (0, refusal, False, 1),
            (1, b"no permission", False, 1),
            (1, b"Passphrase: " + refusal, False, 1),
            (1, refusal, True, 1),
        ):

            def invoke(argv, *, image=image, code=code, error=error, **kw):
                self.assertEqual(
                    argv[1:6],
                    ["create", "--method", "veracrypt", "--filesystem", "ext4"],
                )
                self.assertNotIn("--force", argv)
                self.assertEqual(Path(argv[-1]), kw["cwd"] / "new.img")
                if image:
                    Path(argv[-1]).touch()
                return SimpleNamespace(returncode=code, stdout=b"", stderr=error)

            with (
                self.subTest(code=code, error=error, image=image),
                tempfile.TemporaryDirectory() as temp,
                patch("os.uname", return_value=SimpleNamespace(sysname=profile.system)),
                patch("os.getuid", return_value=123),
                patch("os.geteuid", return_value=123),
                patch("subprocess.run", side_effect=invoke) as command,
                patch.object(vault_smoke, "marker") as marker,
                patch.object(vault_smoke, "scratch_root", return_value=Path(temp)),
                patch.object(vault_smoke, "program", return_value="/test/lurker"),
            ):
                args = SimpleNamespace(scratch=temp, lurker=None)
                self.assertEqual(
                    filesystems.execute(args, profile, vault_smoke), expected
                )
                command.assert_called_once()
                if image:
                    self.assertEqual(len(list(Path(temp).glob("*/new.img"))), 1)
                    self.assertTrue(
                        any(c.args[0] == "RETAINED" for c in marker.call_args_list)
                    )
                else:
                    self.assertEqual(list(Path(temp).iterdir()), [])
                if not expected:
                    self.assertEqual(
                        [c.args for c in marker.call_args_list],
                        [("PASS", "refusal"), ("PASS", "absent"), ("PASS", "cleanup")],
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

    def test_readonly_profiles_and_experimental_gate(self):
        self.assertEqual(len(self.matrices["fs-readers"]["variants"]), 4)
        smoke = Mock()
        for p in filesystems.profiles(filesystems.READERS):
            if p.filesystem == "ext4":
                self.assertEqual(p.system, "OpenBSD")
                continue
            with (
                patch("os.uname", return_value=SimpleNamespace(sysname=p.system)),
                patch("builtins.print"),
            ):
                self.assertEqual(
                    filesystems.execute(
                        SimpleNamespace(allow_experimental=False), p, smoke
                    ),
                    1,
                )
        smoke.Vault.assert_not_called()

    def test_verify_reader_requires_mount_flag_exact_bytes_and_refusal(self):
        with tempfile.TemporaryDirectory() as work:
            leaf = Path(work)
            vault = SimpleNamespace(leaf=leaf, live=vault_smoke.identity(leaf.stat()))
            sample = b"test"
            payloads = {"page.txt": (len(sample), hashlib.sha256(sample).hexdigest())}
            (leaf / "page.txt").write_bytes(sample)
            normal_open = os.open

            def refuse(path, *args, **kwargs):
                if path == ".airstrike-check":
                    raise OSError(errno.EROFS, "read only")
                return normal_open(path, *args, **kwargs)

            with (
                patch.object(filesystems, "PAYLOADS", payloads),
                patch(
                    "os.fstatvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)
                ) as mnt,
                patch.object(vault_smoke, "marker") as marker,
            ):
                with patch("os.open", side_effect=refuse):
                    filesystems.verify_reader(vault, vault_smoke)
                    marker.assert_called_with("PASS", "refusal")
                with self.assertRaisesRegex(vault_smoke.Failure, "accepted-write"):
                    filesystems.verify_reader(vault, vault_smoke)
                (leaf / "page.txt").write_bytes(b"fake")
                with self.assertRaisesRegex(vault_smoke.Failure, "reader-bytes"):
                    filesystems.verify_reader(vault, vault_smoke)
                mnt.return_value.f_flag = 0
                with self.assertRaisesRegex(vault_smoke.Failure, "writable-mount"):
                    filesystems.verify_reader(vault, vault_smoke)

    def test_reader_requires_signed_off_digest_and_scratch_before_cli(self):
        profile = filesystems.Profile("OpenBSD", "veracrypt", "ext4", "reader")
        with (
            patch.object(vault_smoke, "Vault") as vault,
            patch.object(vault_smoke, "marker") as marker,
        ):
            for scratch, pin in [
                (None, "0" * 64),
                ("/var/tmp", "bad"),
                ("/var/tmp", None),
            ]:
                args = SimpleNamespace(scratch=scratch, reader_sha256=pin)
                self.assertEqual(
                    filesystems.check_reader(args, profile, vault_smoke), 1
                )
                marker.assert_called_with("FAIL", "fixture", "missing-reader-pin")
            vault.assert_not_called()

    def test_stage_reader_verifies_the_private_copy_before_use(self):
        profile = filesystems.Profile("OpenBSD", "veracrypt", "ext4", "reader")
        with tempfile.TemporaryDirectory() as work:
            parent = Path(work)
            folder = parent / f"{profile.key}.seed"
            folder.mkdir(mode=0o700)
            source = folder / "vault.img"
            secret = folder / "passphrase"
            source.write_bytes(b"fixture")
            secret.write_bytes(b"test-only")
            source.chmod(0o600)
            secret.chmod(0o600)
            root = parent / "private"
            root.mkdir(mode=0o700)
            vault = SimpleNamespace(root=root, image=root / "vault.img", files={})
            old_mask = os.umask(0o077)
            self.addCleanup(os.umask, old_mask)
            with self.assertRaisesRegex(vault_smoke.Failure, "wrong-reader-image"):
                filesystems.stage_reader(vault, profile, "0" * 64, vault_smoke)
            vault.image.unlink()
            filesystems.stage_reader(
                vault, profile, filesystems.digest(source), vault_smoke
            )
            self.assertNotEqual(vault.image.stat().st_ino, source.stat().st_ino)
            self.assertEqual(vault.image.read_bytes(), source.read_bytes())
            self.assertEqual(vault.state, "closed")
            secret.chmod(0o644)
            with self.assertRaisesRegex(vault_smoke.Failure, "unsafe-file"):
                filesystems.stage_reader(
                    vault, profile, filesystems.digest(source), vault_smoke
                )

    def test_reader_closes_on_stop_and_rejects_an_altered_copy(self):
        profile = filesystems.Profile("FreeBSD", "veracrypt", "apfs", "reader")
        original = signal.getsignal(signal.SIGTERM)
        with tempfile.TemporaryDirectory() as work:
            parent = Path(work)
            seed = parent / f"{profile.key}.seed"
            seed.mkdir(mode=0o700)
            source = seed / "vault.img"
            secret = seed / "passphrase"
            source.write_bytes(b"sample")
            secret.write_bytes(b"temporary")
            for file in (source, secret):
                file.chmod(0o600)
            args = SimpleNamespace(
                scratch=work, reader_sha256=filesystems.digest(source), lurker=None
            )
            for mode in ("stop", "modified", "preserved"):
                calls = []

                def invoke(vault, operation, *args, mode=mode, calls=calls):
                    calls.append(operation)
                    self.assertNotEqual(vault.image, source)
                    if operation == "open":
                        self.assertEqual(
                            args, ("--method", "veracrypt", vault.image, vault.leaf)
                        )
                        if mode == "stop":
                            handler = signal.getsignal(signal.SIGTERM)
                            self.assertTrue(callable(handler))
                            handler(signal.SIGTERM, None)
                    elif mode == "modified":
                        vault.image.write_bytes(b"changed")

                with (
                    self.subTest(mode=mode),
                    patch.object(vault_smoke, "program", side_effect=lambda path: path),
                    patch.object(vault_smoke, "scratch_root", return_value=parent),
                    patch.object(vault_smoke.Vault, "invoke", invoke),
                    patch.object(
                        vault_smoke,
                        "mounted",
                        side_effect=lambda _, calls=calls: calls == ["open"],
                    ),
                    patch.object(filesystems, "verify_reader") as verify,
                    patch.object(vault_smoke, "marker") as marker,
                ):
                    self.assertEqual(
                        filesystems.check_reader(args, profile, vault_smoke),
                        0 if mode == "preserved" else 1,
                    )
                    if mode == "stop":
                        verify.assert_not_called()
                        marker.assert_any_call("FAIL", "verify", "interrupted")
                    if mode == "modified":
                        marker.assert_any_call("FAIL", "preserved", "reader-modified")
                    self.assertEqual(calls, ["open", "close"])
                    marker.assert_called_with("PASS", "cleanup")
                    self.assertEqual(signal.getsignal(signal.SIGTERM), original)
                    self.assertEqual(list(parent.iterdir()), [seed])
                    self.assertEqual(source.read_bytes(), b"sample")
