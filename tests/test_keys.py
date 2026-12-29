"""No external CLI or cryptographic operation is run by these tests."""

import base64
import contextlib
import io
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from runner import key_management as keys


class Generation(unittest.TestCase):
    def exercise(self, bad=""):
        calls = []

        def fake_cli(argv, **options):
            work = Path(options["cwd"])
            self.assertEqual(options["env"]["HOME"], str(work))
            self.assertEqual(options["stdin"], subprocess.DEVNULL)
            self.assertTrue(options["capture_output"])
            calls.append(work)
            self.assertEqual(argv[0], "lurker")
            if argv[1] == "generateKeyFile":
                key = argv[2]
                self.assertEqual(key.parent, work)
                if key.exists():
                    if bad == "overwrite":
                        key.write_bytes(b"Z" * 32)
                    error = b"lurker: Key file destination already exists.\n"
                    if bad == "other":
                        error = b"unrelated private error\n"
                    return subprocess.CompletedProcess(argv, 1, b"", error)
                key.write_bytes(b"K" * 32)
                key.chmod(0o644 if bad == "mode" else 0o600)
                return subprocess.CompletedProcess(argv, 0, b"", b"")
            self.assertEqual(argv[1], "generatePassphrase")
            if bad == "timeout":
                raise subprocess.TimeoutExpired(argv, 120, output=b"PRIVATE")
            value = base64.urlsafe_b64encode(b"A" * 32).rstrip(b"=")
            if "--length=1" in argv:
                value = b"1"
            elif "4096" in argv:
                value = b"a" * 4096
            elif "16" in argv:
                value = b"AAAa! 12PRIVATE0" if bad != "mixed" else b"PRIVATE" * 2 + b"00"
            return subprocess.CompletedProcess(argv, 0, value + b"\n", b"PRIVATE")

        out = io.StringIO()
        with (
            patch.object(keys, "login_user", return_value=True),
            patch.object(keys, "installed", side_effect=lambda name: name),
            patch.object(subprocess, "run", side_effect=fake_cli),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(out),
        ):
            status = keys.main(["generate"])
        self.assertTrue(calls)
        self.assertFalse(calls[0].exists())
        self.assertNotIn("PRIVATE", out.getvalue())
        return status, out.getvalue()

    def test_private_generation(self):
        self.assertEqual(self.exercise(), (0, "PASS generate\n"))

    def test_failure_never_exposes_cli_output(self):
        for bad in ("overwrite", "mode", "other", "mixed", "timeout"):
            with self.subTest(bad=bad):
                status, output = self.exercise(bad)
                self.assertEqual(status, 1)
                self.assertTrue(output.startswith("FAIL generate "))

    def test_no_caller_supplied_file(self):
        with (
            contextlib.redirect_stdout(io.StringIO()) as out,
            patch.object(keys, "installed") as lookup,
        ):
            self.assertEqual(keys.main(["generate", "private-name"]), 2)
            lookup.assert_not_called()
        self.assertEqual(out.getvalue(), "FAIL invalid-operation\n")

    def test_requires_unprivileged_login(self):
        with (
            patch.object(keys.os, "geteuid", return_value=0),
            patch.object(keys, "installed") as lookup,
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            self.assertEqual(keys.main(["generate"]), 1)
            lookup.assert_not_called()
        self.assertEqual(out.getvalue(), "FAIL generate login-user-required\n")
