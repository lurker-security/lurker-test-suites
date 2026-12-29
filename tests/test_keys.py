"""No external CLI or cryptographic operation is run by these tests."""

import base64
import contextlib
import io
import json
import signal
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from runner import key_management as keys
from suite.keys import register
from suite.lifecycle import hosts_for
from suite.model import Suite


class KeyMatrix(unittest.TestCase):
    def setUp(self):
        suite = Suite()
        register(suite)
        self.definition = suite.definition()
        (self.matrix,) = self.definition["matrices"]

    def test_requirements_and_inapplicability(self):
        self.assertEqual(
            ["os", "method", "credential", "key-state"], self.matrix["dimensions"]
        )
        self.assertEqual(5, len(self.matrix["columns"]))
        self.assertEqual(10, len(self.matrix["variants"]))
        for row in self.matrix["variants"]:
            config, cells = row["config"], row["cells"]
            self.assertEqual(set(cells), set(self.matrix["columns"]))
            if config["os"] == "macOS":
                self.assertEqual(cells["action:key-test"], "not_applicable")
            if (
                config["method"] == "LUKS2"
                and config["key-state"] == "Two usable slots"
            ):
                self.assertEqual(cells["action:key-add"], "off")
                self.assertEqual(cells["action:key-remove"], "required")
            for column, intent in cells.items():
                if intent != "required":
                    continue
                (rule,) = [
                    behavior
                    for behavior in self.definition["behaviors"]
                    if column == "action:" + behavior["action"]
                    and config["key-state"] in behavior["when"]["key-state"]
                ]
                refusal = config["key-state"] == "All slots occupied" or (
                    column == "action:key-remove"
                    and config["key-state"] == "One usable slot"
                )
                self.assertEqual(rule["expectation"], "refuse" if refusal else "allow")

    def test_disabled_operations_match_host_and_state(self):
        self.assertEqual(11, len(self.definition["cases"]))
        for case in self.definition["cases"]:
            self.assertTrue(case["disabled"])
            self.assertEqual(case["hosts"], list(hosts_for(case["when"]["os"][0])))
            (step,) = case["steps"]
            command = step["task"]["command"]
            self.assertEqual(step["behaviors"], [f"{command}-verified"])
            self.assertIn(
                command,
                {
                    "key-generate",
                    "key-test",
                    "key-add",
                    "key-remove",
                    "key-last",
                    "key-replace",
                },
            )
            if command != "key-generate":
                self.assertEqual(case["when"]["method"], ["LUKS2"])
            matched = [
                v
                for v in self.matrix["variants"]
                if all(v["config"][k] in values for k, values in case["when"].items())
            ]
            self.assertTrue(matched)
            for row in matched:
                self.assertEqual(row["cells"]["action:" + step["action"]], "required")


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
            if bad == "cancel":
                signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
            value = base64.urlsafe_b64encode(b"A" * 32).rstrip(b"=")
            if "--length=1" in argv:
                value = b"1"
            elif "4096" in argv:
                value = b"a" * 4096
            elif "16" in argv:
                value = (
                    b"AAAa! 12PRIVATE0" if bad != "mixed" else b"PRIVATE" * 2 + b"00"
                )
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

    def test_cancellation_discards_private_fixture_and_restores_handlers(self):
        before = {
            sig: signal.getsignal(sig)
            for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
        }
        self.assertEqual(self.exercise("cancel"), (1, "FAIL generate cancelled\n"))
        for sig, handler in before.items():
            self.assertEqual(signal.getsignal(sig), handler)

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


class KeySlots(unittest.TestCase):
    def exercise(self, mode, bad=""):
        slots = {}
        commands = []
        roots = []

        def fake_cli(argv, **options):
            root = options["cwd"]
            roots.append(root)
            binary, verb, *args, image = argv
            self.assertEqual(image, root / "vault.img")
            self.assertTrue(image.is_file())
            self.assertFalse(image.is_symlink())
            self.assertEqual(image.stat().st_mode & 0o777, 0o600)
            self.assertEqual(options["stdin"], subprocess.DEVNULL)
            self.assertTrue(options["capture_output"])
            code, out, error = 0, b"", b"PRIVATE"

            def argument(name):
                return args[args.index(name) + 1]

            if binary == "cryptsetup":
                if verb == "luksFormat":
                    slots["0"] = argument("--key-file")
                elif verb == "luksDump":
                    profile = {
                        "offset": "16777216",
                        "encryption": "aes-xts-plain64",
                        "sector_size": 4096,
                    }
                    if commands and bad == "layout":
                        profile["offset"] = "8388608"
                    if commands and bad == "extra-slot":
                        slots["2"] = root / "unexpected.key"
                    out = json.dumps(
                        {
                            "segments": {"0": profile},
                            "keyslots": {key: {} for key in slots},
                        }
                    ).encode()
                elif verb == "open":
                    self.assertIn("--test-passphrase", args)
                    if "--key-slot" in args:
                        authorized = slots.get(argument("--key-slot")) == argument(
                            "--key-file"
                        )
                    else:
                        authorized = argument("--key-file") in slots.values()
                    code = 0 if authorized else 2
                elif verb == "luksAddKey":
                    self.assertEqual(
                        slots[argument("--key-slot")], argument("--key-file")
                    )
                    slots[argument("--new-key-slot")] = argument("--new-keyfile")
                else:
                    self.fail("unrecognized native operation")
            else:
                self.assertEqual(binary, "lurker")
                self.assertEqual(argument("--method"), "luks2")
                commands.append(verb)
                if verb == "removeKey":
                    if len(slots) == 1:
                        code = 1
                        if bad != "unrelated":
                            error = b"lurker: Refusing to remove the last usable LUKS keyslot."
                    else:
                        self.assertEqual(slots["1"], argument("--key-file"))
                        slots.pop(argument("--key-slot"))
                elif verb == "testKey":
                    self.assertEqual(
                        slots[argument("--key-slot")], argument("--key-file")
                    )
                    out = b"Credential verified. No mapping created.\n"
                elif verb in ("changeKey", "addKey"):
                    self.assertEqual(slots["0"], argument("--key-file"))
                    if verb == "changeKey":
                        if bad != "stale":
                            slots.pop(argument("--key-slot"))
                    else:
                        self.assertEqual(argument("--new-key-slot"), "1")
                    slots["1"] = argument("--new-key-file")
                else:
                    self.fail("unrecognized product operation")
                if bad == "replace-file":
                    image.rename(root / "unexpected-file")
                    image.touch(mode=0o600)
                elif bad == "corrupt":
                    with image.open("r+b") as stream:
                        stream.seek(-1024, 2)
                        stream.write(b"unexpected")
            return subprocess.CompletedProcess(argv, code, out, error)

        with (
            patch.object(keys, "login_user", return_value=True),
            patch.object(keys.sys, "platform", "linux"),
            patch.object(keys, "installed", side_effect=lambda name: name),
            patch.object(subprocess, "run", side_effect=fake_cli),
            contextlib.redirect_stdout(io.StringIO()) as out,
            contextlib.redirect_stderr(out),
        ):
            status = keys.main([mode])
        self.assertTrue(roots)
        self.assertFalse(roots[0].exists())
        self.assertNotIn("PRIVATE", out.getvalue())
        return status, commands, out.getvalue()

    def test_independent_fixtures(self):
        for mode, verb in (
            ("add", "addKey"),
            ("test", "testKey"),
            ("replace", "changeKey"),
            ("remove", "removeKey"),
            ("last", "removeKey"),
        ):
            with self.subTest(mode=mode):
                self.assertEqual(self.exercise(mode), (0, [verb], f"PASS {mode}\n"))

    def test_semantic_failures(self):
        for mode, bad, reason in (
            ("last", "unrelated", "last-slot-diagnostic"),
            ("last", "corrupt", "refusal-mutated-image"),
            ("replace", "stale", "unexpected-exit"),
            ("add", "corrupt", "payload-changed"),
            ("add", "layout", "payload-layout-changed"),
            ("remove", "extra-slot", "unexpected-keyslots"),
            ("test", "replace-file", "image-identity"),
        ):
            with self.subTest(mode=mode, bad=bad):
                status, _, result = self.exercise(mode, bad)
                self.assertEqual((status, result), (1, f"FAIL {mode} {reason}\n"))
