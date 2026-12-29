"""Exercise the private PTY with a fake CLI. No Lurker or privileges needed."""

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "runner"))
from vault_smoke import Failure, private_command, program


class PrivateTerminal(unittest.TestCase):
    def run_child(self, source, prompts=(b"Passphrase:",), timeout=3):
        with tempfile.TemporaryDirectory() as root:
            private_command(
                [sys.executable, "-I", "-S", "-c", source],
                {"HOME": root},
                prompts,
                b"fixture-pass",
                timeout,
            )

    def test_hidden_prompt_sequence_with_terminal_output_withheld(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.run_child(
                """
import os, termios
with open('/dev/tty','r+b',buffering=0) as tty:
    flags = termios.tcgetattr(tty)
    flags[3] &= ~termios.ECHO
    termios.tcsetattr(tty,termios.TCSANOW,flags)
    for prompt in (b'Passphrase: ', b'Confirm passphrase: '):
        tty.write(prompt)
        received = tty.readline()
        assert received == b'fixture-pass\\n'
        tty.write(received)
    tty.write(b'native output must remain private')
""",
                (b"Passphrase:", b"Confirm passphrase:"),
            )
        self.assertEqual(out.getvalue(), "")

    def test_unexpected_challenges_never_receive_answers(self):
        for prompt, reason in [
            ("Password:", "unexpected-prompt"),
            ("[sudo] password for test:", "unexpected-prompt"),
            ("Confirm passphrase:", "unexpected-prompt"),
            ("Passphrase:", "unsafe-echo"),
        ]:
            with self.subTest(prompt=prompt), self.assertRaisesRegex(Failure, reason):
                self.run_child(f"input({prompt!r})")

    def test_exit_and_timeout(self):
        with self.assertRaisesRegex(Failure, "missing-prompt"):
            self.run_child("pass")
        with self.assertRaisesRegex(Failure, "cli-exit-17"):
            self.run_child("raise SystemExit(17)", ())
        with self.assertRaisesRegex(Failure, "cli-timeout"):
            self.run_child("import time; time.sleep(10)", (), timeout=0.15)

    def test_native_mapper_error_survives_generic_missing_file_diagnostic(self):
        with (
            contextlib.redirect_stdout(io.StringIO()) as out,
            contextlib.redirect_stderr(io.StringIO()) as err,
            self.assertRaisesRegex(Failure, "^device-mapper-unavailable$"),
        ):
            self.run_child(
                """
import sys
print('private fixture: No such file or directory', file=sys.stderr)
print('Cannot initialize device-mapper. Is dm_mod kernel module loaded?', file=sys.stderr)
raise SystemExit(1)
""",
                (),
            )
        self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))

    def test_user_executable_refused(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "lurker"
            path.touch(mode=0o755)
            with self.assertRaisesRegex(Failure, "untrusted-program"):
                program(path)
        with self.assertRaisesRegex(Failure, "invalid-program-path"):
            program("lurker")


if __name__ == "__main__":
    unittest.main()
