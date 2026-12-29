"""One disposable installed-CLI vault lifecycle. Standalone for SSH stdin transport."""

import errno
import os
import pty
import re
import select
import signal
import stat
import sys
import termios
import time
from pathlib import Path

# S03's native methods. Create lets Lurker choose the actual method and FS.
PROFILES = {
    "Linux": ("luks2", "/usr/lib/lurker/bin/lurker", None),
    "Darwin": ("apple", "/Applications/Lurker.app/Contents/MacOS/lurker", None),
    "FreeBSD": ("geli", "/usr/local/bin/lurker", "/usr/local/bin/sudo"),
    "DragonFly": ("luks1", "/usr/local/bin/lurker", "/usr/local/bin/sudo"),
    "OpenBSD": ("softraid", "/usr/local/bin/lurker", "/usr/local/bin/sudo"),
    "NetBSD": ("cgd", "/usr/pkg/bin/lurker", "/usr/pkg/bin/sudo"),
}


class Failure(Exception):
    """Only stable, operator-facing reason codes may leave the private runner."""


def require(condition, reason):
    if not condition:
        raise Failure(reason)


def program(path):
    """Never pass a user-writable executable to sudo."""
    path = Path(path)
    require(path.anchor == "/" and ".." not in path.parts, "invalid-program-path")
    for parent in reversed(path.parents):
        info = parent.lstat()
        protected = not (info.st_mode & 0o022)
        if sys.platform == "darwin" and str(parent) == "/Applications":
            protected = info.st_gid == 80 and not (info.st_mode & 0o002) or protected
        require(
            stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and protected,
            "untrusted-program-directory",
        )
    info = path.lstat()
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == 0
        and not (info.st_mode & 0o022)
        and os.access(path, os.X_OK),
        "untrusted-program",
    )
    return str(path)


def cli_error(tail, status):
    # Native diagnostics can contain private paths, command lines or a prompt.
    text = tail.lower()
    for needle, reason in (
        (b"a password is required", "authorization-required"),
        (b"not allowed to execute", "authorization-denied"),
        (b"permission denied", "permission-denied"),
        (b"no space left", "space-exhausted"),
        (b"no such file or directory", "missing-file"),
        (b"resource busy", "busy"),
        (b"not installed", "missing-dependency"),
        (b"missing dependency", "missing-dependency"),
        (b"read-only file system", "read-only"),
        (b"authentication failed", "authentication-failed"),
        (b"operation not permitted", "permission-denied"),
    ):
        if needle in text:
            return reason
    if os.WIFEXITED(status):
        return f"cli-exit-{os.WEXITSTATUS(status)}"
    return f"cli-signal-{os.WTERMSIG(status)}"


def private_command(argv, env, prompts, password, timeout):
    """Supply a disposable passphrase only to the expected hidden PTY prompts."""
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.chdir(env["HOME"])
            os.execve(argv[0], argv, env)
        finally:
            os._exit(127)
    deadline = time.monotonic() + timeout
    tail = b""
    answered = 0
    status = None
    eof = False
    try:
        while status is None or not eof:
            require(time.monotonic() < deadline, "cli-timeout")
            if status is None:
                done, code = os.waitpid(pid, os.WNOHANG)
                if done:
                    status = code
            if eof:
                if status is None:
                    time.sleep(0.02)
                continue
            if not select.select([fd], [], [], 0.1)[0]:
                continue
            try:
                data = os.read(fd, 4096)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                data = b""
            if not data:
                eof = True
                continue
            tail = (tail + data)[-8192:]
            line = tail.rsplit(b"\n", 1)[-1].strip(b" \r\t")
            if line in (b"Passphrase:", b"Confirm passphrase:"):
                require(
                    answered < len(prompts)
                    and line == prompts[answered]
                    and password
                    and status is None,
                    "unexpected-prompt",
                )
                require(not (termios.tcgetattr(fd)[3] & termios.ECHO), "unsafe-echo")
                require(
                    os.write(fd, password + b"\n") == len(password) + 1,
                    "incomplete-input",
                )
                answered += 1
                tail = b""
            elif re.search(
                rb"(password|passphrase|sudo|doas|polkit).*[:?]$", line, re.IGNORECASE
            ):
                raise Failure("unexpected-prompt")
        if status != 0:
            raise Failure(cli_error(tail, status))
        require(answered == len(prompts), "missing-prompt")
    finally:
        os.close(fd)
        if status is None:
            # Never signal by executable name, terminal group or an unowned PID.
            try:
                os.kill(pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
            until = time.monotonic() + 3
            while time.monotonic() < until and not os.waitpid(pid, os.WNOHANG)[0]:
                time.sleep(0.05)
