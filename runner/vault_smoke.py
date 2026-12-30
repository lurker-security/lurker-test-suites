"""One disposable installed-CLI vault lifecycle. Standalone for SSH stdin transport."""

import argparse
import contextlib
import errno
import json
import os
import pty
import re
import secrets
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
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

# Linux session status reports the mounted driver. A generic FUSE mount
# alone cannot identify NTFS. Keep experimental formats out of V01.
LINUX_FILESYSTEMS = {
    "btrfs": ("btrfs",),
    "ext4": ("ext4",),
    "xfs": ("xfs",),
    "exfat": ("exfat",),
    "fat32": ("vfat",),
    "ntfs": ("ntfs", "ntfs3"),
    "zfs": ("zfs",),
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
        (b"cannot initialize device-mapper", "device-mapper-unavailable"),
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


def scratch_root(value, size_mib=512):
    root = Path(value)
    require(
        root.anchor == "/"
        and len(root.parts) > 1
        and root.parts[1] not in {"dev", "proc", "sys"}
        and ".." not in root.parts,
        "invalid-scratch",
    )
    for directory in [*reversed(root.parents), root]:
        info = directory.lstat()
        require(
            stat.S_ISDIR(info.st_mode)
            and info.st_uid in (os.getuid(), 0)
            and (not (info.st_mode & 0o002) or info.st_mode & stat.S_ISVTX),
            "untrusted-scratch",
        )
    require(shutil.disk_usage(root).free >= (size_mib + 128) * 1024**2, "scratch-space")
    return root


def identity(info):
    return info.st_dev, info.st_ino


def private_file(path):
    info = path.lstat()
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and info.st_uid == os.getuid()
        and not (info.st_mode & 0o077)
        and info.st_size > 0,
        "unsafe-file",
    )
    return identity(info)


def mounted(path):
    require(stat.S_ISDIR(path.lstat().st_mode), "invalid-mountpoint")
    return os.path.ismount(path)


def profile_options(system, method, filesystem, size_mib, mode):
    """Only file formats and modes. No arbitrary command arguments or destinations."""
    methods = {
        "Linux": {"luks1", "luks2", "veracrypt"},
        "Darwin": {"apple", "veracrypt"},
        "FreeBSD": {"geli", "veracrypt"},
        "DragonFly": {"luks1", "veracrypt"},
        "OpenBSD": {"softraid", "veracrypt"},
        "NetBSD": {"cgd"},
    }
    filesystems = {
        "apfs",
        "btrfs",
        "exfat",
        "ext4",
        "fat32",
        "hammer2",
        "ntfs",
        "ufs1",
        "ufs2",
        "xfs",
        "zfs",
    }
    require(type(size_mib) is int and 64 <= size_mib <= 4096, "invalid-size")
    if method is None:
        require(filesystem is None and mode is None, "missing-method")
        return [], []
    require(method in methods[system] and filesystem in filesystems, "invalid-profile")
    options = ["--method", method]
    if mode is not None:
        require(
            system == "Linux" and mode in ("privileged", "unprivileged"), "invalid-mode"
        )
        options += ["--mode", mode]
    return [*options, "--filesystem", filesystem], options


class Vault:
    def __init__(
        self, system, args, *, method=None, filesystem=None, size_mib=512, mode=None
    ):
        require(os.getuid() == os.geteuid() != 0, "login-user-required")
        require(system in PROFILES, "unknown-platform")
        default_method, default_cli, self.sudo = PROFILES[system]
        self.create_options, self.open_options = profile_options(
            system, method, filesystem, size_mib, mode
        )
        self.method = method or default_method
        self.filesystem = filesystem
        self.mode = mode
        self.verify_profile = system == "Linux" and filesystem in LINUX_FILESYSTEMS
        self.system = system
        self.size_mib = size_mib
        self.cli = args.lurker or default_cli
        require(Path(self.cli).name == "lurker", "unexpected-program")
        self.command()  # Check executable paths before allocating any files.
        scratch = scratch_root(
            args.scratch or ("/private/tmp" if system == "Darwin" else "/var/tmp"),
            size_mib,
        )
        self.root = Path(tempfile.mkdtemp(prefix="as-vault-", dir=str(scratch)))
        self.original = identity(self.root.lstat())
        self.image = self.root / "vault.img"
        self.leaf = self.root / "mnt"
        self.keyfile = self.root / "unlock.key" if system == "Linux" else None
        self.password = (
            None if self.keyfile else secrets.token_urlsafe(32).encode("ascii")
        )
        self.files = {}
        self.state = "new"
        self.live = None
        self.env = {
            "HOME": str(self.root),
            "TMPDIR": str(self.root),
            "LC_ALL": "C",
            "TERM": "dumb",
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin:/usr/pkg/bin:/usr/pkg/sbin",
        }
        for key in ("USER", "LOGNAME"):
            if key in os.environ:
                self.env[key] = os.environ[key]

    def command(self):
        prefix = [program(self.sudo), "-n", "--"] if self.sudo else []
        return [*prefix, program(self.cli)]

    def check_files(self):
        require(identity(self.root.lstat()) == self.original, "replaced-root")
        for path, original in self.files.items():
            require(private_file(path) == original, "replaced-file")

    def invoke(self, action, *args):
        self.check_files()
        command = [*self.command(), action]
        prompts = []
        if action != "close":
            if self.keyfile:
                command += ["--key-file", str(self.keyfile)]
            else:
                prompts = [b"Passphrase:"]
                if action == "create":
                    prompts.append(b"Confirm passphrase:")
        limit = {"create": 240, "open": 180, "close": 90}[action]
        private_command(
            [*command, *map(str, args)], self.env, prompts, self.password, limit
        )
        self.check_files()

    def create(self):
        self.leaf.mkdir(mode=0o700)
        require(
            len(os.fsencode(self.leaf)) < 80
            or self.system not in {"OpenBSD", "DragonFly"},
            "mount-path-too-long",
        )
        if self.keyfile:
            with self.keyfile.open("xb") as stream:
                stream.write(secrets.token_bytes(32))
            self.files[self.keyfile] = private_file(self.keyfile)
        require(not os.path.lexists(self.image), "source-exists")
        self.invoke(
            "create", *self.create_options, self.image, f"--size={self.size_mib}MiB"
        )
        self.files[self.image] = private_file(self.image)
        if self.method != "apple":
            require(
                self.image.lstat().st_size == self.size_mib * 1024**2, "incorrect-size"
            )
        if self.method == "cgd":
            params = self.image.with_suffix(".img.cgdparams")
            self.files[params] = private_file(params)
        self.state = "closed"

    def check_leaf(self):
        if not os.path.lexists(self.leaf):
            self.leaf.mkdir(mode=0o700)
        require(
            not mounted(self.leaf) and not any(self.leaf.iterdir()), "unreleased-mount"
        )
        require(self.leaf.lstat().st_uid == os.getuid(), "untrusted-mountpoint")

    def open(self, *, first):
        self.check_leaf()
        options = self.open_options
        if not options and (first or self.method == "cgd"):
            options = ["--method", self.method]
        self.state = "opening"
        self.invoke("open", *options, self.image, self.leaf)
        require(mounted(self.leaf), "no-mount")
        self.live = identity(self.leaf.lstat())
        self.state = "open"
        require(self.leaf.lstat().st_uid == os.getuid(), "unexpected-mount-owner")
        if self.verify_profile:
            self.check_linux_profile()

    def check_linux_profile(self):
        """Verify this private file's live session before accepting either open."""
        try:
            result = subprocess.run(
                [*self.command(), "session", "status", "--json", str(self.leaf)],
                cwd=self.root,
                env=self.env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                check=True,
                timeout=15,
            )
            session = json.loads(result.stdout)
        except (OSError, subprocess.SubprocessError, ValueError):
            raise Failure("session-unavailable") from None
        require(
            isinstance(session, dict)
            and session.get("source_path") == str(self.image)
            and session.get("mountpoint") == str(self.leaf)
            and session.get("state") == "Mounted"
            and session.get("kind") == "Vault"
            and session.get("readonly") is False,
            "session-mismatch",
        )
        require(session.get("method") == self.method, "method-mismatch")
        mode = session.get("effective_mode")
        require(
            mode in ("privileged", "unprivileged")
            and (self.mode is None or mode == self.mode),
            "mode-mismatch",
        )
        require(
            session.get("filesystem_type") in LINUX_FILESYSTEMS[self.filesystem],
            "filesystem-mismatch",
        )
        self.check_files()
        require(
            mounted(self.leaf) and identity(self.leaf.lstat()) == self.live,
            "mount-changed",
        )
        marker("PROFILE", self.method, self.filesystem, mode)

    def close(self):
        self.check_files()
        require(
            mounted(self.leaf) and identity(self.leaf.lstat()) == self.live,
            "mount-changed",
        )
        self.state = "closing"
        self.invoke("close", self.leaf)
        self.check_leaf()
        self.state = "closed"

    def payload(self, expected, *, write=False):
        self.check_files()
        require(mounted(self.leaf), "no-mount")
        directory = os.open(self.leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            require(identity(os.fstat(directory)) == self.live, "mount-changed")
            access = os.O_WRONLY | os.O_CREAT | os.O_EXCL if write else os.O_RDONLY
            fd = os.open(
                "sample.bin",
                access | os.O_NOFOLLOW | os.O_NONBLOCK,
                0o600,
                dir_fd=directory,
            )
            with os.fdopen(fd, "wb" if write else "rb") as stream:
                require(stat.S_ISREG(os.fstat(fd).st_mode), "invalid-payload")
                if write:
                    stream.write(expected)
                    stream.flush()
                    os.fsync(fd)
                else:
                    require(
                        stream.read(len(expected) + 1) == expected, "bytes-mismatch"
                    )
        finally:
            os.close(directory)

    def cleanup(self):
        # A failed normal close or an ambiguous open needs a separate investigation.
        # Never force-detach, recursively remove a mount or touch another session.
        if self.state == "open":
            self.close()
        self.check_files()
        require(self.state in {"new", "closed"}, "release-unconfirmed")
        if os.path.lexists(self.leaf):
            self.check_leaf()
            self.leaf.rmdir()
        require(set(self.root.iterdir()) == set(self.files), "unexpected-fixture-files")
        for path in self.files:
            path.unlink()
        self.root.rmdir()


def marker(*parts):
    # Complete cleanup even if a disconnected SSH client has closed stdout.
    with contextlib.suppress(BrokenPipeError):
        print(*parts, flush=True)


def reason(exc):
    if isinstance(exc, Failure):
        return str(exc)
    if isinstance(exc, OSError):
        return errno.errorcode.get(exc.errno, "os-error")
    return "runner-error"


def run(args, *, method=None, filesystem=None, size_mib=512, mode=None):
    interrupted = False

    def cancel(_signum, _frame):
        nonlocal interrupted
        interrupted = True

    previous = {}
    old_mask = os.umask(0o077)
    vault = None
    stage = "preflight"
    success = False
    try:
        for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, cancel)
        vault = Vault(
            os.uname().sysname,
            args,
            method=method,
            filesystem=filesystem,
            size_mib=size_mib,
            mode=mode,
        )
        sample = secrets.token_bytes(8192)
        for stage, operation in (
            ("create", vault.create),
            ("open", lambda: vault.open(first=True)),
            ("write", lambda: vault.payload(sample, write=True)),
            ("read", lambda: vault.payload(sample)),
            ("close", vault.close),
            ("reopen", lambda: vault.open(first=False)),
            ("persistence", lambda: vault.payload(sample)),
            ("release", vault.close),
        ):
            require(not interrupted, "interrupted")
            operation()
            if vault.verify_profile:
                # A Create-only tick still promises the requested filesystem.
                # The first live mount supplies that evidence.
                if stage == "create":
                    continue
                if stage == "open":
                    marker("PASS", "create")
            marker("PASS", stage)
        success = True
    except Exception as exc:  # noqa: BLE001 - never publish private terminal diagnostics.
        marker("FAIL", stage, reason(exc))
    finally:
        if vault is not None:
            try:
                vault.cleanup()
                marker("PASS", "cleanup")
            except Exception as exc:  # noqa: BLE001 - never publish private terminal diagnostics.
                marker("FAIL", "cleanup", reason(exc))
                marker("RETAINED", vault.root.name)
                success = False
        os.umask(old_mask)
        for sig, handler in previous.items():
            signal.signal(sig, handler if handler is not None else signal.SIG_DFL)
    return 0 if success and not interrupted else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--lurker", help="Absolute path to the installed CLI")
    parser.add_argument(
        "--scratch", help="Existing absolute directory for private work"
    )
    sys.exit(run(parser.parse_args()))
