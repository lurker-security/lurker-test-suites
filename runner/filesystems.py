"""Run one fixed Lurker filesystem profile on a private regular file."""

import argparse
import errno
import hashlib
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

# The method and OS both matter. Mirrors planning/experimental_filesystems.py
# and the installed V01 procedure, including the two Linux authority routes.
_LINUX = "btrfs ext4 xfs ntfs exfat fat32"
_FREEBSD = "ufs2 ufs1 ext4 btrfs xfs ntfs exfat zfs"
_APPLE = "apfs exfat fat32 ntfs zfs"
WRITABLE = (
    ("Linux", "luks2 veracrypt", "privileged", _LINUX + " zfs"),
    ("Linux", "luks2 veracrypt", "unprivileged", _LINUX),
    ("FreeBSD", "geli veracrypt", "native", _FREEBSD),
    ("NetBSD", "cgd", "native", "ufs2 ufs1 fat32 ntfs exfat hammer2 zfs"),
    ("OpenBSD", "softraid veracrypt", "native", "ufs2 ufs1 ntfs exfat"),
    ("DragonFly", "luks1", "native", "ufs1 hammer2"),
    ("DragonFly", "veracrypt", "native", "hammer2 ufs1 fat32"),
    ("Darwin", "apple", "native", _APPLE),
    ("Darwin", "veracrypt", "native", _APPLE + " btrfs xfs"),
)

# Development builds only. Never enable a driver on the test host. In
# particular, APFS imports on Linux and the BSDs have no writable route.
EXPERIMENTAL = (
    ("Linux", "luks2 veracrypt", "privileged", "hammer2 ufs1 ufs2"),
    ("FreeBSD", "geli veracrypt", "native", "hammer2"),
    ("NetBSD", "cgd", "native", "ext4"),
    ("DragonFly", "luks1 veracrypt", "native", "ext4 ntfs exfat"),
    ("Darwin", "apple veracrypt", "native", "ext4"),
    ("Darwin", "veracrypt", "native", "ufs2"),
)

# A stable build must refuse to create even the formats for which separate
# development writers or read-only imports may exist.
REFUSALS = (
    ("Linux", "luks2 veracrypt", "refuse", "apfs hammer2 ufs1 ufs2"),
    ("FreeBSD", "geli veracrypt", "refuse", "hammer2"),
    ("FreeBSD", "veracrypt", "refuse", "apfs"),
    ("OpenBSD", "veracrypt", "refuse", "apfs xfs ext4"),
    ("NetBSD", "cgd", "refuse", "ext4"),
    ("DragonFly", "luks1 veracrypt", "refuse", "ext4 ntfs exfat"),
    ("Darwin", "apple veracrypt", "refuse", "ext4"),
    ("Darwin", "veracrypt", "refuse", "ufs2"),
)

READERS = (
    ("OpenBSD", "veracrypt", "reader", "ext4 apfs xfs"),
    ("FreeBSD", "veracrypt", "reader", "apfs"),
)
# Independent values from the Lurker reader-seeds.json payload lock.
PAYLOADS = {
    "page.txt": (
        1674,
        "3dd28fcbabe78fd1a6e5e0a2d5a71761328ad9680cd07eaddfce4167b07db861",
    ),
    "bitcoin.pdf": (
        184292,
        "b1674191a88ec5cdd733e4240a81803105dc412d6c6708d53ab94fc248f4f553",
    ),
}


class Profile(NamedTuple):
    system: str
    method: str
    filesystem: str
    mode: str

    @property
    def key(self):
        return f"fs-{self.system.lower()}-{self.method}-{self.filesystem}-{self.mode}"

    @property
    def size_mib(self):
        if self.system == "NetBSD" and self.filesystem == "hammer2":
            return 1032  # Require at least 1025 MiB inside the CGD disklabel.
        if self.system == "FreeBSD" and self.filesystem == "btrfs":
            return 4096
        if self.system == "Darwin" and self.method == "veracrypt":
            # M02 leaves room for the encryption headers and guardian image.
            return {"btrfs": 2176, "xfs": 640}.get(self.filesystem, 512)
        return 512


def profiles(routes):
    for system, methods, mode, formats in routes:
        for method in methods.split():
            for filesystem in formats.split():
                yield Profile(system, method, filesystem, mode)


def check_refusal(args, p, smoke):
    """L08/O05. Reject before asking for authority, a secret or a file."""
    scratch = args.scratch or ("/private/tmp" if p.system == "Darwin" else "/var/tmp")
    platform = "macos" if p.system == "Darwin" else p.system.lower()
    reason = f"lurker: {p.filesystem} is unavailable in stable builds on {platform}."
    root = None
    stage = "preflight"
    success = False
    try:
        smoke.require(os.getuid() == os.geteuid() != 0, "login-user-required")
        binary = smoke.program(args.lurker or smoke.PROFILES[p.system][1])
        smoke.require(Path(binary).name == "lurker", "unexpected-program")
        root = Path(
            tempfile.mkdtemp(prefix="as-policy-", dir=smoke.scratch_root(scratch))
        )
        target = root / "new.img"
        smoke.require(not os.path.lexists(target), "source-exists")
        stage = "refusal"
        completed = subprocess.run(
            [
                binary,
                "create",
                "--method",
                p.method,
                "--filesystem",
                p.filesystem,
                "--size=512MiB",
                "--color=never",
                str(target),
            ],
            env={
                "LC_ALL": "C",
                "HOME": str(root),
                "TMPDIR": str(root),
                "PATH": "/usr/bin:/bin",
            },
            cwd=root,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            capture_output=True,
            check=False,
            timeout=30,
        )
        smoke.require(completed.returncode == 1, "unexpected-exit")
        smoke.require(
            not completed.stdout and completed.stderr.splitlines() == [reason.encode()],
            "wrong-refusal",
        )
        smoke.marker("PASS", stage)
        stage = "absent"
        smoke.require(not os.path.lexists(target), "image-created")
        smoke.marker("PASS", stage)
        success = True
    except (OSError, smoke.Failure, subprocess.TimeoutExpired) as exc:
        smoke.marker("FAIL", stage, smoke.reason(exc))
    finally:
        if root is not None:
            try:
                root.rmdir()  # Never recurse into an unexpected object.
                smoke.marker("PASS", "cleanup")
            except OSError:
                smoke.marker("FAIL", "cleanup", "retained-fixture")
                smoke.marker("RETAINED", root.name)
                success = False
    return 0 if success else 1


def open_fixture(path, smoke):
    original = smoke.private_file(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if smoke.identity(os.fstat(fd)) != original:
        os.close(fd)
        raise smoke.Failure("fixture-changed")
    return os.fdopen(fd, "rb")


def stage_reader(vault, p, expected, smoke):
    """Use a private, independently pinned V03 image. Never open the seed itself."""
    folder = vault.root.parent / f"{p.key}.seed"
    info = folder.lstat()
    smoke.require(
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.getuid()
        and not (info.st_mode & 0o077),
        "unsafe-seed-directory",
    )
    source = folder / "vault.img"
    secret = folder / "passphrase"
    with open_fixture(secret, smoke) as stream:
        password = stream.read(65)
    smoke.require(re.fullmatch(rb"[!-~]{1,64}", password), "invalid-fixture-credential")
    vault.password = password
    with open_fixture(source, smoke) as src:
        smoke.require(os.fstat(src.fileno()).st_size <= 512 * 1024**2, "oversize-seed")
        with vault.image.open("xb") as dest:
            shutil.copyfileobj(src, dest)
    vault.files[vault.image] = smoke.private_file(vault.image)
    smoke.require(digest(vault.image) == expected, "wrong-reader-image")
    vault.state = "closed"


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def verify_reader(vault, smoke):
    fd = os.open(vault.leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        smoke.require(smoke.identity(os.fstat(fd)) == vault.live, "mount-changed")
        smoke.require(os.fstatvfs(fd).f_flag & os.ST_RDONLY, "writable-mount")
        smoke.marker("PASS", "readonly")
        for name, (length, checksum) in PAYLOADS.items():
            item = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(item, "rb") as stream:
                smoke.require(
                    stat.S_ISREG(os.fstat(item).st_mode), "unsafe-reader-payload"
                )
                data = stream.read(length + 1)
            smoke.require(
                len(data) == length and hashlib.sha256(data).hexdigest() == checksum,
                "reader-bytes",
            )
        smoke.marker("PASS", "read")
        try:
            probe = os.open(
                ".airstrike-check",
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
                dir_fd=fd,
            )
        except OSError as err:
            smoke.require(
                err.errno in (errno.EROFS, errno.EACCES, errno.EPERM),
                "unexpected-write-error",
            )
        else:
            os.close(probe)
            raise smoke.Failure("accepted-write")
        try:
            os.stat(".airstrike-check", dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise smoke.Failure("published-write")
        smoke.marker("PASS", "refusal")
    finally:
        os.close(fd)


def check_reader(args, p, smoke):
    interrupted = False

    def cancel(_signal, _frame):
        nonlocal interrupted
        interrupted = True

    previous = {}
    vault = None
    stage = "fixture"
    success = False
    old_mask = os.umask(0o077)
    try:
        for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, cancel)
        smoke.require(
            args.scratch and re.fullmatch(r"[0-9a-f]{64}", args.reader_sha256 or ""),
            "missing-reader-pin",
        )
        smoke.require(
            hasattr(os, "fstatvfs") and hasattr(os, "ST_RDONLY"),
            "missing-readonly-probe",
        )
        vault = smoke.Vault(p.system, args, method=p.method, filesystem=p.filesystem)
        smoke.require(
            p.system != "OpenBSD" or len(os.fsencode(vault.leaf)) < 80,
            "mount-path-too-long",
        )
        stage_reader(vault, p, args.reader_sha256, smoke)
        smoke.marker("PASS", stage)
        # Imported filesystems can have a root-owned directory. Pin the mount
        # identity and check read-only semantics instead of requiring a writer.
        stage = "open"
        smoke.require(not interrupted, "interrupted")
        vault.check_leaf()
        vault.state = "opening"
        vault.invoke("open", "--method", p.method, vault.image, vault.leaf)
        smoke.require(smoke.mounted(vault.leaf), "no-mount")
        vault.live = smoke.identity(vault.leaf.lstat())
        vault.state = "open"
        smoke.marker("PASS", stage)
        stage = "verify"
        smoke.require(not interrupted, "interrupted")
        verify_reader(vault, smoke)
        stage = "close"
        vault.close()
        smoke.marker("PASS", stage)
        stage = "preserved"
        smoke.require(digest(vault.image) == args.reader_sha256, "reader-modified")
        smoke.marker("PASS", stage)
        success = True
    except Exception as exc:  # noqa: BLE001 - don't publish terminal or fixture details
        smoke.marker("FAIL", stage, smoke.reason(exc))
    finally:
        if vault is not None:
            try:
                vault.cleanup()
                smoke.marker("PASS", "cleanup")
            except Exception as exc:  # noqa: BLE001 - keep diagnostics private
                smoke.marker("FAIL", "cleanup", smoke.reason(exc))
                smoke.marker("RETAINED", vault.root.name)
                success = False
        os.umask(old_mask)
        for sig, handler in previous.items():
            signal.signal(sig, handler if handler is not None else signal.SIG_DFL)
    return 0 if success and not interrupted else 1


def execute(args, profile, smoke):
    if profile.system != os.uname().sysname:
        print("FAIL preflight wrong-platform")
        return 1
    if profile in profiles(REFUSALS):
        return check_refusal(args, profile, smoke)
    if profile in profiles(READERS):
        if profile.filesystem != "ext4" and not args.allow_experimental:
            print("FAIL preflight experimental-reader-disabled")
            return 1
        return check_reader(args, profile, smoke)
    if profile not in profiles(WRITABLE) and (
        profile not in profiles(EXPERIMENTAL) or not args.allow_experimental
    ):
        print("FAIL preflight experimental-profile-disabled")
        return 1
    return smoke.run(
        args,
        method=profile.method,
        filesystem=profile.filesystem,
        size_mib=profile.size_mib,
        mode=None if profile.mode == "native" else profile.mode,
    )


def main():
    choices = {p.key: p for p in profiles(WRITABLE + EXPERIMENTAL + REFUSALS + READERS)}
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("profile", choices=choices)
    parser.add_argument("--scratch", help="Existing private fixture parent")
    parser.add_argument("--lurker", help="Absolute path to the installed CLI")
    parser.add_argument(
        "--reader-sha256",
        help="Expected digest of the encrypted disposable reader fixture",
    )
    parser.add_argument(
        "--allow-experimental",
        action="store_true",
        help="Opt in to disposable development-build profiles",
    )
    args = parser.parse_args()
    # Support python -I -S on an operator-staged copy of these two files.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import vault_smoke

    return execute(args, choices[args.profile], vault_smoke)


if __name__ == "__main__":
    sys.exit(main())
