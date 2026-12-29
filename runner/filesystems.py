"""Run one fixed Lurker filesystem profile on a private regular file."""

import argparse
import os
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


def execute(args, profile, smoke):
    if profile.system != os.uname().sysname:
        print("FAIL preflight wrong-platform")
        return 1
    if profile in profiles(REFUSALS):
        return check_refusal(args, profile, smoke)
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
    choices = {p.key: p for p in profiles(WRITABLE + EXPERIMENTAL + REFUSALS)}
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("profile", choices=choices)
    parser.add_argument("--scratch", help="Existing private fixture parent")
    parser.add_argument("--lurker", help="Absolute path to the installed CLI")
    parser.add_argument(
        "--allow-experimental",
        action="store_true",
        help="Opt in to disposable development-build write profiles",
    )
    args = parser.parse_args()
    # Support python -I -S on an operator-staged copy of these two files.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import vault_smoke

    return execute(args, choices[args.profile], vault_smoke)


if __name__ == "__main__":
    sys.exit(main())
