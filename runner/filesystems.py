"""Run one fixed Lurker filesystem profile on a private regular file."""

import argparse
import os
import sys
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


def execute(args, profile, smoke):
    if profile.system != os.uname().sysname:
        print("FAIL preflight wrong-platform")
        return 1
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
    choices = {p.key: p for p in profiles(WRITABLE + EXPERIMENTAL)}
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
