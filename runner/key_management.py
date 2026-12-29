"""Run one private, login-user key-management check. Only fixed outcomes leave the process."""

import base64
import os
import re
import stat
import string
import subprocess
import sys
import tempfile
from pathlib import Path


class Failure(Exception):
    """Only stable, public failure reasons may be used here."""


def require(value, reason):
    if not value:
        raise Failure(reason)


def login_user():
    return os.getuid() == os.geteuid() != 0


def installed(name):
    for directory in (
        "/usr/lib/lurker/bin",
        "/usr/bin",
        "/usr/sbin",
        "/sbin",
        "/usr/local/bin",
        "/usr/pkg/bin",
        "/Applications/Lurker.app/Contents/MacOS",
    ):
        path = Path(directory, name)
        if path.is_file() and os.access(path, os.X_OK):
            info = path.stat()
            require(info.st_uid == 0 and not info.st_mode & 0o022, "untrusted-program")
            return path
    raise Failure("missing-program")


def run(root, *argv):
    return subprocess.run(
        argv,
        cwd=root,
        env={
            "HOME": str(root),
            "TMPDIR": str(root),
            "PATH": "/usr/bin:/usr/sbin:/bin:/sbin",
            "LC_ALL": "C",
        },
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=120,
        check=False,
    )


def keyfile(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(
            stat.S_ISREG(info.st_mode)
            and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_uid == os.getuid()
            and info.st_nlink == 1
            and info.st_size == 32,
            "keyfile-properties",
        )
        data = os.read(fd, 33)
        require(len(data) == 32 and os.path.samestat(info, path.lstat()), "keyfile-read")
        return (info.st_dev, info.st_ino, info.st_mtime_ns, data)
    finally:
        os.close(fd)


def generate(root, cli):
    # Lurker S08. Check the credential bytes privately, including refusal to replace a file.
    path = root / "private.key"
    require(run(root, cli, "generateKeyFile", path).returncode == 0, "generate-keyfile")
    original = keyfile(path)
    before = path.lstat()
    result = run(root, cli, "generateKeyFile", path)
    require(
        result.returncode == 1
        and b"lurker: Key file destination already exists." in result.stderr.splitlines(),
        "existing-keyfile-refusal",
    )
    require(
        path.lstat().st_ctime_ns == before.st_ctime_ns and keyfile(path) == original,
        "existing-keyfile-changed",
    )

    def passphrase(*options):
        result = run(root, cli, "generatePassphrase", *options)
        require(result.returncode == 0 and result.stdout.endswith(b"\n"), "generate-passphrase")
        return result.stdout[:-1]

    encoded = passphrase()
    require(re.fullmatch(rb"[A-Za-z0-9_-]{43}", encoded), "passphrase-format")
    decoded = base64.urlsafe_b64decode(encoded + b"=")
    require(
        len(decoded) == 32 and base64.urlsafe_b64encode(decoded) == encoded + b"=",
        "passphrase-encoding",
    )
    require(
        re.fullmatch(rb"[0-9]", passphrase("--length=1", "--numbers")), "passphrase-minimum"
    )
    require(
        re.fullmatch(rb"[A-Za-z0-9_-]{4096}", passphrase("--length", "4096")),
        "passphrase-maximum",
    )
    mixed = passphrase(
        "--length",
        "16",
        "--uppercase",
        "--lowercase",
        "--numbers",
        "--special-characters",
        "--space",
    )
    groups = (
        string.ascii_uppercase,
        string.ascii_lowercase,
        string.digits,
        string.punctuation,
        " ",
    )
    require(
        re.fullmatch(rb"[ -~]{16}", mixed)
        and all(any(c in mixed for c in group.encode()) for group in groups),
        "passphrase-character-sets",
    )


def main(argv):
    if argv != ["generate"]:
        print("FAIL invalid-operation")
        return 2
    action = argv[0]
    try:
        require(login_user(), "login-user-required")
        cli = installed("lurker")
        with tempfile.TemporaryDirectory(prefix="lurker-keys-", dir="/tmp") as work:
            generate(Path(work), cli)
    except Failure as error:
        print("FAIL", action, error)
        return 1
    except (OSError, subprocess.SubprocessError, ValueError):
        print("FAIL", action, "private-operation-error")
        return 1
    print("PASS", action)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
