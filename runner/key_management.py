"""Run one private, login-user key-management check. Only fixed outcomes leave the process."""

import base64
import hashlib
import json
import os
import re
import signal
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
        require(
            len(data) == 32 and os.path.samestat(info, path.lstat()), "keyfile-read"
        )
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
        and b"lurker: Key file destination already exists."
        in result.stderr.splitlines(),
        "existing-keyfile-refusal",
    )
    require(
        path.lstat().st_ctime_ns == before.st_ctime_ns and keyfile(path) == original,
        "existing-keyfile-changed",
    )

    def passphrase(*options):
        result = run(root, cli, "generatePassphrase", *options)
        require(
            result.returncode == 0 and result.stdout.endswith(b"\n"),
            "generate-passphrase",
        )
        return result.stdout[:-1]

    encoded = passphrase()
    require(re.fullmatch(rb"[A-Za-z0-9_-]{43}", encoded), "passphrase-format")
    decoded = base64.urlsafe_b64decode(encoded + b"=")
    require(
        len(decoded) == 32 and base64.urlsafe_b64encode(decoded) == encoded + b"=",
        "passphrase-encoding",
    )
    require(
        re.fullmatch(rb"[0-9]", passphrase("--length=1", "--numbers")),
        "passphrase-minimum",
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


def private_file(path):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb")


def keyslots(root, cli, action):
    """L01-style header check on a fresh, unmounted regular file. No device inputs."""
    require(sys.platform == "linux", "linux-required")
    native = installed("cryptsetup")
    original = root / "original.key"
    other = root / "additional.key"
    for credential in (original, other):
        with private_file(credential) as stream:
            stream.write(os.urandom(32))
    image = root / "vault.img"
    size = 40 * 1024**2
    with private_file(image) as stream:
        stream.truncate(size)
        stream.seek(size - 4096)
        stream.write(b"AirStrike disposable payload")
        identity = os.fstat(stream.fileno())

    def verify_file():
        current = image.lstat()
        require(
            stat.S_ISREG(current.st_mode)
            and os.path.samestat(identity, current)
            and current.st_uid == os.getuid()
            and current.st_nlink == 1
            and stat.S_IMODE(current.st_mode) == 0o600
            and current.st_size == size,
            "image-identity",
        )

    def observe(binary, verb, *args, expected=0):
        verify_file()
        result = run(root, binary, verb, *args, image)
        verify_file()
        require(result.returncode == expected, "unexpected-exit")
        return result

    def product(verb, *args, expected=0):
        return observe(
            cli, verb, "--color=never", "--method", "luks2", *args, expected=expected
        )

    def authenticate(credential, slot):
        observe(
            native,
            "open",
            "--test-passphrase",
            "--key-slot",
            slot,
            "--key-file",
            credential,
        )

    def snapshot(offset):
        verify_file()
        digest = hashlib.sha256()
        with image.open("rb") as stream:
            stream.seek(offset)
            while data := stream.read(1024 * 1024):
                digest.update(data)
        return digest.digest()

    def layout(expected):
        metadata = json.loads(
            observe(native, "luksDump", "--dump-json-metadata").stdout
        )
        require(set(metadata["keyslots"]) == expected, "unexpected-keyslots")
        segment = metadata["segments"]["0"]
        return int(segment["offset"]), segment["encryption"], segment["sector_size"]

    # Native setup is separate from the Lurker operation being evaluated.
    observe(
        native,
        "luksFormat",
        "--batch-mode",
        "--type",
        "luks2",
        "--cipher",
        "aes-xts-plain64",
        "--key-size",
        "512",
        "--key-file",
        original,
    )
    initial = layout({"0"})
    offset = initial[0]
    require(512 <= offset < size - 4096, "payload-bounds")
    payload = snapshot(offset)
    authenticate(original, "0")
    if action == "remove":
        observe(
            native,
            "luksAddKey",
            "--key-slot",
            "0",
            "--new-key-slot",
            "1",
            "--key-file",
            original,
            "--new-keyfile",
            other,
        )
        authenticate(other, "1")

    if action == "test":
        before = snapshot(0)
        result = product("testKey", "--key-slot", "0", "--key-file", original)
        require(
            b"Credential verified. No mapping created." in result.stdout.splitlines(),
            "test-key-diagnostic",
        )
        require(before == snapshot(0), "test-mutated-image")
    elif action == "add":
        product(
            "addKey",
            "--new-key-slot",
            "1",
            "--key-file",
            original,
            "--new-key-file",
            other,
        )
        authenticate(original, "0")
        authenticate(other, "1")
    elif action == "last":
        before = snapshot(0)
        result = product(
            "removeKey", "--key-slot", "0", "--key-file", original, expected=1
        )
        require(
            b"Refusing to remove the last usable LUKS keyslot." in result.stderr,
            "last-slot-diagnostic",
        )
        require(before == snapshot(0), "refusal-mutated-image")
        authenticate(original, "0")
    elif action in ("replace", "remove"):
        if action == "replace":
            product(
                "changeKey",
                "--key-slot",
                "0",
                "--key-file",
                original,
                "--new-key-file",
                other,
            )
        else:
            product("removeKey", "--key-slot", "0", "--key-file", other)
        authenticate(other, "1")
        # The only old credential belongs to this disposable fixture.
        observe(native, "open", "--test-passphrase", "--key-file", original, expected=2)
    else:
        raise Failure("invalid-operation")
    final_slots = {
        "test": {"0"},
        "last": {"0"},
        "add": {"0", "1"},
        "remove": {"1"},
        "replace": {"1"},
    }
    require(layout(final_slots[action]) == initial, "payload-layout-changed")
    require(payload == snapshot(offset), "payload-changed")


def main(argv):
    if len(argv) != 1 or argv[0] not in (
        "generate",
        "add",
        "test",
        "replace",
        "remove",
        "last",
    ):
        print("FAIL invalid-operation")
        return 2
    action = argv[0]
    previous = {}
    cancelled = False

    def cancel(_signum, _frame):
        # Unwind the private fixture once, even if the worker escalates a cancellation.
        nonlocal cancelled
        if not cancelled:
            cancelled = True
            raise Failure("cancelled")

    try:
        require(login_user(), "login-user-required")
        cli = installed("lurker")
        for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
            previous[sig] = signal.signal(sig, cancel)
        with tempfile.TemporaryDirectory(prefix="lurker-keys-", dir="/tmp") as work:
            if action == "generate":
                generate(Path(work), cli)
            else:
                keyslots(Path(work), cli, action)
    except Failure as error:
        print("FAIL", action, error)
        return 1
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        print("FAIL", action, "private-operation-error")
        return 1
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler if handler is not None else signal.SIG_DFL)
    print("PASS", action)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
