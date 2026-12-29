"""One reusable file-vault round trip on each of eleven default profiles."""

from dataclasses import dataclass

from .model import Suite, exit_code, marker, step


@dataclass(frozen=True)
class Host:
    key: str
    name: str
    os: str
    platform: str
    method: str
    fs: str
    credential: str = "Passphrase"
    architecture: str = "x86_64"


# The default file profiles follow Lurker's S03 storage_commands.py.
# Linux uses a private binary keyfile to avoid interactive cryptsetup prompts.
HOSTS = (
    *(
        Host(key, name, "Linux", "linux", "LUKS2", "Btrfs", "Keyfile")
        for key, name in (
            ("archlinux", "Arch Linux"),
            ("debian", "Debian"),
            ("ubuntu", "Ubuntu"),
            ("fedora", "Fedora"),
            ("opensuse", "openSUSE"),
            ("gentoo", "Gentoo"),
        )
    ),
    Host("freebsd", "FreeBSD", "FreeBSD", "freebsd", "GELI", "UFS2"),
    Host("netbsd", "NetBSD", "NetBSD", "netbsd", "CGD", "FFSv2"),
    Host("openbsd", "OpenBSD", "OpenBSD", "openbsd", "softraid CRYPTO", "FFSv2"),
    Host(
        "dragonflybsd", "DragonFly BSD", "DragonFly BSD", "dragonfly", "LUKS1", "UFS1"
    ),
    Host("macos", "macOS", "macOS", "macos", "Apple", "APFS", architecture="aarch64"),
)


def hosts_for(os: str) -> tuple[str, ...]:
    """Reject a typo rather than returning an empty, unrestricted Host list."""
    keys = tuple(host.key for host in HOSTS if host.os == os)
    if not keys:
        raise ValueError(f"No Lurker profiles for {os!r}")
    return keys


# Each stage is independently observable in one isolated worker invocation.
STAGES = (
    (
        "create",
        "Create",
        "Create a fresh 512 MiB file vault using the platform defaults.",
    ),
    ("open", "Open", "Open the new vault at a private mount owned by the test user."),
    ("write", "Write", "Write fresh bytes into the vault and synchronize the file."),
    ("read", "Read", "Compare all bytes with the original sample before closing."),
    ("close", "Close", "Release the first mount and check the empty mountpoint."),
    ("reopen", "Reopen", "Open the same vault again with the original credential."),
    ("persistence", "Verify data", "Read the reopened file and compare every byte."),
    (
        "release",
        "Release",
        "Close the second session and verify the mount was released.",
    ),
    ("cleanup", "Clean up", "Remove only this run's disposable files and directory."),
)
SOURCE = "runner/vault_smoke.py"
CASE = "vault-smoke"
ACTION = "vault-lifecycle"
DIMENSIONS = ("host", "os", "method", "fs", "credential")


def _profiles(s: Suite) -> tuple[list[dict[str, str]], dict[str, list[str]]]:
    rows = [
        {
            "host": host.key,
            "os": host.os,
            "method": host.method,
            "fs": host.fs,
            "credential": host.credential,
        }
        for host in HOSTS
    ]
    domain = {dim: list(dict.fromkeys(row[dim] for row in rows)) for dim in DIMENSIONS}
    # Regeneration must respect each Host's OS across all suites. Constrain
    # method, FS and credential only for whole default-vault profiles so
    # explicit filesystem tests and key-state tests retain their own rows.
    for os in domain["os"]:
        expected = next(row for row in rows if row["os"] == os)
        keys = list(hosts_for(os))
        for dim in DIMENSIONS[1:]:
            alternatives = [value for value in domain[dim] if value != expected[dim]]
            if alternatives:
                constraint = {} if dim == "os" else domain
                s.invalid(
                    f"vault-{os.lower().replace(' ', '-')}-{dim}",
                    {**constraint, "host": keys, dim: alternatives},
                    f"These Hosts run {os}."
                    if dim == "os"
                    else f"The {os} smoke command uses {expected[dim]} for {dim}.",
                )
    return rows, domain


def register(s: Suite) -> None:
    for host in HOSTS:
        s.host(host.key, host.name, host.platform, host.architecture)

    s.action(
        ACTION,
        "Vault Lifecycle",
        "Exercise the installed CLI through two sessions on one file vault.",
        source=SOURCE,
        precondition="An installed Lurker CLI and an isolated writable scratch directory.",
    )
    checks = []
    for stage, name, detail in STAGES:
        key = f"vault-{stage}"
        s.behavior(
            key,
            ACTION,
            name,
            detail,
            check=marker(f"PASS {stage}"),
            source=SOURCE,
            critical=True,
        )
        checks.append(key)
    s.behavior(
        "vault-exit",
        ACTION,
        "Exit 0",
        "The complete runner exits successfully.",
        check=exit_code(0),
        source=SOURCE,
        critical=True,
    )
    checks.append("vault-exit")

    columns = [f"behavior:{key}" for key in checks]
    rows, domain = _profiles(s)
    s.matrix(
        ACTION,
        "Vault Lifecycle",
        "A file-vault round trip with a persistence check for each Host's default format.",
        dimensions=DIMENSIONS,
        columns=columns,
        rows=[(row, dict.fromkeys(columns, "required")) for row in rows],
    )
    s.case(
        CASE,
        "Create, reopen and verify a file vault",
        "A short CLI adaptation of S03. Keep the same file, credential and byte sample across both sessions.",
        steps=[step("round-trip", "Run the vault lifecycle", ACTION, checks, CASE)],
        source=SOURCE,
        when=domain,
        hosts=[host.key for host in HOSTS],
        tags=["smoke", "cli", "file-vault", "S03"],
        disabled=False,
    )
    s.campaign(
        CASE,
        "Vault lifecycle smoke",
        "Run the default disposable file vault once per Host.",
        cases=[CASE],
        behaviors=checks,
    )
