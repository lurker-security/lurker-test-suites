"""One reusable file-vault round trip with eleven defaults and opt-in formats."""

from dataclasses import dataclass

from .model import CommandRoute, Row, Suite, exit_code, marker, step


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
        "Create a fresh file vault for this Host, encryption method and filesystem.",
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


type Formats = dict[tuple[str, str, str], str]


def _profiles(
    columns: list[str], formats: Formats | None
) -> tuple[list[Row], list[CommandRoute]]:
    defaults = {(h.os, h.method, h.fs): CASE for h in HOSTS}
    if formats is None:
        formats = defaults
    if missing := defaults.keys() - formats.keys():
        raise ValueError(f"Missing default vault formats: {sorted(missing)}")
    rows = []
    routes = []
    for (os, method, fs), key in formats.items():
        # The smoke binding tests automatic selection only on the exact
        # platform default. Each other binding explicitly requests its format.
        grouped = {}
        for host in HOSTS:
            if host.os != os:
                continue
            default = (method, fs) == (host.method, host.fs)
            config = {
                "host": host.key,
                "os": os,
                "method": method,
                "fs": fs,
                "credential": host.credential,
            }
            rows.append(
                (config, dict.fromkeys(columns, "required" if default else "off"))
            )
            command = CASE if default else key
            grouped.setdefault((command, host.credential), []).append(host.key)
        if not grouped:
            raise ValueError(f"No Lurker profiles for {os!r}")
        for (command, credential), hosts in grouped.items():
            routes.append(
                (
                    command,
                    {
                        "host": hosts,
                        "os": [os],
                        "method": [method],
                        "fs": [fs],
                        "credential": [credential],
                    },
                )
            )
    order = {h.key: i for i, h in enumerate(HOSTS)}
    rows.sort(key=lambda row: order[row[0]["host"]])
    return rows, routes


def register(s: Suite, *, formats: Formats | None = None) -> None:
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
    rows, routes = _profiles(columns, formats)
    domain = {
        dim: list(dict.fromkeys(row[dim] for row, _ in rows)) for dim in DIMENSIONS
    }
    # Host OS is a shared fact. File format and credential constraints
    # belong to this matrix's profiles, independent of key and device tests.
    for os in domain["os"]:
        s.invalid(
            f"vault-{os.lower().replace(' ', '-')}-os",
            {
                "host": list(hosts_for(os)),
                "os": [other for other in domain["os"] if other != os],
            },
            f"These Hosts run {os}.",
        )
    s.matrix(
        ACTION,
        "Vault Lifecycle",
        "Create a file vault and verify persistence after reopening. Only the Host defaults start ticked.",
        dimensions=DIMENSIONS,
        columns=columns,
        rows=rows,
        use_all=("method", "fs", "credential") if formats is not None else (),
    )
    s.case(
        CASE,
        "Create, reopen and verify a file vault",
        "A short CLI adaptation of S03. Keep the same file, credential and byte sample across both sessions.",
        steps=[
            step(
                "round-trip",
                "Run the vault lifecycle",
                ACTION,
                checks,
                routes if formats is not None else CASE,
            )
        ],
        source=SOURCE,
        when=domain,
        hosts=[host.key for host in HOSTS],
        tags=["smoke", "cli", "file-vault", "S03"],
        disabled=False,
    )
    s.campaign(
        CASE,
        "Vault lifecycle smoke",
        "Run one disposable file vault per ticked Host and format.",
        cases=[CASE],
        behaviors=checks,
    )
