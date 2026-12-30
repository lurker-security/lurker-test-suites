"""Regular-file filesystem profiles drawn from the installed CLI suite."""

from runner.filesystems import (
    EXPERIMENTAL,
    READERS,
    REFUSALS,
    WRITABLE,
    Profile,
    profiles,
)

from .lifecycle import STAGES, hosts_for
from .model import Suite, exit_code, marker, step

_REFERENCE = "tools/lurker-test-suites/src/lurker_lab/suites/planning/"
_METHODS = {
    "luks1": "LUKS1",
    "luks2": "LUKS2",
    "veracrypt": "VeraCrypt",
    "geli": "GELI",
    "cgd": "CGD",
    "softraid": "softraid CRYPTO",
    "apple": "Apple",
}
_FORMATS = {"ext4": "ext4", "btrfs": "Btrfs", "exfat": "exFAT"}
_STAGES = (
    (
        "create",
        "Create",
        "Create a private image with the requested method and filesystem.",
    ),
    *STAGES[1:],
    ("exit", "Exit", "The runner completes without interruption or cleanup failure."),
)
_REFUSAL_STAGES = (
    (
        "refusal",
        "Refuse create",
        "Exit 1 with the exact stable-build diagnostic for this OS and filesystem.",
    ),
    ("absent", "No image", "Leave the requested destination absent."),
    ("cleanup", "Cleanup", "Verify the scratch directory stayed empty and release it."),
    _STAGES[-1],
)
_READER_STAGES = (
    (
        "fixture",
        "Verify image",
        "Verify the private VeraCrypt copy against the pinned image digest.",
    ),
    ("open", "Open", "Use the ordinary open operation on the disposable copy."),
    ("readonly", "Read only", "Observe the native read-only mount flag."),
    (
        "read",
        "Read",
        "Verify the lengths and independent hashes of both known payloads.",
    ),
    (
        "refusal",
        "Refuse write",
        "Refuse a new file with the expected access error and preserve its absence.",
    ),
    ("close", "Close", "Close the imported vault and release the mount."),
    ("preserved", "Image intact", "Verify the whole encrypted image after close."),
    ("cleanup", "Cleanup", "Remove the disposable copy."),
    _STAGES[-1],
)


def _config(p: Profile) -> dict[str, str]:
    fs = _FORMATS.get(p.filesystem, p.filesystem.upper())
    if p.system in ("NetBSD", "OpenBSD") and p.filesystem in ("ufs1", "ufs2"):
        fs = "FFSv" + p.filesystem[-1]
    return {
        "os": {"Darwin": "macOS", "DragonFly": "DragonFly BSD"}.get(p.system, p.system),
        "method": _METHODS[p.method],
        "fs": fs,
        "fs-mode": "Creation refusal" if p.mode == "refuse" else p.mode.title(),
    }


def lifecycle_formats() -> dict[tuple[str, str, str], str]:
    """Pick one stable write route for each OS, method and filesystem."""
    commands = {}
    for profile in profiles(WRITABLE):
        if profile.mode != ("privileged" if profile.system == "Linux" else "native"):
            continue
        config = _config(profile)
        key = config["os"], config["method"], config["fs"]
        if key in commands:
            raise ValueError(f"Ambiguous lifecycle format {key}")
        commands[key] = profile.key
    return commands


def _register_matrix(s: Suite, key, name, description, routes, stages, source):
    s.action(
        key,
        name,
        description,
        source=source,
        precondition="A dedicated host with the installed profile, prerequisites and private scratch.",
    )
    checks = []
    for stage, label, evidence in stages:
        behavior = f"{key}-{stage}"
        checks.append(behavior)
        s.behavior(
            behavior,
            key,
            label,
            evidence,
            check=exit_code() if stage == "exit" else marker(f"PASS {stage}"),
            expectation="refuse" if stage == "refusal" else "allow",
            source=source,
        )
    columns = [f"behavior:{check}" for check in checks]
    rows = []
    for p in profiles(routes):
        config = _config(p)
        hosts = hosts_for(config["os"])
        for host in hosts:
            rows.append(({**config, "host": host}, dict.fromkeys(columns, "required")))
        title = " · ".join(config.values())
        s.case(
            p.key,
            title,
            description,
            source=source,
            tags=("cli", "filesystem", key),
            when={dim: [value] for dim, value in config.items()},
            hosts=hosts,
            disabled=True,
            steps=[step("run", name, key, checks, p.key)],
        )
    s.matrix(
        key,
        name,
        description,
        dimensions=("os", "method", "fs", "fs-mode", "host"),
        columns=columns,
        rows=rows,
    )


def register(s: Suite) -> None:
    s.dimension("fs-mode", "Route")
    _register_matrix(
        s,
        "fs-writable",
        "Writable filesystems",
        "V01 · Create a file vault, write a private payload and verify it after reopening.",
        WRITABLE,
        _STAGES,
        _REFERENCE + "experimental_filesystems.py",
    )
    _register_matrix(
        s,
        "fs-experimental",
        "Experimental filesystem writes",
        "V01 · Development builds only. Require an opted-in driver and verify persistence in a disposable file.",
        EXPERIMENTAL,
        _STAGES,
        _REFERENCE + "qualification_scope.py",
    )
    _register_matrix(
        s,
        "fs-admission",
        "Filesystem creation refusals",
        "L08 and O05 · On stable builds, refuse unsupported formats before prompting or publishing an image.",
        REFUSALS,
        _REFUSAL_STAGES,
        "lurker/crates/lurker-core/src/api.rs",
    )
    _register_matrix(
        s,
        "fs-readers",
        "Read-only filesystem imports",
        "V03 · Verify read-only access to a sealed VeraCrypt fixture. APFS and XFS require development builds.",
        READERS,
        _READER_STAGES,
        "tools/lurker-test-suites/src/lurker_lab/suites/bsd/bsd_reader_recipe.py",
    )
