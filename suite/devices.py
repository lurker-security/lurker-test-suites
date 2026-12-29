"""Review-only physical drive plans. No device runner or worker grant exists."""

from .model import Suite, marker, step

# Sample one filesystem per native adapter. A device class is a requirement,
# never a locator. Keep all paths out of the configuration and task records.
PROFILES = (
    ("Linux", "LUKS2", "Btrfs", "Data partition"),
    ("Linux", "LUKS1", "ext4", "Data partition"),
    ("Linux", "VeraCrypt", "ext4", "Data partition"),
    ("FreeBSD", "GELI", "UFS2", "GEOM data partition"),
    ("FreeBSD", "VeraCrypt", "UFS2", "GEOM data partition"),
    ("NetBSD", "CGD", "FFSv2", "GPT data wedge"),
    ("OpenBSD", "softraid CRYPTO", "FFSv2", "Whole scratch disk"),
    ("OpenBSD", "VeraCrypt", "FFSv2", "Disklabel partition"),
    ("DragonFly BSD", "LUKS1", "UFS1", "GPT data partition"),
    ("DragonFly BSD", "VeraCrypt", "HAMMER2", "GPT data partition"),
    ("macOS", "Apple", "APFS", "Non-startup data partition"),
    ("macOS", "VeraCrypt", "exFAT", "External GPT data partition"),
)

_UNBOUND = "device-unavailable-no-worker"
_PREREQUISITE = (
    "Inactive. Requires an independently identified disposable drive, exclusive "
    "lease, a matching native adapter and explicit authorization for this fixture."
)
_VAULT_SOURCE = "DIRECTIVES/SPECS/CATALOGS/VAULTS.md"
_ROUTE_SOURCE = "lurker/crates/lurker-core/src/actions/route.rs"
_REFERENCE = "tools/lurker-test-suites/src/lurker_lab/suites/planning/inventory.json"

# Each refusal is an independent scenario with its own initial state.
_GUARDS = (
    (
        "confirmation",
        "Require confirmation",
        "Request device creation without explicit destructive confirmation.",
        "Reject the missing confirmation before initialization. Preserve the prior signature.",
    ),
    (
        "size",
        "Reject file size",
        "Provide a file size for a confirmed physical target.",
        "Reject the size option. Preserve the partition table and original data.",
    ),
    (
        "busy",
        "Reject busy target",
        "Request creation while the disposable target has an existing mount.",
        "Report the busy target. Preserve its mount identity and original bytes.",
    ),
)
_LIFECYCLE = (
    (
        "create",
        "Create",
        "Initialize an authorized idle fixture using the selected method and filesystem.",
        "The identified target holds the expected format. No unrelated partition changes.",
    ),
    (
        "open",
        "Open",
        "Open the new vault in a private session.",
        "The session is backed by the leased identity and exposes the expected filesystem.",
    ),
    (
        "write",
        "Write",
        "Save a known payload in the session.",
        "The caller can sync and read back the exact bytes.",
    ),
    (
        "close",
        "Close",
        "Close the first session normally.",
        "Its mount and transient mapping are gone. No other session changes.",
    ),
    (
        "reopen",
        "Reopen",
        "Revalidate the original identity and open a fresh session.",
        "The second session belongs to the original target and uses the same format.",
    ),
    (
        "read",
        "Read",
        "Read the saved payload through the second session.",
        "The bytes match the independent reference after the close and reopen.",
    ),
    (
        "release",
        "Release",
        "Close the second session and compare native resources to the baseline.",
        "No fixture-owned session, mapping or mount remains. Recovery metadata survives.",
    ),
)


def register(s: Suite) -> None:
    s.dimension("device-class", "Drive class")
    dimensions = ["os", "method", "fs", "device-class"]
    when = {"device-class": list(dict.fromkeys(row[3] for row in PROFILES))}
    intents = {f"action:device-{key}": "off" for key, *_ in _GUARDS + _LIFECYCLE}
    s.matrix(
        "device-vault",
        "Physical drives · Inactive",
        "No drive is assigned. /dev/sdx is illustrative text only. No worker implements these plans.",
        dimensions=dimensions,
        columns=list(intents),
        rows=[(dict(zip(dimensions, row, strict=True)), intents) for row in PROFILES],
    )

    workflow = []
    for phase in _GUARDS + _LIFECYCLE:
        key, name, operation, expected = phase
        action = f"device-{key}"
        behavior = f"{action}-observed"
        refusal = phase in _GUARDS
        source = _ROUTE_SOURCE if key in ("confirmation", "size") else _VAULT_SOURCE
        s.action(action, name, operation, source=source, precondition=_PREREQUISITE)
        s.behavior(
            behavior,
            action,
            f"Drive · {name}",
            expected,
            source=source,
            expectation="refuse" if refusal else "allow",
            check=marker(f"VERIFIED {action}"),
            when=when,
            critical=True,
        )
        if refusal:
            s.case(
                action,
                f"Physical drive · {name}",
                f"{operation} {expected}",
                steps=[step(key, operation, action, [behavior], _UNBOUND)],
                when=when,
                source=source,
                tags=["physical", "inactive", "refusal"],
                disabled=True,
            )
        else:
            previous = [workflow[-1]["key"]] if workflow else []
            workflow.append(
                step(key, operation, action, [behavior], _UNBOUND, requires=previous)
            )
    s.case(
        "device-lifecycle",
        "Physical drive · Vault lifecycle",
        "Verify the filesystem, persistence after reopening and final release of an isolated drive.",
        steps=workflow,
        when=when,
        source=f"{_REFERENCE} (S03 and V01 adapted to a dedicated drive)",
        tags=["physical", "inactive", "lifecycle"],
        disabled=True,
    )
