"""S08 generation checks, L01 file-header controls and remaining key-management scope."""

from .lifecycle import hosts_for
from .model import Suite, marker, step

_SOURCE = "runner/key_management.py"
_CATALOG = "lurker/crates/lurker-core/src/actions/catalog.rs"
_ONE = "One usable slot"
_TWO = "Two usable slots"
_FULL = "All slots occupied"
_SINGLE = "Single credential"
_ACTIONS = {
    "generate": (
        "Create Key",
        "Generate an independent passphrase or private keyfile.",
    ),
    "add": ("Add Key", "Enroll a second credential with addKey."),
    "test": ("Test Key", "Authenticate with testKey without opening a session."),
    "replace": ("Replace Key", "Use changeKey to replace a credential."),
    "remove": ("Remove Key", "Use removeKey to retire one credential."),
}


def _variants():
    # Mark actual capabilities separately from deliberate gaps in requested scope.
    common = {"generate", "test", "replace"}
    for os, method, credential, state, applicable, selected in (
        ("Linux", "LUKS1", "Passphrase", _ONE, _ACTIONS, _ACTIONS),
        ("Linux", "LUKS2", "Keyfile", _ONE, _ACTIONS, _ACTIONS),
        ("Linux", "LUKS2", "Keyfile", _TWO, _ACTIONS, {"remove"}),
        ("Linux", "LUKS2", "Keyfile", _FULL, _ACTIONS, {"add", "replace"}),
        ("Linux", "VeraCrypt", "Passphrase", _SINGLE, common, common),
        ("FreeBSD", "GELI", "Keyfile", _ONE, _ACTIONS, _ACTIONS),
        ("NetBSD", "CGD", "Passphrase", _SINGLE, common - {"test"}, common),
        (
            "OpenBSD",
            "softraid CRYPTO",
            "Passphrase",
            _SINGLE,
            common - {"test"},
            common,
        ),
        ("DragonFly BSD", "LUKS1", "Keyfile", _SINGLE, {"generate"}, {"generate"}),
        ("macOS", "Apple", "Passphrase", _SINGLE, common - {"test"}, common),
    ):
        config = {
            "os": os,
            "method": method,
            "credential": credential,
            "key-state": state,
        }
        cells = {}
        for op in _ACTIONS:
            intent = "required" if op in selected else "off"
            cells[f"action:key-{op}"] = intent if op in applicable else "not_applicable"
        yield config, cells


def register(s: Suite) -> None:
    s.dimension("key-state", "Initial key state")
    s.matrix(
        "key-management",
        "Vault Key Management",
        "File vaults only. One active credential requires a refusal when removing the last usable key.",
        dimensions=["os", "method", "credential", "key-state"],
        columns=[f"action:key-{name}" for name in _ACTIONS],
        rows=_variants(),
    )
    for op, (name, description) in _ACTIONS.items():
        s.action(f"key-{op}", name, description, source=_CATALOG)

    def check(op, action, name, detail, states, *, refuse=False):
        s.behavior(
            f"key-{op}-verified",
            f"key-{action}",
            name,
            detail,
            when={"key-state": states},
            source=_CATALOG,
            critical=True,
            expectation="refuse" if refuse else "allow",
            check=marker(f"PASS {op}"),
        )

    check(
        "generate",
        "generate",
        "Generate private credentials",
        "Preserve an existing private 32-byte keyfile and honor passphrase format options.",
        [_ONE, _TWO, _FULL, _SINGLE],
    )
    check(
        "add",
        "add",
        "Both credentials work",
        "The original and additional credentials authenticate independently.",
        [_ONE, _TWO],
    )
    check(
        "test",
        "test",
        "Verify the credential",
        "The CLI reports successful verification without changing the image.",
        [_ONE, _TWO, _FULL, _SINGLE],
    )
    check(
        "replace",
        "replace",
        "Replace the credential",
        "The replacement grants access, the retired credential fails and the payload is unchanged.",
        [_ONE, _TWO, _SINGLE],
    )
    check(
        "remove",
        "remove",
        "Keep the surviving credential",
        "Only the selected slot is removed and the original payload remains intact.",
        [_TWO, _FULL],
    )
    check(
        "last",
        "remove",
        "Protect the final key",
        "Refuse to remove the last usable slot without changing the image or losing access.",
        [_ONE],
        refuse=True,
    )
    for op in ("add", "replace"):
        check(
            f"{op}-full",
            op,
            "Require a free slot",
            "Refuse the operation when no spare slot is available and preserve existing access.",
            [_FULL],
            refuse=True,
        )

    # S08 is portable. Bind to the same OS as the variant even on fleets with several Linux hosts.
    for os in dict.fromkeys(config["os"] for config, _ in _variants()):
        s.case(
            f"key-generate-{os.lower().replace(' ', '-')}",
            f"Generate private credentials on {os}",
            "Check generated keyfile ownership and preservation plus four passphrase formats.",
            steps=[
                step(
                    "generate",
                    "Generate credentials",
                    "key-generate",
                    ["key-generate-verified"],
                    "key-generate",
                )
            ],
            source=_SOURCE,
            hosts=hosts_for(os),
            when={"os": [os], "key-state": [_ONE, _SINGLE]},
            tags=["cli", "credentials", "S08"],
            disabled=True,
        )

    # Each invocation starts with its own native header. No product action depends on another.
    for op, action, state, name in (
        ("add", "add", _ONE, "Enroll a second LUKS2 key"),
        ("test", "test", _ONE, "Verify a LUKS2 key without mounting"),
        ("replace", "replace", _ONE, "Replace the original LUKS2 key"),
        ("remove", "remove", _TWO, "Remove one of two LUKS2 keys"),
        ("last", "remove", _ONE, "Refuse removal of the last usable LUKS2 key"),
    ):
        s.case(
            f"key-{op}",
            name,
            "Use a new regular-file image and check its payload bytes after the operation.",
            steps=[
                step(op, name, f"key-{action}", [f"key-{op}-verified"], f"key-{op}")
            ],
            source=_SOURCE,
            hosts=hosts_for("Linux"),
            when={
                "os": ["Linux"],
                "method": ["LUKS2"],
                "credential": ["Keyfile"],
                "key-state": [state],
            },
            tags=["cli", "keyslots", "L01"],
            disabled=True,
        )
