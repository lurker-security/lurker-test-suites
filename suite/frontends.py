"""Independent, opt-in checks for the user-facing interfaces."""

from .lifecycle import HOSTS
from .model import Suite, marker, step

SOURCE = "runner/frontends.py"


def _case(
    s, frontend, command, title, purpose, requirements, checks, *, tags, timeout_ms
):
    """One fixed command may verify several separate requirements."""
    when = {"frontend": [frontend]}
    s.action(command, title, purpose, source=SOURCE, precondition=requirements)
    keys = []
    for key, label, expectation, outcome in checks:
        keys.append(key)
        s.behavior(
            key,
            command,
            label,
            expectation,
            source=SOURCE,
            when=when,
            expectation=outcome,
            check=marker(f"PASS {key}"),
        )
    s.case(
        command,
        title,
        purpose,
        source=SOURCE,
        tags=tags,
        disabled=True,
        when=when,
        steps=[step("observe", title, command, keys, command, timeout_ms=timeout_ms)],
        hosts=[host.key for host in HOSTS],
    )
    return [f"behavior:{key}" for key in keys]


def _matrix(s, key, name, purpose, frontend, columns):
    s.matrix(
        key,
        name,
        purpose,
        dimensions=["host", "os", "frontend"],
        columns=columns,
        rows=[
            (
                {"host": host.key, "os": host.os, "frontend": frontend},
                dict.fromkeys(columns, "required"),
            )
            for host in HOSTS
        ],
    )


def register(s: Suite) -> None:
    cli = _case(
        s,
        "CLI",
        "cli-contract",
        "Inspect CLI commands",
        "Read the CLI catalog and check aliases and refusal diagnostics in isolated directories.",
        "Installed Lurker CLI available to the login user.",
        [
            (
                "cli-catalog",
                "List actions",
                "Help lists the 25 public actions exactly once.",
                "allow",
            ),
            ("cli-version", "Version", "Show the Lurker name and version.", "allow"),
            (
                "cli-aliases",
                "Aliases",
                "Mount and unmount help match open and close.",
                "allow",
            ),
            (
                "cli-unknown",
                "Unknown action",
                "Reject an unknown action with exit 1 and help guidance.",
                "refuse",
            ),
            (
                "cli-slot",
                "Invalid slot",
                "Reject a negative slot before opening the source.",
                "refuse",
            ),
        ],
        tags=["cli", "S01", "A01"],
        timeout_ms=180_000,
    )
    cli += _case(
        s,
        "CLI",
        "cli-age",
        "Verify the age benchmark",
        "Run the installed age file benchmark once and inspect its JSON report.",
        "Installed Lurker CLI with space for its private file fixture.",
        [
            (
                "cli-age",
                "File round trip",
                "Report one verified 4 MiB round trip and consistent byte counts.",
                "allow",
            )
        ],
        tags=["cli", "A02", "file"],
        timeout_ms=210_000,
    )
    _matrix(
        s,
        "cli-interface",
        "Command line",
        "Installed CLI surface, argument diagnostics and one verified file operation per Host.",
        "CLI",
        cli,
    )
