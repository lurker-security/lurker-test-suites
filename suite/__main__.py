"""Print the Lurker Target definition as JSON on stdout."""

import argparse
import json
import sys

from . import filesystems, lifecycle
from .model import Record, Suite


def build(*, smoke_only: bool = False) -> dict[str, list[Record]]:
    suite = Suite()
    lifecycle.register(
        suite, formats=None if smoke_only else filesystems.lifecycle_formats()
    )
    if not smoke_only:
        from . import devices, frontends, keys

        keys.register(suite)
        filesystems.register(suite)
        frontends.register(suite)
        devices.register(suite)

    definition = suite.definition()
    enabled = [case["key"] for case in definition["cases"] if not case["disabled"]]
    if enabled != [lifecycle.CASE]:
        raise ValueError("The starter definition only enables the vault smoke case")
    return definition


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "--smoke-only",
        action="store_true",
        help="Omit inactive suites and their matrices, leaving the eleven file-vault variants",
    )
    args = parser.parse_args()
    content = json.dumps(
        build(smoke_only=args.smoke_only), ensure_ascii=False, allow_nan=False
    )
    sys.stdout.buffer.write((content + "\n").encode("utf-8"))


if __name__ == "__main__":
    main()
