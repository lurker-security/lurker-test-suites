"""Small declarations for Lurker's AirStrike definition.

The server is authoritative for validation, planning and execution. This
builder keeps the public source readable and computes shared dimension domains
from the actual rows, without expanding a cross product across matrices.
"""

import re
from collections.abc import Iterable, Mapping, Sequence
from copy import deepcopy
from typing import Any, Literal

type Record = dict[str, Any]
type Filters = Mapping[str, Sequence[str]]
type Config = Mapping[str, str]
type Cells = Mapping[str, Literal["required", "off", "not_applicable"]]
type Row = tuple[Config, Cells]
type CommandRoute = tuple[str, Filters]


def _profiles(dimensions: Sequence[str], variants: list[Record]) -> list[Record]:
    """Keep the supported tuples independent of the editor's current selection."""
    if not dimensions:
        return []
    choices = [{d: [row["config"][d]] for d in dimensions} for row in variants]
    # First combine Hosts with identical profiles. Merge filesystems only if
    # every other axis, including the resulting Host list, agrees exactly.
    for axis in ("host", "fs"):
        if axis not in dimensions:
            continue
        groups = {}
        for when in choices:
            key = tuple(tuple(when[d]) for d in dimensions if d != axis)
            if key in groups:
                groups[key][axis].extend(when[axis])
            else:
                groups[key] = when
        choices = list(groups.values())
    profiles = []
    for when in choices:
        label = " · ".join(v[0] for d, v in when.items() if d not in ("host", "fs"))
        profiles.append({"name": label or f"Profile {len(profiles) + 1}", "when": when})
    return profiles


def marker(text: str) -> dict[str, str]:
    """Compare an entire stdout line, never a prefix of a different marker."""
    if not text or any(ch in text for ch in "\r\n\0"):
        raise ValueError("A marker must contain one nonempty line")
    literal = re.sub(r"([\\.^$|?*+()\[\]{}])", r"\\\1", text)
    return {"field": "stdout", "comparison": "matches", "value": rf"(?m)^{literal}\r?$"}


def exit_code(code: int = 0) -> dict[str, str]:
    return {"field": "exit_code", "comparison": "equals", "value": str(code)}


def _command_key(value: str) -> str:
    if not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}", value):
        raise ValueError(f"Expected an AirStrike command key, got {value!r}")
    return value


def _task(command: str | Sequence[CommandRoute]) -> Record:
    if isinstance(command, str):
        return {"kind": "command", "command": _command_key(command)}
    if not command:
        raise ValueError("A command map needs at least one route")
    routes = []
    for key, when in command:
        if not when or any(not v or isinstance(v, str) for v in when.values()):
            raise ValueError(f"{key}: expected explicit filters for the command route")
        routes.append(
            {
                "command": _command_key(key),
                "when": {d: list(values) for d, values in when.items()},
            }
        )
    return {"kind": "command_map", "routes": routes}


def step(
    key: str,
    name: str,
    action: str,
    behaviors: Sequence[str],
    command: str | Sequence[CommandRoute],
    *,
    timeout_ms: int = 900_000,
    requires: Sequence[str] = (),
) -> Record:
    """Reference fixed operator commands. No executable or arguments travel here."""
    return {
        "key": key,
        "name": name,
        "action": action,
        "behaviors": list(behaviors),
        "requires": list(requires),
        "timeout_ms": timeout_ms,
        "task": _task(command),
    }


class Suite:
    """Accumulate independent named matrices and executable case mappings."""

    def __init__(self) -> None:
        self._domains: dict[str, dict[str, None]] = {}
        self._items: dict[str, dict[str, Record]] = {
            name: {}
            for name in (
                "hosts",
                "matrices",
                "exclusions",
                "actions",
                "behaviors",
                "cases",
                "campaigns",
            )
        }
        self._names = {
            "host": "Host",
            "os": "OS",
            "method": "Encryption method",
            "fs": "FS",
            "credential": "Credential",
        }

    def _add(self, section: str, key: str, **fields: Any) -> None:
        if key in self._items[section]:
            raise ValueError(f"Duplicate {section} key {key!r}")
        self._items[section][key] = {"key": key, **fields}

    def host(self, key: str, name: str, platform: str, architecture: str) -> None:
        self._add(
            "hosts",
            key,
            name=name,
            binding=key,
            transport="ssh",
            platform=platform,
            architecture=architecture,
            build=True,
            test=True,
            parallelism=1,
        )

    def dimension(self, key: str, name: str) -> None:
        if self._names.setdefault(key, name) != name:
            raise ValueError(f"Conflicting labels for dimension {key!r}")

    def invalid(self, key: str, when: Filters, reason: str) -> None:
        self._add("exclusions", key, when=when, reason=reason, invalid=True)

    def matrix(
        self,
        key: str,
        name: str,
        description: str,
        *,
        dimensions: Sequence[str],
        columns: Sequence[str],
        rows: Iterable[Row],
        use_all: Sequence[str] = (),
    ) -> None:
        if len(set(dimensions)) != len(dimensions) or len(set(columns)) != len(columns):
            raise ValueError(f"{key}: repeated dimension or column")
        if not set(use_all).issubset(dimensions):
            raise ValueError(f"{key}: unknown shared dimension")
        values: dict[str, dict[str, None]] = {dim: {} for dim in dimensions}
        variants = []
        seen: set[tuple[str, ...]] = set()
        for config, cells in rows:
            if set(config) != values.keys():
                raise ValueError(f"{key}: expected {dimensions}, got {list(config)}")
            if not set(cells).issubset(columns):
                raise ValueError(
                    f"{key}: unknown cells {set(cells).difference(columns)}"
                )
            if not set(cells.values()).issubset({"required", "off", "not_applicable"}):
                raise ValueError(f"{key}: invalid cell intent")
            identity = tuple(config[dim] for dim in dimensions)
            if identity in seen:
                raise ValueError(f"{key}: duplicate variant {identity}")
            seen.add(identity)
            for dim in dimensions:
                values[dim][config[dim]] = None
            variants.append({"config": dict(config), "cells": dict(cells)})
        if not variants:
            raise ValueError(f"{key}: declare at least one variant")
        self._add(
            "matrices",
            key,
            name=name,
            description=description,
            dimensions=list(dimensions),
            values={
                dim: list(domain)
                for dim, domain in values.items()
                if dim not in use_all
            },
            profiles=_profiles(dimensions, variants),
            columns=list(columns),
            variants=variants,
        )
        for dim, domain in values.items():
            self._domains.setdefault(dim, {}).update(domain)

    def action(
        self,
        key: str,
        name: str,
        description: str,
        *,
        source: str = "",
        precondition: str = "",
    ) -> None:
        self._add(
            "actions",
            key,
            name=name,
            description=description,
            source=source,
            precondition=precondition,
        )

    def behavior(
        self,
        key: str,
        action: str,
        name: str,
        description: str,
        *,
        check: Mapping[str, str],
        source: str = "",
        expectation: str = "allow",
        when: Filters | None = None,
        critical: bool = False,
    ) -> None:
        self._add(
            "behaviors",
            key,
            action=action,
            name=name,
            description=description,
            check=dict(check),
            source=source,
            expectation=expectation,
            when=when or {},
            critical=critical,
        )

    def case(
        self,
        key: str,
        name: str,
        description: str,
        *,
        steps: Sequence[Record],
        source: str = "",
        when: Filters | None = None,
        hosts: Sequence[str] = (),
        tags: Sequence[str] = (),
        disabled: bool = True,
        exclusive: bool = True,
    ) -> None:
        self._add(
            "cases",
            key,
            name=name,
            description=description,
            source=source,
            steps=list(steps),
            when=when or {},
            hosts=list(hosts),
            tags=list(tags),
            disabled=disabled,
            exclusive=exclusive,
        )

    def campaign(
        self,
        key: str,
        name: str,
        description: str,
        *,
        cases: Sequence[str] = (),
        behaviors: Sequence[str] = (),
        when: Filters | None = None,
    ) -> None:
        self._add(
            "campaigns",
            key,
            name=name,
            description=description,
            cases=list(cases),
            behaviors=list(behaviors),
            when=when or {},
            policy="exhaustive",
        )

    def definition(self) -> dict[str, list[Record]]:
        """Preserve matrix order and infer shared values in first-use order."""
        result = {
            section: list(entries.values()) for section, entries in self._items.items()
        }
        result["dimensions"] = [
            {
                "key": dim,
                "name": self._names.get(dim, dim.replace("-", " ").title()),
                "values": list(domain),
            }
            for dim, domain in self._domains.items()
        ]
        return deepcopy(result)
