"""Parse and compare non-increasing integer cap maps."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


def parse_int_map(raw: Any) -> dict[str, int]:
    """Return a POSIX-keyed map of positive integer caps."""
    if not isinstance(raw, Mapping):
        return {}
    parsed: dict[str, int] = {}
    for key, value in raw.items():
        clean = str(key).strip().replace("\\", "/")
        if not clean or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            continue
        parsed[clean] = int(value)
    return parsed


def inflated_map_keys(
    current: Mapping[str, int],
    baseline: Mapping[str, int],
    *,
    default_cap: int,
) -> list[tuple[str, int, int]]:
    """Return keys whose caps rose above the baseline or a new key above ``default_cap``."""
    inflated: list[tuple[str, int, int]] = []
    for key, value in sorted(current.items()):
        ceiling = baseline.get(key, default_cap)
        if value > ceiling:
            inflated.append((key, value, ceiling))
    return inflated
