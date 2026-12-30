"""Portable gate registry with IDs, categories, and affirmative descriptions."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from zero_token_gates.context import ScanContext
from zero_token_gates.findings import Finding
from zero_token_gates.gates import (
    anti_hardcoding,
    boundaries_and_deps,
    cap_ratchet,
    complexity_and_security,
    distinct_model_family,
    package_sprawl,
    policy_cap_gate,
    preflight,
    sandbox_boundary,
    secrets_and_pii,
)

GateFn = Callable[[ScanContext], list[Finding]]


@dataclass(frozen=True)
class GateSpec:
    """One registered gate and its public metadata."""

    gate_id: str
    category: str
    description: str
    run: GateFn


GATES: tuple[GateSpec, ...] = (
    GateSpec(
        preflight.GATE_ID,
        preflight.CATEGORY,
        "Confirms UTF-8 decoding, Python parse validity, and a conflict-marker-free tree.",
        preflight.run,
    ),
    GateSpec(
        complexity_and_security.GATE_ID,
        complexity_and_security.CATEGORY,
        "Caps module size and McCabe complexity and flags dangerous execution sinks.",
        complexity_and_security.run,
    ),
    GateSpec(
        secrets_and_pii.GATE_ID,
        secrets_and_pii.CATEGORY,
        "Finds high-signal secrets, password literals, personal paths, and PII leaks.",
        secrets_and_pii.run,
    ),
    GateSpec(
        anti_hardcoding.GATE_ID,
        anti_hardcoding.CATEGORY,
        "Flags hardcoded model-name lists, magic timeout constants, and machine paths.",
        anti_hardcoding.run,
    ),
    GateSpec(
        policy_cap_gate.GATE_ID,
        policy_cap_gate.CATEGORY,
        "Ratchets newly introduced static numeric and policy caps in Python and JSON.",
        policy_cap_gate.run,
    ),
    GateSpec(
        boundaries_and_deps.GATE_ID,
        boundaries_and_deps.CATEGORY,
        "Keeps imports inside stdlib or declared dependencies and optional layer rules.",
        boundaries_and_deps.run,
    ),
    GateSpec(
        sandbox_boundary.GATE_ID,
        sandbox_boundary.CATEGORY,
        "Flags path traversal, unguarded subprocess strings, and writes outside allowed roots.",
        sandbox_boundary.run,
    ),
    GateSpec(
        distinct_model_family.GATE_ID,
        distinct_model_family.CATEGORY,
        "Keeps Drafter and Checker pairs on distinct canonical providers and model families.",
        distinct_model_family.run,
    ),
    GateSpec(
        package_sprawl.GATE_ID,
        package_sprawl.CATEGORY,
        "Caps modules per package and Markdown paragraph length for small-model context.",
        package_sprawl.run,
    ),
    GateSpec(
        cap_ratchet.GATE_ID,
        cap_ratchet.CATEGORY,
        "Keeps verification caps and grandfathered maps at or below committed ceilings.",
        cap_ratchet.run,
    ),
)

GATE_BY_ID: dict[str, GateSpec] = {gate.gate_id: gate for gate in GATES}


def list_gate_ids() -> list[str]:
    """Return registered gate IDs in run order."""
    return [gate.gate_id for gate in GATES]


def resolve_gates(selection: str | None) -> list[GateSpec]:
    """Resolve ``all`` or a comma-separated gate list into registered specs."""
    if selection is None or selection.strip() == "" or selection.strip().lower() == "all":
        return list(GATES)
    selected: list[GateSpec] = []
    seen: set[str] = set()
    for raw in selection.split(","):
        gate_id = raw.strip()
        if not gate_id or gate_id in seen:
            continue
        spec = GATE_BY_ID.get(gate_id)
        if spec is None:
            known = ", ".join(list_gate_ids())
            raise ValueError(f"unknown gate {gate_id!r}; choose from: {known}")
        seen.add(gate_id)
        selected.append(spec)
    if not selected:
        raise ValueError(" --gates needs at least one gate ID or 'all'")
    return selected
