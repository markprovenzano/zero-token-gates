"""Cap-ratchet integrity gate for verification thresholds and grandfathered maps."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from zero_token_gates.cap_maps import inflated_map_keys, parse_int_map
from zero_token_gates.config import discover_ratchet_path, load_json_object
from zero_token_gates.context import ScanContext
from zero_token_gates.findings import Finding, error_finding

GATE_ID = "cap_ratchet_integrity"
CATEGORY = "policy"
GATE = (GATE_ID, CATEGORY)

SCALAR_CAPS: tuple[str, ...] = (
    "max_file_lines",
    "max_complexity",
    "max_modules_per_package",
    "max_doc_paragraph_chars",
)
MAP_DEFAULTS: dict[str, str] = {
    "grandfathered_line_caps": "max_file_lines",
    "grandfathered_package_module_caps": "max_modules_per_package",
}


def current_caps(ctx: ScanContext) -> dict[str, Any]:
    """Return the effective verification caps for the current scan."""
    config = ctx.config
    return {
        "max_file_lines": config.max_file_lines,
        "max_complexity": config.max_complexity,
        "max_modules_per_package": config.max_modules_per_package,
        "max_doc_paragraph_chars": config.max_doc_paragraph_chars,
        "grandfathered_line_caps": dict(sorted(config.grandfathered_line_caps.items())),
        "grandfathered_package_module_caps": dict(
            sorted(config.grandfathered_package_module_caps.items())
        ),
    }


def _load_baseline_caps(ctx: ScanContext) -> dict[str, Any]:
    path = discover_ratchet_path(ctx.root, ctx.config.ratchet_baseline)
    if path is None or not path.is_file():
        return {}
    try:
        payload = load_json_object(path)
    except ValueError:
        return {"_invalid": str(path)}
    raw = payload.get("caps")
    return dict(raw) if isinstance(raw, Mapping) else {}


def _positive_int(raw: Any) -> int | None:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
        return None
    return int(raw)


def _scalar_findings(
    current: Mapping[str, Any],
    baseline: Mapping[str, Any],
    ceilings: Mapping[str, int],
) -> list[Finding]:
    findings: list[Finding] = []
    rel = "zero-token-gates.json"
    for key in SCALAR_CAPS:
        value = _positive_int(current.get(key))
        if value is None:
            continue
        ceiling = ceilings.get(key)
        if ceiling is not None and value > ceiling:
            findings.append(
                error_finding(
                    GATE,
                    rel,
                    f"{key} {value} exceeds hard ceiling {ceiling}; keep the locked cap",
                )
            )
        base = _positive_int(baseline.get(key))
        if base is not None and value > base:
            findings.append(
                error_finding(
                    GATE,
                    rel,
                    (
                        f"{key} {value} exceeds committed baseline {base}; "
                        "keep the ratcheted verification threshold"
                    ),
                )
            )
    return findings


def _map_findings(
    current: Mapping[str, Any],
    baseline: Mapping[str, Any],
) -> list[Finding]:
    findings: list[Finding] = []
    rel = "zero-token-gates.json"
    for map_key, default_key in MAP_DEFAULTS.items():
        current_map = parse_int_map(current.get(map_key))
        baseline_map = parse_int_map(baseline.get(map_key))
        default_cap = _positive_int(current.get(default_key)) or 1
        if not current_map:
            continue
        if not baseline_map and map_key not in baseline:
            continue
        for key, value, ceiling in inflated_map_keys(
            current_map, baseline_map, default_cap=default_cap
        ):
            findings.append(
                error_finding(
                    GATE,
                    rel,
                    (
                        f"{map_key}[{key!r}] {value} exceeds non-increasing ceiling {ceiling}; "
                        "split growth into a focused package or file"
                    ),
                )
            )
    return findings


def _gate_selected_explicitly(ctx: ScanContext) -> bool:
    return (not ctx.selection_is_all) and GATE_ID in ctx.selected_gate_ids


def run(ctx: ScanContext) -> list[Finding]:
    """Fail closed when config caps loosen against a baseline or hard ceiling."""
    baseline = _load_baseline_caps(ctx)
    findings: list[Finding] = []
    if "_invalid" in baseline:
        findings.append(
            error_finding(
                GATE,
                str(baseline["_invalid"]),
                "ratchet baseline file is not valid JSON",
            )
        )
        baseline = {}
    ceilings = dict(ctx.config.cap_ceilings)
    opted_in = bool(baseline) or bool(ceilings) or ctx.config.cap_ratchet_configured
    if not opted_in and not _gate_selected_explicitly(ctx):
        return findings
    current = current_caps(ctx)
    findings.extend(_scalar_findings(current, baseline, ceilings))
    findings.extend(_map_findings(current, baseline))
    return findings
