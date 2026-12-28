"""Static-Knob Ratchet Gate for Python policy caps and JSON config knobs."""

from __future__ import annotations

import ast
import json
from collections.abc import Mapping
from typing import Any

from zero_token_gates.config import discover_ratchet_path, load_json_object
from zero_token_gates.context import ScanContext
from zero_token_gates.findings import Finding, error_finding
from zero_token_gates.ratchet import (
    assignment_names,
    collect_json_knobs,
    has_safety_marker,
    is_numeric_literal,
    is_policy_cap_name,
    is_static_policy_string,
    ratchet_skip_names,
)
from zero_token_gates.redact import redact_snippet

GATE_ID = "policy_cap_gate"
CATEGORY = "policy"
GATE = (GATE_ID, CATEGORY)


def _snippet(ctx: ScanContext, rel: str, lineno: int) -> str:
    text = ctx.texts.get(rel, "")
    lines = text.splitlines()
    if 1 <= lineno <= len(lines):
        return redact_snippet(lines[lineno - 1])
    return ""


def _load_baseline(ctx: ScanContext) -> dict[str, Any]:
    path = discover_ratchet_path(ctx.root, ctx.config.ratchet_baseline)
    if path is None or not path.is_file():
        return {}
    try:
        return load_json_object(path)
    except ValueError:
        return {"_invalid": str(path)}


def _python_allowlist(baseline: Mapping[str, Any]) -> set[str]:
    raw = baseline.get("python_names", baseline.get("grandfathered_python", []))
    if not isinstance(raw, list):
        return set()
    return {str(item).strip() for item in raw if str(item).strip()}


def _json_allowlist(baseline: Mapping[str, Any], rel: str) -> set[str] | None:
    raw = baseline.get("json_keys", baseline.get("grandfathered_keys", {}))
    if not isinstance(raw, Mapping):
        return None
    if rel not in raw and "*" not in raw:
        return set() if raw else None
    keys = raw.get(rel, raw.get("*", []))
    if not isinstance(keys, list):
        return set()
    return {str(item).strip() for item in keys if str(item).strip()}


def _scan_python(ctx: ScanContext, allowed: set[str], ratchet_on: bool) -> list[Finding]:
    findings: list[Finding] = []
    for path in ctx.py_files:
        tree = ctx.parse_python(path)
        text = ctx.read_text(path)
        if tree is None or text is None or not isinstance(tree, ast.Module):
            continue
        rel = ctx.rel(path)
        lines = text.splitlines()
        for stmt in tree.body:
            names, value = assignment_names(stmt)
            if not names or not (is_numeric_literal(value) or is_static_policy_string(value)):
                continue
            if has_safety_marker(lines, stmt.lineno):
                continue
            for name in names:
                if not is_policy_cap_name(name):
                    continue
                if ratchet_on and name in allowed:
                    continue
                findings.append(
                    error_finding(
                        GATE,
                        rel,
                        f"static policy literal {name!r} is not ratcheted",
                        line=stmt.lineno,
                        snippet=_snippet(ctx, rel, stmt.lineno),
                    )
                )
    return findings


def _scan_json(ctx: ScanContext, baseline: Mapping[str, Any], ratchet_on: bool) -> list[Finding]:
    findings: list[Finding] = []
    suffixes = ctx.config.knob_key_suffixes
    skip_names = ratchet_skip_names(ctx.config.ratchet_baseline)
    for path in ctx.json_files:
        if path.name in skip_names:
            continue
        rel = ctx.rel(path)
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            findings.append(error_finding(GATE, rel, f"unable to parse JSON ({exc})"))
            continue
        allowed = _json_allowlist(baseline, rel) if ratchet_on else None
        for key in sorted(collect_json_knobs(payload, suffixes)):
            if allowed is not None and key in allowed:
                continue
            findings.append(
                error_finding(
                    GATE,
                    rel,
                    f"unapproved static catalog knob {key!r}",
                )
            )
    return findings


def run(ctx: ScanContext) -> list[Finding]:
    """Enforce the static-knob ratchet against Python caps and JSON config knobs."""
    baseline = _load_baseline(ctx)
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
    ratchet_on = bool(baseline)
    allowed = _python_allowlist(baseline)
    findings.extend(_scan_python(ctx, allowed, ratchet_on))
    findings.extend(_scan_json(ctx, baseline, ratchet_on))
    return findings
