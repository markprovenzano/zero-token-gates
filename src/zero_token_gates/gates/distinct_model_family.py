"""Drafter/Checker pair gate that fails closed on shared providers or model families."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from zero_token_gates.context import ScanContext
from zero_token_gates.findings import Finding, error_finding
from zero_token_gates.model_family import (
    ModelFamilyPolicy,
    canonical_model_family,
    load_model_family_policy,
)

GATE_ID = "distinct_model_family"
CATEGORY = "policy"
GATE = (GATE_ID, CATEGORY)

_ROLE_KEYS: tuple[str, ...] = (
    "canonical_provider",
    "provider",
    "upstream_model",
    "model",
    "model_id",
)


def _pair_field(payload: Mapping[str, Any], role: str, keys: Sequence[str]) -> str:
    nested = payload.get(role)
    if isinstance(nested, Mapping):
        for key in keys:
            if val := str(nested.get(key) or "").strip():
                return val
    if isinstance(nested, str) and nested.strip() and "model" in keys:
        return nested.strip()
    for key in keys:
        if val := str(payload.get(f"{role}_{key}") or "").strip():
            return val
    return ""


def looks_like_pair(payload: Mapping[str, Any]) -> bool:
    """Return True when a mapping names both Drafter and Checker identities."""
    drafter = _pair_field(payload, "drafter", _ROLE_KEYS)
    checker = _pair_field(payload, "checker", _ROLE_KEYS)
    return bool(drafter and checker)


def pair_findings(
    payload: Mapping[str, Any],
    *,
    policy: ModelFamilyPolicy,
    allow_same_family: bool,
) -> list[str]:
    """Return blocking messages when a pair shares a provider or canonical family."""
    if allow_same_family or bool(payload.get("allow_same_family")):
        return []
    drafter_prov = _pair_field(payload, "drafter", ("canonical_provider", "provider")).lower()
    checker_prov = _pair_field(payload, "checker", ("canonical_provider", "provider")).lower()
    drafter_model = _pair_field(payload, "drafter", ("upstream_model", "model", "model_id"))
    checker_model = _pair_field(payload, "checker", ("upstream_model", "model", "model_id"))
    findings: list[str] = []
    if drafter_prov and checker_prov and drafter_prov == checker_prov:
        findings.append(
            f"Drafter and Checker share canonical provider {drafter_prov!r}; "
            "pair distinct providers or set allow_same_family"
        )
    drafter_fam = canonical_model_family(drafter_model or None, policy=policy)
    checker_fam = canonical_model_family(checker_model or None, policy=policy)
    if drafter_fam and checker_fam and drafter_fam == checker_fam:
        findings.append(
            f"Drafter ({drafter_model}) and Checker ({checker_model}) share canonical "
            f"model family {drafter_fam!r}; pair distinct families or set allow_same_family"
        )
    return findings


def _policy_from_config(ctx: ScanContext) -> ModelFamilyPolicy:
    extra = ctx.config.extra
    raw = extra.get("model_family_policy", extra.get("model_lineage_policy"))
    return load_model_family_policy(raw if isinstance(raw, Mapping) else None)


def _load_json(path: Path) -> Any | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None


def _iter_pair_payloads(raw: Any) -> list[Mapping[str, Any]]:
    if isinstance(raw, Mapping) and looks_like_pair(raw):
        return [raw]
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, Mapping) and looks_like_pair(item)]
    if isinstance(raw, Mapping):
        nested = raw.get("pairs")
        if isinstance(nested, list):
            return [item for item in nested if isinstance(item, Mapping) and looks_like_pair(item)]
    return []


def _configured_paths(ctx: ScanContext) -> list[Path]:
    paths: list[Path] = []
    for rel in ctx.config.pair_payload_paths:
        candidate = Path(rel)
        if not candidate.is_absolute():
            candidate = ctx.root / candidate
        paths.append(candidate)
    return paths


def _scan_payload(
    ctx: ScanContext,
    rel: str,
    payload: Mapping[str, Any],
    policy: ModelFamilyPolicy,
) -> list[Finding]:
    allow = ctx.config.allow_same_family
    return [
        error_finding(GATE, rel, message)
        for message in pair_findings(payload, policy=policy, allow_same_family=allow)
    ]


def _scan_json_file(
    ctx: ScanContext,
    path: Path,
    policy: ModelFamilyPolicy,
    *,
    required: bool,
) -> list[Finding]:
    rel = ctx.rel(path) if path.exists() else path.as_posix()
    if not path.is_file():
        if required:
            return [error_finding(GATE, rel, f"pair payload file {rel} is missing")]
        return []
    raw = _load_json(path)
    if raw is None:
        if required:
            return [error_finding(GATE, rel, "pair payload file is not valid JSON")]
        return []
    findings: list[Finding] = []
    for payload in _iter_pair_payloads(raw):
        findings.extend(_scan_payload(ctx, rel, payload, policy))
    return findings


def run(ctx: ScanContext) -> list[Finding]:
    """Validate Drafter/Checker pair JSON payloads and configured pair files."""
    policy = _policy_from_config(ctx)
    findings: list[Finding] = []
    extra_pairs = _iter_pair_payloads(ctx.config.extra)
    for payload in extra_pairs:
        findings.extend(_scan_payload(ctx, "zero-token-gates.json", payload, policy))
    seen: set[str] = set()
    for path in _configured_paths(ctx):
        findings.extend(_scan_json_file(ctx, path, policy, required=True))
        seen.add(str(path.resolve()) if path.exists() else str(path))
    for path in ctx.json_files:
        resolved = str(path.resolve())
        if resolved in seen:
            continue
        findings.extend(_scan_json_file(ctx, path, policy, required=False))
    return findings
