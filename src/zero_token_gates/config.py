"""Optional JSON config and CLI threshold overrides for the gate runner."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from zero_token_gates.cap_maps import parse_int_map

DEFAULT_MAX_FILE_LINES = 350
DEFAULT_MAX_COMPLEXITY = 10
DEFAULT_MAX_MODULES_PER_PACKAGE = 15
DEFAULT_MAX_DOC_PARAGRAPH_CHARS = 1800
CONFIG_FILENAMES: tuple[str, ...] = ("zero-token-gates.json", ".zero-token-gates.json")
RATCHET_FILENAMES: tuple[str, ...] = (
    "zero-token-gates.ratchet.json",
    ".zero-token-gates.ratchet.json",
)
_SPRAWL_KEYS: frozenset[str] = frozenset(
    {
        "max_modules_per_package",
        "max_doc_paragraph_chars",
        "package_roots",
        "doc_budget_targets",
        "grandfathered_package_module_caps",
        "enable_package_sprawl",
    }
)


@dataclass(frozen=True)
class LayerRule:
    """Forbidden import prefixes for one source subtree."""

    path: str
    forbid: tuple[str, ...]


@dataclass(frozen=True)
class GateConfig:
    """Resolved scan configuration for one repository run."""

    max_file_lines: int = DEFAULT_MAX_FILE_LINES
    max_complexity: int = DEFAULT_MAX_COMPLEXITY
    allowed_import_roots: tuple[str, ...] = ()
    forbidden_imports: tuple[str, ...] = ()
    layer_rules: tuple[LayerRule, ...] = ()
    allowed_write_roots: tuple[str, ...] = (".",)
    ratchet_baseline: str | None = None
    knob_key_suffixes: tuple[str, ...] = (
        "_seconds",
        "_ms",
        "_threshold",
        "_cap",
        "_streak",
        "_multiplier",
        "_margin",
        "_floor",
        "_ceiling",
        "_limit",
        "_budget",
        "_timeout",
        "_retry",
    )
    max_modules_per_package: int = DEFAULT_MAX_MODULES_PER_PACKAGE
    max_doc_paragraph_chars: int = DEFAULT_MAX_DOC_PARAGRAPH_CHARS
    package_roots: tuple[str, ...] = ()
    doc_budget_targets: tuple[str, ...] = ()
    grandfathered_package_module_caps: dict[str, int] = field(default_factory=dict)
    grandfathered_line_caps: dict[str, int] = field(default_factory=dict)
    allow_same_family: bool = False
    pair_payload_paths: tuple[str, ...] = ()
    cap_ceilings: dict[str, int] = field(default_factory=dict)
    sprawl_configured: bool = False
    cap_ratchet_configured: bool = False
    extra: dict[str, Any] = field(default_factory=dict)


def _as_str_tuple(raw: Any) -> tuple[str, ...]:
    if not isinstance(raw, list):
        return ()
    return tuple(str(item).strip() for item in raw if str(item).strip())


def _as_layer_rules(raw: Any) -> tuple[LayerRule, ...]:
    if not isinstance(raw, list):
        return ()
    rules: list[LayerRule] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path", "")).strip()
        forbid = _as_str_tuple(item.get("forbid"))
        if path and forbid:
            rules.append(LayerRule(path=path, forbid=forbid))
    return tuple(rules)


def _positive_int(raw: Any, fallback: int) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
        return fallback
    return raw


def _as_bool(raw: Any) -> bool:
    return raw is True


def _cap_ceilings(payload: dict[str, Any]) -> dict[str, int]:
    nested = payload.get("cap_ratchet")
    raw = payload.get("cap_ceilings")
    if isinstance(nested, dict) and isinstance(nested.get("ceilings"), dict):
        raw = nested.get("ceilings")
    return parse_int_map(raw)


def load_json_object(path: Path) -> dict[str, Any]:
    """Load a JSON object from ``path`` or raise ``ValueError``."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"unable to read JSON config {path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"JSON config {path} must be an object")
    return payload


def discover_config_path(root: Path, explicit: Path | None) -> Path | None:
    """Return an explicit config path or the first default config file under ``root``."""
    if explicit is not None:
        return explicit
    for name in CONFIG_FILENAMES:
        candidate = root / name
        if candidate.is_file():
            return candidate
    return None


def discover_ratchet_path(root: Path, configured: str | None) -> Path | None:
    """Return the ratchet baseline path from config or a default filename."""
    if configured:
        candidate = Path(configured)
        if not candidate.is_absolute():
            candidate = root / candidate
        return candidate
    for name in RATCHET_FILENAMES:
        candidate = root / name
        if candidate.is_file():
            return candidate
    return None


def config_from_mapping(payload: dict[str, Any]) -> GateConfig:
    """Build a ``GateConfig`` from a JSON object, filling defaults for omitted keys."""
    suffixes = _as_str_tuple(payload.get("knob_key_suffixes"))
    write_roots = _as_str_tuple(payload.get("allowed_write_roots"))
    baseline = payload.get("ratchet_baseline")
    pair_paths = _as_str_tuple(payload.get("pair_payload_paths"))
    return GateConfig(
        max_file_lines=_positive_int(payload.get("max_file_lines"), DEFAULT_MAX_FILE_LINES),
        max_complexity=_positive_int(payload.get("max_complexity"), DEFAULT_MAX_COMPLEXITY),
        allowed_import_roots=_as_str_tuple(payload.get("allowed_import_roots")),
        forbidden_imports=_as_str_tuple(payload.get("forbidden_imports")),
        layer_rules=_as_layer_rules(payload.get("layer_rules")),
        allowed_write_roots=write_roots or (".",),
        ratchet_baseline=str(baseline).strip() if isinstance(baseline, str) and baseline else None,
        knob_key_suffixes=suffixes or GateConfig.knob_key_suffixes,
        max_modules_per_package=_positive_int(
            payload.get("max_modules_per_package"), DEFAULT_MAX_MODULES_PER_PACKAGE
        ),
        max_doc_paragraph_chars=_positive_int(
            payload.get("max_doc_paragraph_chars"), DEFAULT_MAX_DOC_PARAGRAPH_CHARS
        ),
        package_roots=_as_str_tuple(payload.get("package_roots")),
        doc_budget_targets=_as_str_tuple(payload.get("doc_budget_targets")),
        grandfathered_package_module_caps=parse_int_map(
            payload.get("grandfathered_package_module_caps")
        ),
        grandfathered_line_caps=parse_int_map(payload.get("grandfathered_line_caps")),
        allow_same_family=_as_bool(payload.get("allow_same_family")),
        pair_payload_paths=pair_paths,
        cap_ceilings=_cap_ceilings(payload),
        sprawl_configured=any(key in payload for key in _SPRAWL_KEYS),
        cap_ratchet_configured="cap_ratchet" in payload or "cap_ceilings" in payload,
        extra=payload,
    )


def load_config(root: Path, explicit: Path | None = None) -> GateConfig:
    """Load optional repository config, returning defaults when no file is present."""
    path = discover_config_path(root, explicit)
    if path is None:
        return GateConfig()
    if not path.is_file():
        raise ValueError(f"config file not found: {path}")
    return config_from_mapping(load_json_object(path))


def apply_cli_overrides(
    config: GateConfig,
    *,
    max_file_lines: int | None = None,
    max_complexity: int | None = None,
    allow_same_family: bool = False,
) -> GateConfig:
    """Return a copy of ``config`` with positive CLI threshold overrides applied."""
    updates: dict[str, int] = {}
    if max_file_lines is not None:
        if max_file_lines <= 0:
            raise ValueError("--max-lines must be a positive integer")
        updates["max_file_lines"] = max_file_lines
    if max_complexity is not None:
        if max_complexity <= 0:
            raise ValueError("--max-complexity must be a positive integer")
        updates["max_complexity"] = max_complexity
    if not updates and not allow_same_family:
        return config
    return replace(
        config,
        max_file_lines=updates.get("max_file_lines", config.max_file_lines),
        max_complexity=updates.get("max_complexity", config.max_complexity),
        allow_same_family=config.allow_same_family or allow_same_family,
    )
