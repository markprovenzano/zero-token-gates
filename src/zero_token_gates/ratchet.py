"""Collect and serialize Static-Knob Ratchet baselines without capturing values."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

from zero_token_gates.config import RATCHET_FILENAMES, load_config
from zero_token_gates.context import ScanContext, build_context

DEFAULT_RATCHET_FILENAME = "zero-token-gates.ratchet.json"

POLICY_CAP_NAME_RE = re.compile(
    r"(?:_CAP|_CEILING|_CONCURRENCY|_COOLDOWN_SECONDS|_TIMEOUT_SECONDS|_RPM|_RPD"
    r"|_SPLIT|_RATIO|_SHARE|_THRESHOLD|_LIMIT|_BUDGET_SECONDS|_PRIORITY)$"
    r"|(?:_RPM_|_RPD_)"
)
STATIC_RATIO_SPLIT_RE = re.compile(r"^\d+/\d+(?:/\d+)*$")
STATIC_PREFERENCE_LITERALS: frozenset[str] = frozenset(
    {"cloud_first", "local_first", "prefer_cloud", "prefer_local"}
)
SAFETY_INVARIANT_MARKER = "safety-invariant:"


def is_numeric_literal(node: ast.AST | None) -> bool:
    """Return True when ``node`` is a numeric AST literal."""
    if isinstance(node, ast.Constant):
        return isinstance(node.value, int | float) and not isinstance(node.value, bool)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.UAdd | ast.USub):
        return is_numeric_literal(node.operand)
    return False


def is_static_policy_string(node: ast.AST | None) -> bool:
    """Return True when ``node`` is a static ratio or preference literal."""
    if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
        return False
    text = node.value.strip().lower()
    return bool(STATIC_RATIO_SPLIT_RE.fullmatch(text) or text in STATIC_PREFERENCE_LITERALS)


def assignment_names(stmt: ast.stmt) -> tuple[list[str], ast.AST | None]:
    """Return assigned names and the value node for a module-level assignment."""
    if isinstance(stmt, ast.Assign):
        names = [tgt.id for tgt in stmt.targets if isinstance(tgt, ast.Name)]
        return names, stmt.value
    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
        return [stmt.target.id], stmt.value
    return [], None


def has_safety_marker(lines: list[str], lineno: int) -> bool:
    """Return True when a safety-invariant comment sits on or above ``lineno``."""
    idx = lineno - 1
    if 0 <= idx < len(lines) and SAFETY_INVARIANT_MARKER in lines[idx].lower():
        return True
    return bool(0 <= idx - 1 < len(lines) and SAFETY_INVARIANT_MARKER in lines[idx - 1].lower())


def is_policy_cap_name(name: str) -> bool:
    """Return True when ``name`` is an UPPER_CASE static policy cap identifier."""
    return bool(name.isupper() and POLICY_CAP_NAME_RE.search(name))


def is_numeric_json_value(value: Any) -> bool:
    """Return True when a JSON value is a number or a list of numbers."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int | float):
        return True
    return bool(
        isinstance(value, list)
        and value
        and all(isinstance(item, int | float) and not isinstance(item, bool) for item in value)
    )


def collect_json_knobs(payload: Any, suffixes: tuple[str, ...]) -> set[str]:
    """Collect JSON keys whose names match knob suffixes and whose values are numeric."""
    found: set[str] = set()
    if isinstance(payload, dict):
        for key, value in payload.items():
            key_str = str(key)
            if is_numeric_json_value(value) and any(
                key_str.lower().endswith(sfx) for sfx in suffixes
            ):
                found.add(key_str)
            found.update(collect_json_knobs(value, suffixes))
    elif isinstance(payload, list):
        for item in payload:
            found.update(collect_json_knobs(item, suffixes))
    return found


def ratchet_skip_names(configured: str | None, extra: Path | None = None) -> set[str]:
    """Return JSON filenames that should not be treated as catalog knobs."""
    names = {Path(name).name for name in (configured or "", *RATCHET_FILENAMES) if name}
    if extra is not None:
        names.add(extra.name)
    return names


def _module_cap_names(ctx: ScanContext, path: Path) -> set[str]:
    tree = ctx.parse_python(path)
    if tree is None or not isinstance(tree, ast.Module):
        return set()
    names: set[str] = set()
    for stmt in tree.body:
        assigned, value = assignment_names(stmt)
        if not assigned or not (is_numeric_literal(value) or is_static_policy_string(value)):
            continue
        for name in assigned:
            if is_policy_cap_name(name):
                names.add(name)
    return names


def collect_python_names(ctx: ScanContext) -> list[str]:
    """Return sorted unique Python static policy cap names currently in the tree."""
    names: set[str] = set()
    for path in ctx.py_files:
        names.update(_module_cap_names(ctx, path))
    return sorted(names)


def _load_json_payload(path: Path) -> Any | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None


def collect_json_keys(ctx: ScanContext, extra_skip: Path | None = None) -> dict[str, list[str]]:
    """Return sorted JSON knob keys keyed by POSIX path relative to the scan root."""
    skip_names = ratchet_skip_names(ctx.config.ratchet_baseline, extra_skip)
    collected: dict[str, list[str]] = {}
    suffixes = ctx.config.knob_key_suffixes
    for path in ctx.json_files:
        if path.name in skip_names:
            continue
        payload = _load_json_payload(path)
        if payload is None:
            continue
        keys = sorted(collect_json_knobs(payload, suffixes))
        if keys:
            collected[ctx.rel(path)] = keys
    return {rel: collected[rel] for rel in sorted(collected)}


def collect_caps(ctx: ScanContext) -> dict[str, Any]:
    """Return the current verification caps for a committed ratchet snapshot."""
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


def build_baseline(ctx: ScanContext, extra_skip: Path | None = None) -> dict[str, Any]:
    """Build a deterministic ratchet baseline from the current scan context."""
    return {
        "python_names": collect_python_names(ctx),
        "json_keys": collect_json_keys(ctx, extra_skip),
        "caps": collect_caps(ctx),
    }


def serialize_baseline(payload: dict[str, Any]) -> str:
    """Serialize a ratchet baseline as deterministic, sorted JSON."""
    raw_names = payload.get("python_names", [])
    raw_keys = payload.get("json_keys", {})
    names = sorted({str(item) for item in raw_names}) if isinstance(raw_names, list) else []
    ordered_keys: dict[str, list[str]] = {}
    if isinstance(raw_keys, dict):
        for rel in sorted(raw_keys):
            items = raw_keys[rel]
            if isinstance(items, list):
                ordered_keys[str(rel)] = sorted({str(item) for item in items})
    ordered: dict[str, Any] = {"python_names": names, "json_keys": ordered_keys}
    caps = payload.get("caps")
    if isinstance(caps, dict) and caps:
        ordered["caps"] = _serialize_caps(caps)
    return json.dumps(ordered, indent=2) + "\n"


def _serialize_caps(raw: dict[str, Any]) -> dict[str, Any]:
    ordered: dict[str, Any] = {}
    for key in (
        "max_file_lines",
        "max_complexity",
        "max_modules_per_package",
        "max_doc_paragraph_chars",
    ):
        value = raw.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            ordered[key] = value
    for map_key in ("grandfathered_line_caps", "grandfathered_package_module_caps"):
        parsed = raw.get(map_key)
        if isinstance(parsed, dict):
            ordered[map_key] = {
                str(name): int(cap)
                for name, cap in sorted(parsed.items())
                if isinstance(cap, int) and not isinstance(cap, bool) and cap > 0
            }
    return ordered


def json_key_count(payload: dict[str, Any]) -> int:
    """Count frozen JSON knob keys across every file in the baseline."""
    raw = payload.get("json_keys", {})
    if not isinstance(raw, dict):
        return 0
    total = 0
    for keys in raw.values():
        if isinstance(keys, list):
            total += len(keys)
    return total


def resolve_output_path(root: Path, output: Path | None) -> Path:
    """Return the ratchet baseline output path for ``--init-ratchet``."""
    if output is None:
        return root / DEFAULT_RATCHET_FILENAME
    return output


def write_baseline_file(path: Path, payload: dict[str, Any], *, force: bool) -> None:
    """Write ``payload`` to ``path``, refusing overwrite unless ``force`` is set."""
    if path.exists() and not force:
        raise ValueError(f"ratchet baseline already exists: {path}; pass --force to overwrite")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(serialize_baseline(payload), encoding="utf-8")


def _require_scan_root(root: Path) -> Path:
    if not root.exists():
        raise ValueError(f"path does not exist: {root}")
    if not root.is_dir():
        raise ValueError(f"path is not a directory: {root}")
    return root


def init_ratchet(
    path: Path | str,
    *,
    output: Path | None = None,
    force: bool = False,
    config_path: Path | None = None,
) -> str:
    """Scan ``path`` and write a ratchet baseline, returning a short summary."""
    root = _require_scan_root(Path(path))
    config = load_config(root, config_path)
    ctx = build_context(root, config)
    out = resolve_output_path(root, output)
    payload = build_baseline(ctx, extra_skip=out)
    write_baseline_file(out, payload, force=force)
    return (
        f"Wrote ratchet baseline: {out}\n"
        f"Frozen Python names: {len(payload['python_names'])}\n"
        f"Frozen JSON keys: {json_key_count(payload)}\n"
        f"Frozen cap keys: {len(payload.get('caps', {}))}\n"
    )
