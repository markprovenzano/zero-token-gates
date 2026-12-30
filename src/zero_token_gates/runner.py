"""Run registered gates against a repository path."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from zero_token_gates.config import GateConfig, apply_cli_overrides, load_config
from zero_token_gates.context import build_context
from zero_token_gates.findings import Finding
from zero_token_gates.registry import resolve_gates
from zero_token_gates.report import build_report


@dataclass(frozen=True)
class RunOptions:
    """Optional runner overrides for gates, config, and thresholds."""

    gates: str | None = "all"
    config_path: Path | None = None
    max_file_lines: int | None = None
    max_complexity: int | None = None
    allow_same_family: bool = False
    config: GateConfig | None = None


def run_gates(path: Path | str = ".", options: RunOptions | None = None) -> dict[str, Any]:
    """Run the selected gates and return a report dictionary."""
    root = Path(path)
    if not root.exists():
        raise ValueError(f"path does not exist: {root}")
    if not root.is_dir():
        raise ValueError(f"path is not a directory: {root}")
    opts = options or RunOptions()
    resolved = opts.config if opts.config is not None else load_config(root, opts.config_path)
    resolved = apply_cli_overrides(
        resolved,
        max_file_lines=opts.max_file_lines,
        max_complexity=opts.max_complexity,
        allow_same_family=opts.allow_same_family,
    )
    selected = resolve_gates(opts.gates)
    selection = (opts.gates or "all").strip().lower()
    ctx = build_context(
        root,
        resolved,
        selected_gate_ids=tuple(spec.gate_id for spec in selected),
        selection_is_all=selection in {"", "all"},
    )
    findings: list[Finding] = []
    for spec in selected:
        findings.extend(spec.run(ctx))
    return build_report(
        path=str(root),
        gates=[spec.gate_id for spec in selected],
        findings=findings,
        mode="scan",
    )
