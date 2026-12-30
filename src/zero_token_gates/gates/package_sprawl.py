"""Package module-count caps and Markdown paragraph budgets for small-model context."""

from __future__ import annotations

from pathlib import Path

from zero_token_gates.config import (
    DEFAULT_MAX_DOC_PARAGRAPH_CHARS,
    DEFAULT_MAX_MODULES_PER_PACKAGE,
)
from zero_token_gates.context import ScanContext
from zero_token_gates.doc_budget import check_doc_file_budget
from zero_token_gates.findings import Finding, error_finding

GATE_ID = "package_sprawl_and_doc_budget"
CATEGORY = "quality"
GATE = (GATE_ID, CATEGORY)


def _gate_selected_explicitly(ctx: ScanContext) -> bool:
    return (not ctx.selection_is_all) and GATE_ID in ctx.selected_gate_ids


def sprawl_enabled(ctx: ScanContext) -> bool:
    """Return True when sprawl checks are opted in by config or explicit gate selection."""
    return ctx.config.sprawl_configured or _gate_selected_explicitly(ctx)


def default_package_roots(root: Path, configured: tuple[str, ...]) -> tuple[str, ...]:
    """Return configured package roots, or ``src`` when that directory exists."""
    if configured:
        return configured
    if (root / "src").is_dir():
        return ("src",)
    return (".",)


def count_package_modules(ctx: ScanContext, package_roots: tuple[str, ...]) -> dict[str, int]:
    """Return ``{relative_package_dir: non-init Python module count}``."""
    counts: dict[str, int] = {}
    prefixes = tuple(root.replace("\\", "/").strip("/") for root in package_roots)
    for path in ctx.py_files:
        if path.name == "__init__.py":
            continue
        rel = ctx.rel(path)
        parent = Path(rel).parent.as_posix()
        if parent == ".":
            parent = ""
        scoped = prefixes not in ((".",), ("",))
        in_root = any(parent == prefix or parent.startswith(prefix + "/") for prefix in prefixes)
        if scoped and not in_root:
            continue
        key = parent or "."
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


def _sprawl_findings(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    max_modules = ctx.config.max_modules_per_package or DEFAULT_MAX_MODULES_PER_PACKAGE
    roots = default_package_roots(ctx.root, ctx.config.package_roots)
    grandfathered = ctx.config.grandfathered_package_module_caps
    for pkg_rel, count in count_package_modules(ctx, roots).items():
        allowed = grandfathered.get(pkg_rel, max_modules)
        if count > allowed:
            label = "grandfathered ratchet ceiling" if pkg_rel in grandfathered else "cap"
            findings.append(
                error_finding(
                    GATE,
                    pkg_rel,
                    (
                        f"{pkg_rel}: {count} modules exceeds {label} {allowed}; "
                        "split new helpers into a focused subpackage"
                    ),
                )
            )
    return findings


def _doc_targets(ctx: ScanContext) -> tuple[str, ...]:
    if ctx.config.doc_budget_targets:
        return ctx.config.doc_budget_targets
    if _gate_selected_explicitly(ctx):
        candidates = ("docs/architecture.md", "HANDOFF.md", "ARCHITECTURE.md")
        return tuple(rel for rel in candidates if (ctx.root / rel).is_file())
    return ()


def _doc_findings(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    max_chars = ctx.config.max_doc_paragraph_chars or DEFAULT_MAX_DOC_PARAGRAPH_CHARS
    for rel in _doc_targets(ctx):
        path = ctx.root / rel
        if not path.is_file():
            findings.append(error_finding(GATE, rel, f"{rel}: doc budget target is missing"))
            continue
        for line, message in check_doc_file_budget(path, rel, max_chars):
            findings.append(error_finding(GATE, rel, message, line=line))
    return findings


def run(ctx: ScanContext) -> list[Finding]:
    """Enforce package module caps and configured Markdown paragraph budgets."""
    if not sprawl_enabled(ctx):
        return []
    findings = _sprawl_findings(ctx)
    findings.extend(_doc_findings(ctx))
    return findings
