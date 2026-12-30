"""Module size, McCabe complexity, and dangerous-sink checks."""

from __future__ import annotations

import ast

from zero_token_gates.context import ScanContext
from zero_token_gates.findings import Finding, error_finding
from zero_token_gates.redact import redact_snippet
from zero_token_gates.walk import count_source_lines

GATE_ID = "complexity_and_security"
CATEGORY = "quality"
GATE = (GATE_ID, CATEGORY)

UNSAFE_CALL_NAMES: frozenset[str] = frozenset({"eval", "exec"})
UNSAFE_ATTR_CALLS: frozenset[tuple[str, str]] = frozenset(
    {
        ("pickle", "load"),
        ("pickle", "loads"),
        ("marshal", "loads"),
        ("os", "system"),
        ("os", "popen"),
        ("yaml", "unsafe_load"),
    }
)
SAFE_YAML_LOADERS: frozenset[str] = frozenset({"SafeLoader", "CSafeLoader"})


def function_complexity(node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    """Compute McCabe cyclomatic complexity for one function AST node."""
    complexity = 1
    branch_types = (
        ast.If,
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.ExceptHandler,
        ast.IfExp,
        ast.match_case,
    )
    for child in ast.walk(node):
        if isinstance(child, branch_types):
            complexity += 1
        elif isinstance(child, ast.comprehension):
            complexity += 1 + len(child.ifs)
    return complexity


def _loader_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


_YAML_LOAD_ARG_COUNT = 2


def _yaml_load_is_safe(node: ast.Call) -> bool:
    for kw in node.keywords:
        if kw.arg == "Loader" and _loader_name(kw.value) in SAFE_YAML_LOADERS:
            return True
    positional = len(node.args) >= _YAML_LOAD_ARG_COUNT
    return positional and _loader_name(node.args[1]) in SAFE_YAML_LOADERS


def _shell_true(node: ast.Call) -> bool:
    for kw in node.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def unsafe_call_label(node: ast.Call) -> str | None:
    """Return an issue label when a call uses a dangerous sink."""
    if isinstance(node.func, ast.Name) and node.func.id in UNSAFE_CALL_NAMES:
        return f"unsafe call {node.func.id}()"
    if _shell_true(node):
        return "unsafe call with shell=True"
    if not isinstance(node.func, ast.Attribute) or not isinstance(node.func.value, ast.Name):
        return None
    pair = (node.func.value.id, node.func.attr)
    if pair in UNSAFE_ATTR_CALLS:
        return f"unsafe call {pair[0]}.{pair[1]}()"
    if pair == ("yaml", "load") and not _yaml_load_is_safe(node):
        return "unsafe yaml.load() without SafeLoader"
    return None


def _line_snippet(ctx: ScanContext, path_key: str, lineno: int) -> str:
    text = ctx.texts.get(path_key, "")
    lines = text.splitlines()
    if 1 <= lineno <= len(lines):
        return redact_snippet(lines[lineno - 1])
    return ""


def _size_findings(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    default_limit = ctx.config.max_file_lines
    grandfathered = ctx.config.grandfathered_line_caps
    for path in ctx.py_files:
        line_count = count_source_lines(path)
        rel = ctx.rel(path)
        limit = grandfathered.get(rel, default_limit)
        if line_count > limit:
            findings.append(
                error_finding(
                    GATE,
                    rel,
                    f"{line_count} lines exceeds max_file_lines {limit}",
                )
            )
    return findings


def _complexity_findings(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    limit = ctx.config.max_complexity
    for path in ctx.py_files:
        tree = ctx.parse_python(path)
        if tree is None:
            continue
        rel = ctx.rel(path)
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                score = function_complexity(node)
                if score > limit:
                    findings.append(
                        error_finding(
                            GATE,
                            rel,
                            f"{node.name} complexity={score} > {limit}",
                            line=node.lineno,
                            snippet=_line_snippet(ctx, rel, node.lineno),
                        )
                    )
    return findings


def _security_findings(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    for path in ctx.py_files:
        tree = ctx.parse_python(path)
        if tree is None:
            continue
        rel = ctx.rel(path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                issue = unsafe_call_label(node)
                if issue is not None:
                    findings.append(
                        error_finding(
                            GATE,
                            rel,
                            issue,
                            line=node.lineno,
                            snippet=_line_snippet(ctx, rel, node.lineno),
                        )
                    )
    return findings


def run(ctx: ScanContext) -> list[Finding]:
    """Run module-size, complexity, and dangerous-sink checks."""
    findings = _size_findings(ctx)
    findings.extend(_complexity_findings(ctx))
    findings.extend(_security_findings(ctx))
    return findings
