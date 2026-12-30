"""Command-line interface for offline zero-token merge gates."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from zero_token_gates.demo import run_demo
from zero_token_gates.ratchet import init_ratchet
from zero_token_gates.redact import redact_text
from zero_token_gates.registry import GATES, resolve_gates
from zero_token_gates.report import render_json, render_list_gates, render_markdown, render_text
from zero_token_gates.runner import RunOptions, run_gates


def build_parser() -> argparse.ArgumentParser:
    """Build the zero-token-gates argument parser."""
    parser = argparse.ArgumentParser(
        prog="zero-token-gates",
        description="Run deterministic offline static verification gates.",
    )
    parser.add_argument("--path", default=".", help="Repository root to scan.")
    parser.add_argument(
        "--gates",
        "--only",
        dest="gates",
        default="all",
        help="Comma-separated gate IDs, or 'all'.",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run the offline poisoned vs clean fixture showcase.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Report format written to stdout.",
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        help="Write a redacted Markdown report to this file.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit 1 when any error-severity finding is present.",
    )
    parser.add_argument(
        "--list-gates",
        action="store_true",
        help="Print gate IDs, categories, and descriptions.",
    )
    parser.add_argument("--config", type=Path, help="Optional JSON config path.")
    parser.add_argument("--max-lines", type=int, help="Override the module line cap.")
    parser.add_argument("--max-complexity", type=int, help="Override the McCabe cap.")
    parser.add_argument(
        "--allow-same-family",
        action="store_true",
        help="Allow Drafter and Checker pairs that share a provider or model family.",
    )
    parser.add_argument(
        "--init-ratchet",
        action="store_true",
        help="Write a sorted ratchet baseline of current Python cap names and JSON knob keys.",
    )
    parser.add_argument(
        "--ratchet-out",
        type=Path,
        help="Output path for --init-ratchet. Default: <path>/zero-token-gates.ratchet.json.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing ratchet baseline when used with --init-ratchet.",
    )
    return parser


def _render(report: dict[str, object], fmt: str) -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "markdown":
        return render_markdown(report)
    return render_text(report)


def _exit_code(report: dict[str, object], *, strict: bool, demo: bool) -> int:
    if demo:
        return 0 if report.get("ok") else 1
    if strict:
        return 0 if report.get("ok") else 1
    return 0


def _run_init_ratchet(args: argparse.Namespace) -> int:
    summary = init_ratchet(
        args.path,
        output=args.ratchet_out,
        force=args.force,
        config_path=args.config,
    )
    sys.stdout.write(redact_text(summary))
    return 0


def _run_scan(args: argparse.Namespace) -> dict[str, object]:
    if args.demo:
        return run_demo()
    resolve_gates(args.gates)
    return run_gates(
        args.path,
        RunOptions(
            gates=args.gates,
            config_path=args.config,
            max_file_lines=args.max_lines,
            max_complexity=args.max_complexity,
            allow_same_family=args.allow_same_family,
        ),
    )


def _normalize_argv(argv: list[str] | None) -> list[str] | None:
    if argv is None:
        return None
    if argv and argv[0] == "check":
        return argv[1:]
    return argv


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint used by ``python -m zero_token_gates`` and the console script."""
    parser = build_parser()
    raw_argv = sys.argv[1:] if argv is None else argv
    args = parser.parse_args(_normalize_argv(raw_argv))
    try:
        if args.list_gates:
            rows = [(gate.gate_id, gate.category, gate.description) for gate in GATES]
            sys.stdout.write(render_list_gates(rows))
            return 0
        if args.init_ratchet:
            return _run_init_ratchet(args)
        report = _run_scan(args)
        rendered = redact_text(_render(report, args.format))
        if args.markdown_out is not None:
            args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
            args.markdown_out.write_text(render_markdown(report), encoding="utf-8")
        sys.stdout.write(rendered)
        return _exit_code(report, strict=args.strict, demo=args.demo)
    except (OSError, ValueError) as exc:
        sys.stderr.write(redact_text(f"{exc}\n"))
        return 2
