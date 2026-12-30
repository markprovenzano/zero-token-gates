"""Markdown paragraph budgets that ignore fenced code blocks and tables."""

from __future__ import annotations

from pathlib import Path

_MIN_NUMBERED_ITEM_LEN = 2


def _is_fence(stripped: str) -> bool:
    return stripped.startswith(("```", "~~~"))


def _is_heading_or_table(stripped: str) -> bool:
    return stripped.startswith(("#", "|", "---", "***"))


def _is_numbered_item(stripped: str) -> bool:
    return (
        len(stripped) > _MIN_NUMBERED_ITEM_LEN
        and stripped[0].isdigit()
        and ". " in stripped[:5]
    )


def is_block_boundary(stripped: str) -> bool:
    """Return True for blank lines, headings, list items, blockquotes, or table rows."""
    if not stripped or _is_heading_or_table(stripped) or stripped.startswith((">",)):
        return True
    if stripped.startswith(("- ", "* ", "+ ")):
        return True
    return _is_numbered_item(stripped)


def _flush_paragraph(
    rel: str,
    start_line: int,
    parts: list[str],
    max_chars: int,
    findings: list[tuple[int, str]],
) -> None:
    if not parts:
        return
    combined = " ".join(parts)
    if len(combined) > max_chars:
        findings.append(
            (
                start_line,
                (
                    f"{rel}:{start_line}: paragraph length {len(combined)} chars exceeds "
                    f"max_doc_paragraph_chars {max_chars}; split into concise bullets "
                    "or a reference doc"
                ),
            )
        )
    parts.clear()


def _keep_boundary_text(stripped: str) -> bool:
    return bool(stripped) and not _is_heading_or_table(stripped)


def check_doc_file_budget(path: Path, rel: str, max_chars: int) -> list[tuple[int, str]]:
    """Return paragraph and line budget findings for one Markdown file."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        return [(1, f"{rel}: unable to read ({exc})")]
    findings: list[tuple[int, str]] = []
    in_fence = False
    para_parts: list[str] = []
    para_start = 1
    for lineno, raw_line in enumerate(lines, 1):
        stripped = raw_line.strip()
        if _is_fence(stripped):
            _flush_paragraph(rel, para_start, para_parts, max_chars, findings)
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if stripped.startswith("|"):
            _flush_paragraph(rel, para_start, para_parts, max_chars, findings)
            continue
        if len(raw_line) > max_chars:
            findings.append(
                (
                    lineno,
                    (
                        f"{rel}:{lineno}: line length {len(raw_line)} chars exceeds "
                        f"max_doc_paragraph_chars {max_chars}; split into concise bullets"
                    ),
                )
            )
            para_parts.clear()
            continue
        if is_block_boundary(stripped):
            _flush_paragraph(rel, para_start, para_parts, max_chars, findings)
            if _keep_boundary_text(stripped):
                para_start = lineno
                para_parts.append(stripped)
            continue
        if not para_parts:
            para_start = lineno
        para_parts.append(stripped)
    _flush_paragraph(rel, para_start, para_parts, max_chars, findings)
    return findings
