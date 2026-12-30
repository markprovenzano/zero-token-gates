"""Scan context assembled once and passed to every gate."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from zero_token_gates.config import GateConfig
from zero_token_gates.walk import iter_files, json_files, python_files, relative_posix


@dataclass
class ScanContext:
    """Files, parsed trees, and config for one repository scan."""

    root: Path
    config: GateConfig
    files: list[Path] = field(default_factory=list)
    py_files: list[Path] = field(default_factory=list)
    json_files: list[Path] = field(default_factory=list)
    trees: dict[str, ast.AST] = field(default_factory=dict)
    texts: dict[str, str] = field(default_factory=dict)
    selected_gate_ids: tuple[str, ...] = ()
    selection_is_all: bool = True

    def rel(self, path: Path) -> str:
        """Return the POSIX path of ``path`` relative to the scan root."""
        return relative_posix(path, self.root)

    def read_text(self, path: Path) -> str | None:
        """Return cached UTF-8 text for ``path``, or None when decoding fails."""
        key = self.rel(path)
        if key in self.texts:
            return self.texts[key]
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return None
        self.texts[key] = text
        return text

    def parse_python(self, path: Path) -> ast.AST | None:
        """Return a cached AST for ``path``, or None when parsing fails."""
        key = self.rel(path)
        if key in self.trees:
            return self.trees[key]
        text = self.read_text(path)
        if text is None:
            return None
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return None
        self.trees[key] = tree
        return tree


def build_context(
    root: Path,
    config: GateConfig,
    *,
    selected_gate_ids: tuple[str, ...] = (),
    selection_is_all: bool = True,
) -> ScanContext:
    """Collect repository files and return a scan context."""
    resolved = root.resolve()
    files = iter_files(resolved)
    return ScanContext(
        root=resolved,
        config=config,
        files=files,
        py_files=python_files(files),
        json_files=json_files(files),
        selected_gate_ids=selected_gate_ids,
        selection_is_all=selection_is_all,
    )
