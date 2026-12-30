"""Package-sprawl and doc-budget gate tests."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from helpers import scan_repo, write_file
from zero_token_gates.cli import main


def _write_modules(root: Path, package: str, count: int) -> None:
    for idx in range(count):
        write_file(root / package / f"mod_{idx}.py", f"VALUE = {idx}\n")
    write_file(root / package / "__init__.py", '"""Package."""\n')


class PackageSprawlTests(unittest.TestCase):
    """Verify module caps, grandfathered ratchets, doc budgets, and CLI exits."""

    def test_all_gates_stay_quiet_until_sprawl_is_configured(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_modules(root, "src/wide", 16)
            report = scan_repo(root, "all")
            sprawl = [
                item
                for item in report["findings"]
                if item["gate_id"] == "package_sprawl_and_doc_budget"
            ]
            self.assertEqual(sprawl, [])

    def test_package_under_cap_passes(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_modules(root, "src/compact", 15)
            write_file(
                root / "zero-token-gates.json",
                json.dumps({"package_roots": ["src"], "max_modules_per_package": 15}),
            )
            report = scan_repo(root, "package_sprawl_and_doc_budget")
            self.assertTrue(report["ok"], msg=str(report["findings"]))

    def test_package_over_cap_fails(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_modules(root, "src/wide", 16)
            write_file(
                root / "zero-token-gates.json",
                json.dumps({"package_roots": ["src"], "max_modules_per_package": 15}),
            )
            report = scan_repo(root, "package_sprawl_and_doc_budget")
            self.assertFalse(report["ok"])
            self.assertTrue(any("src/wide" in str(item["path"]) for item in report["findings"]))

    def test_grandfathered_cap_allows_legacy_package(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_modules(root, "src/legacy_parts", 18)
            write_file(
                root / "zero-token-gates.json",
                json.dumps(
                    {
                        "package_roots": ["src"],
                        "max_modules_per_package": 15,
                        "grandfathered_package_module_caps": {"src/legacy_parts": 18},
                    }
                ),
            )
            report = scan_repo(root, "package_sprawl_and_doc_budget")
            self.assertTrue(report["ok"], msg=str(report["findings"]))
            _write_modules(root, "src/legacy_parts", 19)
            blocked = scan_repo(root, "package_sprawl_and_doc_budget")
            self.assertFalse(blocked["ok"])

    def test_doc_paragraph_budget_and_ignored_blocks(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            long_para = "word " * 400
            write_file(root / "docs" / "architecture.md", long_para + "\n")
            write_file(
                root / "HANDOFF.md",
                "```\n" + ("x" * 2000) + "\n```\n\n| col |\n| " + ("y" * 2000) + " |\n",
            )
            write_file(
                root / "zero-token-gates.json",
                json.dumps(
                    {
                        "doc_budget_targets": ["docs/architecture.md", "HANDOFF.md"],
                        "max_doc_paragraph_chars": 1800,
                    }
                ),
            )
            report = scan_repo(root, "package_sprawl_and_doc_budget")
            self.assertFalse(report["ok"])
            paths = {str(item["path"]) for item in report["findings"]}
            self.assertIn("docs/architecture.md", paths)
            self.assertNotIn("HANDOFF.md", paths)

    def test_explicit_gate_enforces_default_cap_and_headings(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_modules(root, "src/wide", 16)
            write_file(
                root / "HANDOFF.md",
                "# Title\n\n1. keep this short\n\nA short paragraph stays inside budget.\n",
            )
            report = scan_repo(root, "package_sprawl_and_doc_budget")
            self.assertFalse(report["ok"])

    def test_cli_strict_exit_codes(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_modules(root, "src/compact", 2)
            write_file(
                root / "zero-token-gates.json",
                json.dumps({"enable_package_sprawl": True, "package_roots": ["src"]}),
            )
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                clean = main(
                    ["--path", str(root), "--only", "package_sprawl_and_doc_budget", "--strict"]
                )
            self.assertEqual(clean, 0)
            _write_modules(root, "src/wide", 16)
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                blocked = main(
                    ["--path", str(root), "--only", "package_sprawl_and_doc_budget", "--strict"]
                )
            self.assertEqual(blocked, 1)
