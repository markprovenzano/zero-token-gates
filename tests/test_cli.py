"""CLI contract tests for demo, formats, listing, and strict exits."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from helpers import write_clean_repo, write_file
from zero_token_gates.cli import main


class CliTests(unittest.TestCase):
    """Verify the public CLI contract."""

    def test_list_gates_prints_ids(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--list-gates"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("policy_cap_gate", output)
        self.assertIn("complexity_and_security", output)
        self.assertIn("distinct_model_family", output)
        self.assertIn("package_sprawl_and_doc_budget", output)
        self.assertIn("cap_ratchet_integrity", output)

    def test_demo_text_showcase(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--demo"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("poisoned fixture", output)
        self.assertIn("clean fixture", output)

    def test_demo_json_and_markdown(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--demo", "--format", "json"])
        payload = json.loads(stdout.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(payload["mode"], "demo")
        self.assertTrue(payload["ok"])

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--demo", "--format", "markdown"])
        self.assertEqual(code, 0)
        self.assertIn("# zero-token-gates report", stdout.getvalue())

    def test_demo_markdown_summarizes_fixtures(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--demo", "--format", "markdown"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("Poisoned fixture:", output)
        self.assertIn("Clean fixture:", output)
        self.assertNotIn("No findings.", output)

    def test_advisory_scan_exits_zero_without_strict(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_clean_repo(root)
            write_file(root / "src" / "synth_clean" / "bad.py", "eval('1')\n")
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                advisory = main(["--path", str(root)])
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                strict = main(["--path", str(root), "--strict"])
            self.assertEqual(advisory, 0)
            self.assertEqual(strict, 1)
            self.assertIn("eval()", stdout.getvalue())

    def test_strict_clean_and_dirty(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_clean_repo(root)
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = main(["--path", str(root), "--strict"])
            self.assertEqual(code, 0)

            write_file(root / "src" / "synth_clean" / "bad.py", "eval('1')\n")
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = main(["--path", str(root), "--strict"])
            self.assertEqual(code, 1)

    def test_markdown_out_writes_file(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_clean_repo(root)
            out = root / "report.md"
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = main(["--path", str(root), "--markdown-out", str(out)])
            self.assertEqual(code, 0)
            self.assertTrue(out.is_file())
            self.assertIn("zero-token-gates report", out.read_text(encoding="utf-8"))

    def test_unknown_gate_exits_2(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            code = main(["--gates", "not_a_gate"])
        self.assertEqual(code, 2)
        self.assertIn("unknown gate", stderr.getvalue())

    def test_missing_path_exits_2(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            code = main(["--path", "definitely-missing-ztg-path"])
        self.assertEqual(code, 2)
