"""Offline tests for --init-ratchet baseline generation and overwrite protection."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from helpers import write_file
from zero_token_gates.cli import main


def _run(argv: list[str]) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


def _write_legacy_repo(root: Path) -> None:
    write_file(root / "caps.py", "ZETA_LIMIT = 9\nALPHA_CAP = 4\n")
    write_file(root / "more.py", "ALPHA_CAP = 4\ncloud_share: str = 'local_first'\n")
    write_file(
        root / "config" / "app.json",
        json.dumps({"timeout_seconds": 12, "retry_limit": 3, "label": "ok"}),
    )
    write_file(root / "nested" / "knobs.json", json.dumps({"batch_cap": 8}))


class InitRatchetTests(unittest.TestCase):
    """Verify baseline generation, overwrite protection, and the freeze workflow."""

    def test_init_ratchet_writes_sorted_names_and_keys(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_legacy_repo(root)
            code, output, _stderr = _run(["--path", str(root), "--init-ratchet"])
            baseline_path = root / "zero-token-gates.ratchet.json"
            payload = json.loads(baseline_path.read_text(encoding="utf-8"))
            self.assertEqual(code, 0)
            self.assertTrue(baseline_path.is_file())
            self.assertEqual(payload["python_names"], ["ALPHA_CAP", "ZETA_LIMIT"])
            self.assertEqual(
                payload["json_keys"],
                {
                    "config/app.json": ["retry_limit", "timeout_seconds"],
                    "nested/knobs.json": ["batch_cap"],
                },
            )
            raw = baseline_path.read_text(encoding="utf-8")
            self.assertNotIn("12", raw)
            self.assertNotIn("local_first", raw)
            self.assertIn("Wrote ratchet baseline:", output)
            self.assertIn("Frozen Python names: 2", output)
            self.assertIn("Frozen JSON keys: 3", output)
            self.assertIn("caps", payload)
            self.assertEqual(payload["caps"]["max_file_lines"], 350)

    def test_ratchet_out_writes_custom_path(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_legacy_repo(root)
            out = root / "baselines" / "custom.ratchet.json"
            code, output, _stderr = _run(
                ["--path", str(root), "--init-ratchet", "--ratchet-out", str(out)]
            )
            self.assertEqual(code, 0)
            self.assertTrue(out.is_file())
            self.assertFalse((root / "zero-token-gates.ratchet.json").exists())
            self.assertIn(str(out), output)

    def test_overwrite_requires_force(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_legacy_repo(root)
            first, _output, _stderr = _run(["--path", str(root), "--init-ratchet"])
            self.assertEqual(first, 0)
            blocked, _blocked_out, blocked_err = _run(["--path", str(root), "--init-ratchet"])
            self.assertEqual(blocked, 2)
            self.assertIn("already exists", blocked_err)
            self.assertIn("--force", blocked_err)
            forced, _forced_out, _forced_err = _run(
                ["--path", str(root), "--init-ratchet", "--force"]
            )
            self.assertEqual(forced, 0)

    def test_legacy_freeze_then_new_cap_fails_strict(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_legacy_repo(root)
            init_code, _output, _stderr = _run(["--path", str(root), "--init-ratchet"])
            self.assertEqual(init_code, 0)
            frozen, _frozen_out, _frozen_err = _run(
                ["--path", str(root), "--gates", "policy_cap_gate", "--strict"]
            )
            self.assertEqual(frozen, 0)
            write_file(root / "extra.py", "NEW_RETRY_LIMIT = 3\n")
            blocked, blocked_out, _blocked_err = _run(
                ["--path", str(root), "--gates", "policy_cap_gate", "--strict"]
            )
            self.assertEqual(blocked, 1)
            self.assertIn("NEW_RETRY_LIMIT", blocked_out)

    def test_init_ratchet_missing_path_exits_2(self) -> None:
        code, _output, stderr = _run(
            ["--path", "definitely-missing-ztg-ratchet", "--init-ratchet"]
        )
        self.assertEqual(code, 2)
        self.assertIn("path does not exist", stderr)
