"""Cap-ratchet integrity gate tests."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from helpers import scan_repo, write_file
from zero_token_gates.cli import main


class CapRatchetTests(unittest.TestCase):
    """Verify ceiling policy, committed baselines, and grandfathered map ratchets."""

    def test_all_gates_stay_quiet_without_baseline_or_ceilings(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "zero-token-gates.json", json.dumps({"max_file_lines": 800}))
            report = scan_repo(root, "all")
            ratchet = [
                item for item in report["findings"] if item["gate_id"] == "cap_ratchet_integrity"
            ]
            self.assertEqual(ratchet, [])

    def test_hard_ceiling_blocks_loosened_max_file_lines(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root / "zero-token-gates.json",
                json.dumps(
                    {
                        "max_file_lines": 400,
                        "cap_ratchet": {"ceilings": {"max_file_lines": 350}},
                    }
                ),
            )
            report = scan_repo(root, "cap_ratchet_integrity")
            self.assertFalse(report["ok"])
            self.assertTrue(
                any("max_file_lines" in str(item["message"]) for item in report["findings"])
            )

    def test_ceiling_allows_caps_at_or_below_limit(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root / "zero-token-gates.json",
                json.dumps(
                    {
                        "max_file_lines": 350,
                        "max_modules_per_package": 15,
                        "cap_ceilings": {"max_file_lines": 350, "max_modules_per_package": 15},
                    }
                ),
            )
            report = scan_repo(root, "cap_ratchet_integrity")
            self.assertTrue(report["ok"], msg=str(report["findings"]))

    def test_init_ratchet_then_loosened_module_cap_fails(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root / "zero-token-gates.json",
                json.dumps({"max_modules_per_package": 15, "enable_package_sprawl": True}),
            )
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                init_code = main(["--path", str(root), "--init-ratchet"])
            self.assertEqual(init_code, 0)
            raw = (root / "zero-token-gates.ratchet.json").read_text(encoding="utf-8")
            baseline = json.loads(raw)
            self.assertEqual(baseline["caps"]["max_modules_per_package"], 15)
            frozen = scan_repo(root, "cap_ratchet_integrity")
            self.assertTrue(frozen["ok"], msg=str(frozen["findings"]))
            write_file(
                root / "zero-token-gates.json",
                json.dumps({"max_modules_per_package": 20, "enable_package_sprawl": True}),
            )
            blocked = scan_repo(root, "cap_ratchet_integrity")
            self.assertFalse(blocked["ok"])

    def test_grandfathered_map_cannot_inflate(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root / "zero-token-gates.json",
                json.dumps(
                    {
                        "max_modules_per_package": 15,
                        "grandfathered_package_module_caps": {"src/legacy_parts": 18},
                    }
                ),
            )
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(main(["--path", str(root), "--init-ratchet"]), 0)
            write_file(
                root / "zero-token-gates.json",
                json.dumps(
                    {
                        "max_modules_per_package": 15,
                        "grandfathered_package_module_caps": {"src/legacy_parts": 22},
                    }
                ),
            )
            report = scan_repo(root, "cap_ratchet_integrity")
            self.assertFalse(report["ok"])
            self.assertTrue(
                any("src/legacy_parts" in str(item["message"]) for item in report["findings"])
            )

    def test_invalid_baseline_is_flagged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "zero-token-gates.ratchet.json", "{")
            report = scan_repo(root, "cap_ratchet_integrity")
            self.assertFalse(report["ok"])

    def test_cli_strict_exit_codes(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root / "zero-token-gates.json",
                json.dumps({"cap_ceilings": {"max_file_lines": 350}, "max_file_lines": 350}),
            )
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                clean = main(["--path", str(root), "--only", "cap_ratchet_integrity", "--strict"])
            self.assertEqual(clean, 0)
            write_file(
                root / "zero-token-gates.json",
                json.dumps({"cap_ceilings": {"max_file_lines": 350}, "max_file_lines": 500}),
            )
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                blocked = main(
                    ["check", "--path", str(root), "--only", "cap_ratchet_integrity", "--strict"]
                )
            self.assertEqual(blocked, 1)
