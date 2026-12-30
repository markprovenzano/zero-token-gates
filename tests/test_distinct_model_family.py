"""Distinct model-family gate tests."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from helpers import scan_repo, write_file
from zero_token_gates.cli import main
from zero_token_gates.model_family import (
    canonical_model_family,
    is_same_model_family,
    load_model_family_policy,
)


def _pair(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "drafter_provider": "synth_prov_a",
        "drafter_model": "synth-org/synth-alpha-70b",
        "checker_provider": "synth_prov_b",
        "checker_model": "synth-beta-20b",
    }
    payload.update(overrides)
    return payload


class DistinctModelFamilyTests(unittest.TestCase):
    """Verify family normalization, pair checks, opt-in, and CLI exits."""

    def test_canonical_family_strips_namespace_size_version_and_tier(self) -> None:
        self.assertEqual(canonical_model_family("synth-org/synth-family-120b"), "synth-family")
        self.assertEqual(canonical_model_family("synth-family:20b"), "synth-family")
        self.assertEqual(canonical_model_family("synth-family-30b-a3b"), "synth-family")
        self.assertEqual(canonical_model_family("synth-3-flash-preview"), "synth")
        self.assertEqual(canonical_model_family("synth-3.1-flash-lite-preview"), "synth")
        self.assertTrue(is_same_model_family("synth-org/synth-family-120b", "synth-family:20b"))
        self.assertFalse(is_same_model_family("synth-alpha-70b", "synth-beta-20b"))

    def test_distinct_pair_passes(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "pair.json", json.dumps(_pair()))
            report = scan_repo(root, "distinct_model_family")
            self.assertTrue(report["ok"], msg=str(report["findings"]))

    def test_same_family_fails_closed(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root / "pair.json",
                json.dumps(
                    _pair(
                        checker_model="synth-family:20b",
                        drafter_model="synth-org/synth-family-120b",
                    )
                ),
            )
            report = scan_repo(root, "distinct_model_family")
            self.assertFalse(report["ok"])
            messages = " ".join(str(item["message"]) for item in report["findings"])
            self.assertIn("synth-family", messages)

    def test_same_provider_fails_closed(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "pair.json", json.dumps(_pair(checker_provider="synth_prov_a")))
            report = scan_repo(root, "distinct_model_family")
            self.assertFalse(report["ok"])
            self.assertTrue(
                any("canonical provider" in str(item["message"]) for item in report["findings"])
            )

    def test_allow_same_family_opt_in_passes(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root / "pair.json",
                json.dumps(
                    _pair(
                        drafter_model="synth-org/synth-family-120b",
                        checker_model="synth-family:20b",
                        checker_provider="synth_prov_a",
                        allow_same_family=True,
                    )
                ),
            )
            report = scan_repo(root, "distinct_model_family")
            self.assertTrue(report["ok"], msg=str(report["findings"]))

    def test_nested_pair_payload_and_config_paths(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root / "jobs" / "pair.json",
                json.dumps(
                    {
                        "drafter": {"provider": "synth_prov_a", "model": "synth-alpha-mini"},
                        "checker": {"provider": "synth_prov_b", "model": "synth-beta-pro"},
                    }
                ),
            )
            write_file(
                root / "zero-token-gates.json",
                json.dumps({"pair_payload_paths": ["jobs/pair.json"]}),
            )
            report = scan_repo(root, "distinct_model_family")
            self.assertTrue(report["ok"], msg=str(report["findings"]))

    def test_cli_strict_exit_codes_and_allow_flag(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root / "pair.json",
                json.dumps(
                    _pair(
                        drafter_model="synth-family-120b",
                        checker_model="synth-family-20b",
                    )
                ),
            )
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                blocked = main(
                    ["--path", str(root), "--only", "distinct_model_family", "--strict"]
                )
            self.assertEqual(blocked, 1)
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                allowed = main(
                    [
                        "check",
                        "--path",
                        str(root),
                        "--only",
                        "distinct_model_family",
                        "--allow-same-family",
                        "--strict",
                    ]
                )
            self.assertEqual(allowed, 0)

    def test_custom_family_policy_and_missing_configured_path(self) -> None:
        policy = load_model_family_policy(
            {
                "family_variant_suffix_tokens": ["flash", "preview", "customtier"],
                "family_size_patterns": ["not a regex(", r"^[0-9]+b$"],
            }
        )
        self.assertEqual(
            canonical_model_family("synth-family-customtier", policy=policy),
            "synth-family",
        )
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root / "zero-token-gates.json",
                json.dumps({"pair_payload_paths": ["missing-pair.json"]}),
            )
            report = scan_repo(root, "distinct_model_family")
            self.assertFalse(report["ok"])

    def test_all_gates_stay_quiet_without_pair_payloads(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "ok.py", "VALUE = 1\n")
            report = scan_repo(root, "all")
            family = [
                item for item in report["findings"] if item["gate_id"] == "distinct_model_family"
            ]
            self.assertEqual(family, [])
