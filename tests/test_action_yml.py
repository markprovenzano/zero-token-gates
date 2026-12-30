"""Hygiene checks for the composite GitHub Action definition."""

from __future__ import annotations

import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ACTION_PATH = REPO_ROOT / "action.yml"
REQUIRED_INPUTS = (
    "path",
    "gates",
    "strict",
    "format",
    "markdown-out",
    "config",
    "max-lines",
    "max-complexity",
    "allow-same-family",
    "python-version",
)
REQUIRED_DEFAULTS = {
    "path": ".",
    "gates": "all",
    "strict": "true",
    "format": "text",
    "markdown-out": "",
    "config": "",
    "max-lines": "",
    "max-complexity": "",
    "allow-same-family": "false",
    "python-version": "3.11",
}


def _input_block(text: str, name: str) -> str:
    collecting = False
    collected: list[str] = []
    for line in text.splitlines():
        if line == f"  {name}:":
            collecting = True
            continue
        if not collecting:
            continue
        if line.startswith("runs:"):
            break
        if line.startswith("  ") and not line.startswith("    ") and line.endswith(":"):
            break
        collected.append(line)
    return "\n".join(collected)


class ActionYmlHygieneTests(unittest.TestCase):
    """Confirm the composite action is wired without runtime installs or raw inputs."""

    def test_action_file_exists_with_expected_name(self) -> None:
        self.assertTrue(ACTION_PATH.is_file())
        text = ACTION_PATH.read_text(encoding="utf-8")
        self.assertIn("name: Zero-Token Gates", text)
        self.assertIn("using: composite", text)

    def test_marketplace_author_and_branding(self) -> None:
        text = ACTION_PATH.read_text(encoding="utf-8")
        self.assertIn("author: Mark Provenzano", text)
        self.assertIn("branding:", text)
        self.assertIn("icon: shield", text)
        self.assertIn("color: green", text)

    def test_required_inputs_and_defaults_exist(self) -> None:
        text = ACTION_PATH.read_text(encoding="utf-8")
        for name in REQUIRED_INPUTS:
            self.assertIn(f"  {name}:", text)
            block = _input_block(text, name)
            expected = REQUIRED_DEFAULTS[name]
            self.assertIn(f'default: "{expected}"', block)

    def test_uses_pythonpath_and_skips_runtime_pip_install(self) -> None:
        text = ACTION_PATH.read_text(encoding="utf-8")
        self.assertIn("PYTHONPATH:", text)
        self.assertIn("github.action_path", text)
        self.assertIn("/src", text)
        self.assertIn("python -m zero_token_gates", text)
        self.assertNotIn("pip install", text)
        self.assertIn("actions/setup-python@v5", text)

    def test_inputs_are_passed_through_environment_variables(self) -> None:
        text = ACTION_PATH.read_text(encoding="utf-8")
        run_idx = text.find("      run: |")
        self.assertGreater(run_idx, 0)
        run_block = text[run_idx:]
        self.assertNotIn("${{ inputs.", run_block)
        for env_name in (
            "ZTG_PATH",
            "ZTG_GATES",
            "ZTG_STRICT",
            "ZTG_FORMAT",
            "ZTG_MARKDOWN_OUT",
            "ZTG_CONFIG",
            "ZTG_MAX_LINES",
            "ZTG_MAX_COMPLEXITY",
            "ZTG_ALLOW_SAME_FAMILY",
        ):
            self.assertIn(env_name, text)
            self.assertIn(f"${env_name}", run_block)
        self.assertIn("${{ inputs.path }}", text)
        self.assertIn("${{ inputs.python-version }}", text)
