"""Module size, complexity, and dangerous-sink gate tests."""

from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from helpers import scan_repo, write_file


def _complex_source() -> str:
    lines = ["def tangled(x):", "    y = 0"]
    for idx in range(12):
        lines.append(f"    if x == {idx}:")
        lines.append("        y += 1")
    lines.append("    return y")
    return "\n".join(lines) + "\n"


class ComplexityAndSecurityTests(unittest.TestCase):
    """Verify size, McCabe, and sink findings."""

    def test_clean_module_passes(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "app.py", "def add(a, b):\n    return a + b\n")
            report = scan_repo(root, "complexity_and_security")
            self.assertTrue(report["ok"])

    def test_grandfathered_line_cap_allows_legacy_file(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "legacy.py", "\n".join(f"x_{i} = {i}" for i in range(20)) + "\n")
            write_file(
                root / "zero-token-gates.json",
                '{"max_file_lines": 10, "grandfathered_line_caps": {"legacy.py": 20}}\n',
            )
            report = scan_repo(root, "complexity_and_security")
            self.assertTrue(report["ok"], msg=str(report["findings"]))

    def test_long_module_is_flagged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "long.py", "\n".join(f"x_{i} = {i}" for i in range(351)) + "\n")
            report = scan_repo(root, "complexity_and_security")
            self.assertFalse(report["ok"])
            messages = [item["message"] for item in report["findings"]]
            self.assertTrue(any("max_file_lines" in str(msg) for msg in messages))

    def test_complex_function_is_flagged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "complex.py", _complex_source())
            report = scan_repo(root, "complexity_and_security")
            self.assertFalse(report["ok"])
            self.assertTrue(
                any("complexity=" in str(item["message"]) for item in report["findings"])
            )

    def test_eval_and_shell_and_pickle_are_flagged(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root / "sinks.py",
                "import os\nimport pickle\nimport subprocess\n"
                "eval('1')\n"
                "pickle.loads(b'')\n"
                "subprocess.run('echo hi', shell=True)\n"
                "os.system('echo hi')\n",
            )
            report = scan_repo(root, "complexity_and_security")
            blob = " ".join(str(item["message"]) for item in report["findings"])
            self.assertIn("eval()", blob)
            self.assertIn("shell=True", blob)
            self.assertIn("pickle.loads()", blob)
            self.assertIn("os.system()", blob)

    def test_yaml_load_requires_safe_loader(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "unsafe.py", "import yaml\nyaml.load('a: 1')\n")
            write_file(
                root / "safe.py",
                "import yaml\nyaml.load('a: 1', Loader=yaml.SafeLoader)\n",
            )
            report = scan_repo(root, "complexity_and_security")
            paths = {item["path"] for item in report["findings"]}
            self.assertIn("unsafe.py", paths)
            self.assertNotIn("safe.py", paths)

    def test_max_lines_override(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(root / "short.py", "x = 1\ny = 2\nz = 3\n")
            report = scan_repo(root, "complexity_and_security", max_file_lines=2)
            self.assertFalse(report["ok"])
