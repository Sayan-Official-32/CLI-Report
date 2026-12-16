"""Tests for enhanced terminal execution summary across scan modes and subcommands."""

from __future__ import annotations

import io
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from aicode.cli import main
from aicode.models import ScanResult, Severity
from aicode.reporters.terminal import format_execution_summary


class TestTerminalExecutionSummary(unittest.TestCase):
    def test_normal_and_failed_scan_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bad.py").write_text("eval('1 + 1')\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main([str(root), "--no-color", "--fail-on", "high"])
            self.assertEqual(code, 1)
            out = buf.getvalue()
            self.assertIn("Execution Summary", out)
            self.assertIn(f"Command   : aicode {root} --no-color --fail-on high", out)
            self.assertIn("Mode      : local-first (offline, zero code sent to cloud)", out)
            self.assertIn("Duration  :", out)
            self.assertIn("Files     : 1 discovered, 1 scanned, 0 skipped, 0 failed", out)
            self.assertIn("Speed     :", out)
            self.assertIn("files/sec", out)
            self.assertIn("Findings  : 1 total (critical=1, high=0, medium=0, low=0, info=0)", out)
            self.assertIn("Status    : FAILED (exit 1: unfixed findings >= high)", out)

    def test_empty_scan_passes_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.py").write_text("x = 1\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main([str(root), "--no-color"])
            self.assertEqual(code, 0)
            out = buf.getvalue()
            self.assertIn("Findings  : 0 total", out)
            self.assertIn("Status    : PASSED (exit 0)", out)

    def test_fix_mode_shows_autofix_stats_and_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "fixable.py").write_text("def f(x):\n    return x == None\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main([str(root), "--fix", "--no-color"])
            self.assertEqual(code, 0)
            out = buf.getvalue()
            self.assertIn("Auto-Fix  : 1 applied, 0 previewed, 0 available", out)
            self.assertIn("Status    : PASSED (exit 0)", out)

    def test_changed_and_staged_git_scans_show_scope_in_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init"], cwd=str(root), capture_output=True, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(root), capture_output=True, check=True)
            subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(root), capture_output=True, check=True)

            base = root / "base.py"
            base.write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "base.py"], cwd=str(root), capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=str(root), capture_output=True, check=True)

            (root / "staged.py").write_text("y = 2\n", encoding="utf-8")
            subprocess.run(["git", "add", "staged.py"], cwd=str(root), capture_output=True, check=True)
            (root / "unstaged.py").write_text("z = 3\n", encoding="utf-8")

            buf_staged = io.StringIO()
            with redirect_stdout(buf_staged):
                code_staged = main([str(root), "--staged", "--no-color"])
            self.assertEqual(code_staged, 0)
            self.assertIn("[git staged]", buf_staged.getvalue())

            buf_changed = io.StringIO()
            with redirect_stdout(buf_changed):
                code_changed = main([str(root), "--changed", "--no-color"])
            self.assertEqual(code_changed, 0)
            self.assertIn("[git changed]", buf_changed.getvalue())

    def test_errors_and_ai_stats_rendered_in_summary(self) -> None:
        result = ScanResult(
            target_path="/tmp/proj",
            files_scanned=4,
            files_skipped=1,
            duration_ms=250.0,
            provider="claude",
            explain_enabled=True,
            ai_calls=2,
            ai_cached=3,
            ai_fallbacks=1,
            errors=["Failed to read secret.py: PermissionError"],
        )
        summary = format_execution_summary(
            result,
            command_line="aicode scan . -p claude",
            fail_on=Severity.HIGH,
            no_color=True,
        )
        self.assertIn("Files     : 5 discovered, 4 scanned, 1 skipped, 1 failed", summary)
        self.assertIn("Speed     : 16.0 files/sec", summary)
        self.assertIn("AI Usage  : claude (2 API calls, 3 cache hits, 1 fallbacks)", summary)
        self.assertIn("Status    : PASSED WITH WARNINGS (exit 0)", summary)


if __name__ == "__main__":
    unittest.main()
