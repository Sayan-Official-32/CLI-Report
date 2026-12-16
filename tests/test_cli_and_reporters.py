"""Tests for CLI entrypoint, CI exit codes, and terminal/HTML/JSON reporters."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from aicode.cli import main
from aicode.models import ScanResult
from aicode.reporters import format_html_report


class TestCliAndReporters(unittest.TestCase):
    def test_cli_scan_local_default_and_ci_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = root / "vuln.py"
            bad.write_text("eval('1 + 1')\n", encoding="utf-8")

            # Default fail-on is high -> critical finding returns 1
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main([str(root), "--no-color", "--explain"])
            self.assertEqual(code, 1)
            output = buf.getvalue()
            self.assertIn("PY-SEC-001", output)
            self.assertIn("local-first (offline", output)
            self.assertIn("Analysis [local]:", output)

            # --fail-on none returns 0
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                code_ok = main(["scan", str(root), "--fail-on", "none", "--format", "json"])
            self.assertEqual(code_ok, 0)
            payload = json.loads(buf2.getvalue())
            self.assertEqual(payload["summary"]["total"], 1)
            self.assertEqual(payload["provider"], "local")

    def test_cli_html_generation_and_xss_escaping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            js_file = root / "xss.js"
            js_file.write_text("el.innerHTML = '<script>alert(1)</script>';\n", encoding="utf-8")
            html_out = root / "report.html"

            with redirect_stdout(io.StringIO()):
                code = main([str(root), "--explain", "--html", str(html_out), "--fail-on", "none"])
            self.assertEqual(code, 0)
            self.assertTrue(html_out.is_file())
            html_content = html_out.read_text(encoding="utf-8")
            self.assertIn("GEN-SEC-002", html_content)
            self.assertNotIn("<script>alert(1)</script>", html_content)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_content)

    def test_html_report_empty_clean_state(self) -> None:
        result = ScanResult(
            target_path="/tmp/clean",
            files_scanned=3,
            files_skipped=0,
            duration_ms=4.2,
        )
        html_doc = format_html_report(result)
        self.assertIn("No issues detected", html_doc)

    def test_cli_rules_and_cache_commands(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("PY-SEC-001", buf.getvalue())
        self.assertIn("SEC-001", buf.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            buf_cache = io.StringIO()
            with redirect_stdout(buf_cache):
                code_stats = main(["cache", "stats", "--cache-dir", str(cache_dir)])
            self.assertEqual(code_stats, 0)
            self.assertIn("Cached explanations: 0", buf_cache.getvalue())

    def test_cli_missing_target_returns_2(self) -> None:
        code = main(["scan", "this_path_does_not_exist_xyz"])
        self.assertEqual(code, 2)

    def test_cli_short_flags_and_auto_report_in_target_folder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target_file = root / "sample.py"
            target_file.write_text("if x == None:\n    pass\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main([str(root), "-e", "-s", "low", "-r", "--fail-on", "none"])
            self.assertEqual(code, 0)
            auto_report = root / "aicode-report.html"
            self.assertTrue(auto_report.is_file())
            self.assertIn("PY-BUG-003", auto_report.read_text(encoding="utf-8"))

            # Verify -p provider:model shorthand parses into json metadata
            buf_json = io.StringIO()
            with redirect_stdout(buf_json):
                code_json = main([str(root), "-p", "ollama:tinyllama", "-n", "2", "--no-explain", "--format", "json", "--fail-on", "none"])
            self.assertEqual(code_json, 0)
            payload = json.loads(buf_json.getvalue())
            self.assertEqual(payload["provider"], "ollama")


if __name__ == "__main__":
    unittest.main()
