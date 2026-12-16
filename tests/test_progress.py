"""Tests for live terminal loader and continuous seconds timer."""

from __future__ import annotations

import io
import tempfile
import time
import unittest
from pathlib import Path

from aicode.config import ScanConfig
from aicode.progress import TerminalProgress
from aicode.scanner import run_scan


class TestTerminalProgress(unittest.TestCase):
    def test_loader_renders_frames_and_elapsed_seconds(self) -> None:
        stream = io.StringIO()
        with TerminalProgress(
            "Scanning files...",
            stream=stream,
            enabled=True,
            interval=0.03,
        ) as progress:
            time.sleep(0.08)
            progress.update("Generating HTML report...")
            time.sleep(0.08)

        output = stream.getvalue()
        self.assertIn("Scanning files...", output)
        self.assertIn("Generating HTML report...", output)
        self.assertRegex(output, r"\d+\.\ds")
        # Line should be cleared at exit
        self.assertTrue(output.endswith("\r"))

    def test_disabled_loader_writes_nothing(self) -> None:
        stream = io.StringIO()
        with TerminalProgress("Scanning...", stream=stream, enabled=False, interval=0.02) as progress:
            progress.update("Next phase...")
            time.sleep(0.05)
        self.assertEqual(stream.getvalue(), "")

    def test_run_scan_emits_progress_updates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text("eval('1')\n", encoding="utf-8")
            seen: list[str] = []
            run_scan(
                ScanConfig(target=Path(tmp), explain=True),
                on_progress=seen.append,
            )
            self.assertTrue(any("Discovering" in msg for msg in seen))
            self.assertTrue(any("Scanning files" in msg for msg in seen))
            self.assertTrue(any("local explanations" in msg for msg in seen))


if __name__ == "__main__":
    unittest.main()
