"""Tests for safe auto-fixer, .env loader, caching, and Claude explainer."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path

from aicode.ai import ExplanationCache, attach_explanations
from aicode.ai.claude import CLAUDE_SYSTEM_PROMPT, parse_claude_reply
from aicode.config import ScanConfig, get_anthropic_api_key
from aicode.models import Category, Finding, Severity
from aicode.scanner import run_scan


class TestAutoFixer(unittest.TestCase):
    def test_dry_run_and_apply_fixes(self) -> None:
        src = (
            "import json\n"
            "import yaml\n\n"
            "def parse(raw, flag=None):\n"
            "    if flag == None:\n"
            "        try:\n"
            "            return yaml.load(raw)\n"
            "        except:\n"
            "            return {}\n"
            "    return {}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            file_path = Path(tmp) / "sample.py"
            file_path.write_text(src, encoding="utf-8")

            # Dry run should not modify file
            dry_res = run_scan(ScanConfig(target=Path(tmp), dry_run=True))
            self.assertGreaterEqual(len(dry_res.fixes), 4)
            self.assertTrue(all(not f.applied for f in dry_res.fixes))
            self.assertEqual(file_path.read_text(encoding="utf-8"), src)

            # Real fix should update file safely
            fix_res = run_scan(ScanConfig(target=Path(tmp), fix=True))
            self.assertGreaterEqual(len(fix_res.fixes), 4)
            self.assertTrue(all(f.applied for f in fix_res.fixes))

            updated = file_path.read_text(encoding="utf-8")
            self.assertNotIn("import json", updated)
            self.assertIn("if flag is None:", updated)
            self.assertIn("yaml.safe_load(raw)", updated)
            self.assertIn("except Exception:", updated)


class TestClaudeExplainerAndCache(unittest.TestCase):
    def test_dotenv_loading_without_overriding_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text('ANTHROPIC_API_KEY="sk-ant-from-dotenv-1234567890"\n', encoding="utf-8")

            prev = os.environ.pop("ANTHROPIC_API_KEY", None)
            try:
                key = get_anthropic_api_key(root)
                self.assertEqual(key, "sk-ant-from-dotenv-1234567890")
            finally:
                os.environ.pop("ANTHROPIC_API_KEY", None)
                if prev is not None:
                    os.environ["ANTHROPIC_API_KEY"] = prev

    def test_claude_minimal_payload_and_caching_and_cap(self) -> None:
        finding1 = Finding(
            rule_id="PY-SEC-001",
            rule_name="Dynamic Code Execution (eval/exec)",
            category=Category.SECURITY,
            severity=Severity.CRITICAL,
            message="Use of eval() or exec() can execute arbitrary Python code.",
            file_path="app.py",
            line=10,
            snippet='result = eval(user_input)',
        )
        finding2 = Finding(
            rule_id="PY-BUG-001",
            rule_name="Mutable Default Argument",
            category=Category.BUG,
            severity=Severity.HIGH,
            message="Function uses a mutable list as default.",
            file_path="app.py",
            line=20,
            snippet="def add(x=[]):",
        )

        captured_requests: list[dict] = []

        def fake_transport(url: str, headers: dict[str, str], body: bytes, timeout: float) -> bytes:
            req_json = json.loads(body.decode("utf-8"))
            captured_requests.append(req_json)
            reply = {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(
                            {
                                "explanation": "eval runs arbitrary strings as Python code.",
                                "impact": "Attackers can execute commands on the server.",
                                "fix": "Use ast.literal_eval or json.loads instead.",
                            }
                        ),
                    }
                ]
            }
            return json.dumps(reply).encode("utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            cache = ExplanationCache(Path(tmp) / ".aicode_cache")

            # Cap at 1 AI call: finding1 uses Claude, finding2 falls back gracefully
            stats = attach_explanations(
                [finding1, finding2],
                provider="claude",
                api_key="sk-ant-test-key",
                model="claude-sonnet-4-20250514",
                cache=cache,
                max_ai_findings=1,
                transport=fake_transport,
            )

            self.assertEqual(stats.api_calls, 1)
            self.assertEqual(stats.fallbacks, 1)
            self.assertEqual(len(captured_requests), 1)
            self.assertEqual(captured_requests[0]["system"], CLAUDE_SYSTEM_PROMPT)

            prompt_sent = captured_requests[0]["messages"][0]["content"]
            self.assertIn("PY-SEC-001", prompt_sent)
            self.assertIn("app.py:10", prompt_sent)
            self.assertIn("result = eval(user_input)", prompt_sent)

            self.assertEqual(finding1.explanation.source, "claude")
            self.assertFalse(finding1.explanation.cached)
            self.assertEqual(finding2.explanation.source, "fallback")
            self.assertIn("cap", finding2.explanation.fallback_reason.lower())

            # Second run for finding1 should hit cache with 0 API calls
            finding1_repeat = Finding(
                rule_id="PY-SEC-001",
                rule_name="Dynamic Code Execution (eval/exec)",
                category=Category.SECURITY,
                severity=Severity.CRITICAL,
                message="Use of eval() or exec() can execute arbitrary Python code.",
                file_path="other.py",
                line=42,
                snippet='result = eval(user_input)',
            )
            stats2 = attach_explanations(
                [finding1_repeat],
                provider="claude",
                api_key="sk-ant-test-key",
                model="claude-sonnet-4-20250514",
                cache=cache,
                max_ai_findings=1,
                transport=fake_transport,
            )
            self.assertEqual(stats2.api_calls, 0)
            self.assertEqual(stats2.cached, 1)
            self.assertTrue(finding1_repeat.explanation.cached)

    def test_claude_missing_key_and_network_error_fallback(self) -> None:
        finding = Finding(
            rule_id="PY-SEC-001",
            rule_name="Dynamic Code Execution (eval/exec)",
            category=Category.SECURITY,
            severity=Severity.CRITICAL,
            message="Use of eval().",
            file_path="a.py",
            line=1,
            snippet="eval(x)",
        )

        # Missing API key
        stats = attach_explanations([finding], provider="claude", api_key=None)
        self.assertEqual(stats.api_calls, 0)
        self.assertEqual(stats.fallbacks, 1)
        self.assertEqual(finding.explanation.source, "fallback")
        self.assertIn("ANTHROPIC_API_KEY", finding.explanation.fallback_reason)

        # Network unreachable
        def failing_transport(*_args):
            raise urllib.error.URLError("offline")

        stats_err = attach_explanations(
            [finding],
            provider="claude",
            api_key="sk-ant-test",
            transport=failing_transport,
        )
        self.assertEqual(stats_err.api_calls, 0)
        self.assertEqual(stats_err.fallbacks, 1)
        self.assertIn("unreachable", finding.explanation.fallback_reason)

    def test_parse_labeled_markdown_reply(self) -> None:
        raw = (
            "Simple explanation: Using eval executes arbitrary strings.\n\n"
            "Why it matters: Remote attackers can run arbitrary Python code.\n\n"
            "How to fix: Replace eval with json.loads."
        )
        parsed = parse_claude_reply(raw)
        self.assertIsNotNone(parsed)
        self.assertIn("arbitrary strings", parsed[0])
        self.assertIn("Remote attackers", parsed[1])
        self.assertIn("json.loads", parsed[2])


    def test_ollama_provider_caching_and_offline_fallback(self) -> None:
        finding = Finding(
            rule_id="PY-SEC-001",
            rule_name="Dynamic Code Execution (eval/exec)",
            category=Category.SECURITY,
            severity=Severity.CRITICAL,
            message="Use of eval().",
            file_path="app.py",
            line=3,
            snippet="eval(raw)",
        )

        captured_urls: list[str] = []

        def fake_ollama(url: str, headers: dict[str, str], body: bytes, timeout: float) -> bytes:
            captured_urls.append(url)
            req = json.loads(body.decode("utf-8"))
            self.assertEqual(req["model"], "qwen2.5-coder")
            self.assertFalse(req["stream"])
            return json.dumps(
                {
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(
                            {
                                "explanation": "eval executes arbitrary input.",
                                "impact": "Leads to remote code execution.",
                                "fix": "Use ast.literal_eval or json.loads.",
                            }
                        ),
                    }
                }
            ).encode("utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            cache = ExplanationCache(Path(tmp) / ".aicode_cache")
            stats = attach_explanations(
                [finding],
                provider="ollama",
                model="qwen2.5-coder",
                ollama_host="http://localhost:11434",
                cache=cache,
                transport=fake_ollama,
            )
            self.assertEqual(stats.api_calls, 1)
            self.assertEqual(captured_urls, ["http://localhost:11434/api/chat"])
            self.assertEqual(finding.explanation.source, "ollama")
            self.assertFalse(finding.explanation.cached)

            # Second run hits local cache
            finding_repeat = Finding(
                rule_id="PY-SEC-001",
                rule_name="Dynamic Code Execution (eval/exec)",
                category=Category.SECURITY,
                severity=Severity.CRITICAL,
                message="Use of eval().",
                file_path="other.py",
                line=9,
                snippet="eval(raw)",
            )
            stats_cached = attach_explanations(
                [finding_repeat],
                provider="ollama",
                model="qwen2.5-coder",
                cache=cache,
                transport=fake_ollama,
            )
            self.assertEqual(stats_cached.api_calls, 0)
            self.assertEqual(stats_cached.cached, 1)
            self.assertEqual(finding_repeat.explanation.source, "ollama")
            self.assertTrue(finding_repeat.explanation.cached)

        # Offline fallback when Ollama is not running
        def offline_ollama(*_args):
            raise urllib.error.URLError("connection refused")

        finding_offline = Finding(
            rule_id="PY-SEC-001",
            rule_name="Dynamic Code Execution (eval/exec)",
            category=Category.SECURITY,
            severity=Severity.CRITICAL,
            message="Use of eval().",
            file_path="app.py",
            line=3,
            snippet="eval(raw)",
        )
        stats_off = attach_explanations(
            [finding_offline],
            provider="ollama",
            model="llama3.2",
            transport=offline_ollama,
        )
        self.assertEqual(stats_off.fallbacks, 1)
        self.assertEqual(finding_offline.explanation.source, "fallback")
        self.assertIn("ollama serve", finding_offline.explanation.fallback_reason)


if __name__ == "__main__":
    unittest.main()
