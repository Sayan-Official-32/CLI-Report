"""Tests for project walker, secret rules, Python AST rules, and generic rules."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from aicode.rules import run_rules_on_file
from aicode.walker import walk_project


class TestWalker(unittest.TestCase):
    def test_walker_skips_ignored_dirs_env_and_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("x = 1\n", encoding="utf-8")
            (root / ".env").write_text("ANTHROPIC_API_KEY=sk-ant-12345678901234567890\n", encoding="utf-8")
            (root / ".env.example").write_text("ANTHROPIC_API_KEY=your-key\n", encoding="utf-8")
            (root / ".aicodeignore").write_text("ignored_dir/\n*.generated.py\n", encoding="utf-8")
            (root / "ignored_dir").mkdir()
            (root / "ignored_dir" / "bad.py").write_text("eval('1')\n", encoding="utf-8")
            (root / "foo.generated.py").write_text("eval('1')\n", encoding="utf-8")
            (root / "node_modules").mkdir()
            (root / "node_modules" / "pkg.js").write_text("eval('1')\n", encoding="utf-8")
            (root / "image.bin").write_bytes(b"\x00\x01\x02\x03")

            files, skipped = walk_project(root)
            rel_paths = {f.relative_to(root).as_posix() for f in files}

            self.assertEqual(rel_paths, {"app.py"})
            self.assertGreaterEqual(skipped, 3)


class TestRules(unittest.TestCase):
    def test_secrets_detected_and_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "secrets.py"
            aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
            fake_gh = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6"
            target.write_text(
                f'AWS_KEY = "{aws_key}"\n'
                f'GH_TOKEN = "{fake_gh}"\n'
                'DB_URL = "postgresql://admin:supersecretpass@db.internal:5432/prod"\n'
                'API_PASSWORD = "my_real_prod_password_99"\n'
                'SAFE_EXAMPLE = "your-placeholder-token"\n',
                encoding="utf-8",
            )

            findings = run_rules_on_file(target, "secrets.py")
            rule_ids = {f.rule_id for f in findings}

            self.assertIn("SEC-001", rule_ids)
            self.assertIn("SEC-003", rule_ids)
            self.assertIn("SEC-005", rule_ids)
            self.assertIn("SEC-006", rule_ids)

            for finding in findings:
                self.assertNotIn(aws_key, finding.snippet)
                self.assertNotIn(fake_gh, finding.snippet)
                self.assertNotIn("my_real_prod_password_99", finding.snippet)
                self.assertIn("<REDACTED_SECRET>", finding.snippet)

    def test_python_ast_rules_detect_all_categories(self) -> None:
        sample = '''import unused_mod
import os
import subprocess
import yaml
import hashlib
import time

def risky(items=[]):
    eval("1 + 1")
    subprocess.run("ls", shell=True)
    data = yaml.load("a: 1")
    cursor.execute(f"SELECT * FROM users WHERE id = {items}")
    digest = hashlib.md5(b"abc").hexdigest()
    if items == None:
        pass
    if items is "bad":
        pass
    try:
        os.system("echo hi")
    except:
        pass
    out = ""
    for x in range(3):
        out += "a"
    return out
    print("unreachable")

async def slow():
    time.sleep(1)

def many_params(a, b, c, d, e, f, g):
    if a:
        if b:
            if c:
                if d:
                    if e:
                        return f + g
    return 0
'''
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "bad.py"
            target.write_text(sample, encoding="utf-8")
            findings = run_rules_on_file(target, "bad.py")
            ids = {f.rule_id for f in findings}

            expected = {
                "PY-SEC-001",
                "PY-SEC-002",
                "PY-SEC-004",
                "PY-SEC-005",
                "PY-SEC-006",
                "PY-BUG-001",
                "PY-BUG-002",
                "PY-BUG-003",
                "PY-BUG-004",
                "PY-BUG-005",
                "PY-PERF-001",
                "PY-PERF-002",
                "PY-SMELL-001",
                "PY-SMELL-002",
                "PY-SMELL-003",
            }
            self.assertTrue(expected.issubset(ids), f"Missing rules: {expected - ids}")

    def test_clean_python_code_has_no_findings(self) -> None:
        clean = '''"""Clean helper module."""

import hashlib
import json


def greet(name: str, items: list[str] | None = None) -> str:
    if items is None:
        items = []
    digest = hashlib.sha256(name.encode("utf-8")).hexdigest()
    payload = json.dumps({"name": name, "items": items, "digest": digest})
    return payload
'''
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "clean.py"
            target.write_text(clean, encoding="utf-8")
            findings = run_rules_on_file(target, "clean.py")
            self.assertEqual(findings, [])

    def test_generic_js_and_config_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            js = Path(tmp) / "app.js"
            js.write_text(
                'const url = "http://api.insecure-service.org/v1";\n'
                "el.innerHTML = userInput;\n"
                "eval(code);\n"
                "debugger;\n"
                'console.log("debug");\n',
                encoding="utf-8",
            )
            findings = run_rules_on_file(js, "app.js")
            ids = {f.rule_id for f in findings}
            self.assertEqual(
                ids,
                {"GEN-SEC-001", "GEN-SEC-002", "GEN-SEC-003", "GEN-SMELL-001", "GEN-SMELL-002"},
            )


if __name__ == "__main__":
    unittest.main()
