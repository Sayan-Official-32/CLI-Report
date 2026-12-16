"""Dedicated positive, negative, and regression tests for P1 accuracy & safety fixes."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from aicode.config import ScanConfig
from aicode.rules import run_rules_on_file
from aicode.scanner import run_scan


class TestP1ConfidenceAndDeduplication(unittest.TestCase):
    def test_taint_deduplicates_overlapping_sink_and_preserves_evidence(self) -> None:
        code = '''import subprocess

def run_user_cmd(request):
    cmd = request.args.get("cmd")
    full = f"echo {cmd}"
    subprocess.run(full, shell=True)
'''
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "taint_dedup.py"
            path.write_text(code, encoding="utf-8")
            findings = run_rules_on_file(path, "taint_dedup.py")

            line6 = [f for f in findings if f.line == 6]
            self.assertEqual(len(line6), 1)
            self.assertEqual(line6[0].rule_id, "PY-TAINT-001")
            self.assertEqual(line6[0].confidence, "high")
            self.assertIsNotNone(line6[0].evidence)
            self.assertEqual(line6[0].evidence["correlated_rules"], ["PY-SEC-002"])

    def test_json_output_includes_confidence_and_preserves_existing_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cfg.yaml").write_text("debug: true\n", encoding="utf-8")
            res = run_scan(ScanConfig(target=root))
            data = json.loads(json.dumps(res.to_dict()))
            finding = data["findings"][0]
            self.assertEqual(finding["rule_id"], "GEN-SEC-004")
            self.assertEqual(finding["confidence"], "medium")
            for required in ("rule_id", "rule_name", "category", "severity", "message", "file_path", "line", "column", "snippet", "fixable", "fixed"):
                self.assertIn(required, finding)


class TestP1FalsePositiveAndGapFixes(unittest.TestCase):
    def test_py_bug_015_allows_gather_create_task_and_deferred_await(self) -> None:
        code = '''import asyncio

async def worker():
    return 1

async def coordinator():
    await asyncio.gather(worker())
    t = asyncio.create_task(worker())
    await t
    coro = worker()
    await coro

async def buggy():
    worker()
'''
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "async_cases.py"
            path.write_text(code, encoding="utf-8")
            bug15 = [f for f in run_rules_on_file(path, "async_cases.py") if f.rule_id == "PY-BUG-015"]
            self.assertEqual(len(bug15), 1)
            self.assertEqual(bug15[0].line, 14)

    def test_py_sec_005_context_awareness_positive_and_negative(self) -> None:
        code = '''def execute_cases(job_runner, cursor, user_id):
    # Safe non-SQL job runner and static f-string
    job_runner.execute(f"task-{user_id}")
    cursor.execute(f"SELECT 1")
    # Unsafe SQL injection cases
    cursor.execute(f"SELECT * FROM accounts WHERE id = {user_id}")
    job_runner.execute("DELETE FROM sessions WHERE user_id = " + user_id)
'''
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sql_cases.py"
            path.write_text(code, encoding="utf-8")
            sec5 = [f for f in run_rules_on_file(path, "sql_cases.py") if f.rule_id == "PY-SEC-005"]
            self.assertEqual([f.line for f in sec5], [6, 7])

    def test_py_bug_012_chained_open_and_exit_stack(self) -> None:
        code = '''from contextlib import ExitStack

def read_leaky(p):
    return open(p).read()

def read_safe(p):
    with ExitStack() as stack:
        f = stack.enter_context(open(p))
        return f.read()
'''
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "resources.py"
            path.write_text(code, encoding="utf-8")
            bug12 = [f for f in run_rules_on_file(path, "resources.py") if f.rule_id == "PY-BUG-012"]
            self.assertEqual(len(bug12), 1)
            self.assertEqual(bug12[0].line, 4)

    def test_py_bug_014_elif_without_else_and_safe_if_else(self) -> None:
        code = '''def missing_else(flag):
    if flag == 1:
        val = "one"
    elif flag == 2:
        val = "two"
    return val

def complete_else(flag):
    if flag == 1:
        val = "one"
    else:
        val = "other"
    return val
'''
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "unbound_elif.py"
            path.write_text(code, encoding="utf-8")
            bug14 = [f for f in run_rules_on_file(path, "unbound_elif.py") if f.rule_id == "PY-BUG-014"]
            self.assertEqual(len(bug14), 1)
            self.assertEqual(bug14[0].line, 6)

    def test_gen_sec_002_skips_empty_inner_html_reset(self) -> None:
        code = '''function updateDom(el, name) {
  el.innerHTML = "";
  el.innerHTML = '';
  el.innerHTML = "<span>" + name + "</span>";
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dom.js"
            path.write_text(code, encoding="utf-8")
            sec2 = [f for f in run_rules_on_file(path, "dom.js") if f.rule_id == "GEN-SEC-002"]
            self.assertEqual(len(sec2), 1)
            self.assertEqual(sec2[0].line, 4)


class TestP1TokenSafeAutoFixer(unittest.TestCase):
    def test_fixer_preserves_comments_strings_and_handles_nested_yaml_calls(self) -> None:
        src = (
            'from pathlib import Path\n'
            'import yaml\n\n'
            'def check(val, p):\n'
            '    note = "keep x == None and yaml.load(x) inside strings"\n'
            '    if val == None:  # comment mentions == None\n'
            '        return yaml.load(Path(p).read_text())  # yaml.load(example)\n'
            '    if None != val:\n'
            '        return {}\n'
            '    return note\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "safe_fix.py"
            target.write_text(src, encoding="utf-8")
            res = run_scan(ScanConfig(target=Path(tmp), fix=True))
            self.assertEqual(len(res.fixes), 3)

            updated = target.read_text(encoding="utf-8")
            self.assertIn('note = "keep x == None and yaml.load(x) inside strings"', updated)
            self.assertIn("if val is None:  # comment mentions == None", updated)
            self.assertIn("return yaml.safe_load(Path(p).read_text())  # yaml.load(example)", updated)
            self.assertIn("if None is not val:", updated)


if __name__ == "__main__":
    unittest.main()
