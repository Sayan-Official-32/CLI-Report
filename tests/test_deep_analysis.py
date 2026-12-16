"""Tests for deep Python flow, taint tracking, circular imports, JS/TS, supply chain, entropy, suppression, and git diff."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from aicode.config import ScanConfig
from aicode.rules import run_rules_on_file
from aicode.scanner import run_scan


class TestDeepPythonAnalysis(unittest.TestCase):
    def test_python_flow_rules_detect_subtle_bugs(self) -> None:
        buggy = '''import sqlite3

async def helper():
    return 1

async def bad_flow(x, items):
    if x == "a" or "b":
        pass
    assert (x > 0, "must be positive")
    try:
        conn = sqlite3.connect(":memory:")
    except Exception:
        pass
    except ValueError:
        pass
    finally:
        return 0

    funcs = []
    for i in range(3):
        funcs.append(lambda: i)

    for item in items:
        items.remove(item)

    if x:
        maybe_val = 42
    print(maybe_val)

    x = x
    if x:
        y = 1
    else:
        y = 1

    helper()
'''
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "flow_bugs.py"
            path.write_text(buggy, encoding="utf-8")
            ids = {f.rule_id for f in run_rules_on_file(path, "flow_bugs.py")}

            expected = {
                "PY-BUG-007",
                "PY-BUG-008",
                "PY-BUG-009",
                "PY-BUG-010",
                "PY-BUG-011",
                "PY-BUG-012",
                "PY-BUG-013",
                "PY-BUG-014",
                "PY-BUG-015",
                "PY-BUG-016",
            }
            self.assertTrue(expected.issubset(ids), f"Missing flow rules: {expected - ids}")

    def test_python_flow_clean_patterns_have_no_false_positives(self) -> None:
        clean = '''import sqlite3

async def work():
    return 1

async def ok_flow(x, items):
    val = x or "default"
    assert x > 0, "must be positive"
    with sqlite3.connect(":memory:") as conn:
        _ = conn
    try:
        res = await work()
    except ValueError:
        res = 0
    except Exception:
        res = -1
    funcs = [lambda v=i: v for i in range(3)]
    for item in list(items):
        if item == 0:
            items.remove(item)
            break
    out = 0
    if x:
        out = 1
    return val, res, funcs, out
'''
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "clean_flow.py"
            path.write_text(clean, encoding="utf-8")
            findings = run_rules_on_file(path, "clean_flow.py")
            flow_ids = {f.rule_id for f in findings if f.rule_id.startswith("PY-BUG-")}
            self.assertEqual(flow_ids, set())

    def test_intra_function_taint_tracking_and_sanitizer(self) -> None:
        code = '''import shlex
import subprocess

def unsafe_handler(request):
    raw_cmd = request.args.get("cmd")
    full_cmd = f"ls {raw_cmd}"
    subprocess.run(full_cmd, shell=True)

def safe_handler(request):
    raw_cmd = request.args.get("cmd")
    cleaned = shlex.quote(raw_cmd)
    subprocess.run(f"ls {cleaned}", shell=True)
'''
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "taint.py"
            path.write_text(code, encoding="utf-8")
            taint_findings = [
                f for f in run_rules_on_file(path, "taint.py") if f.rule_id == "PY-TAINT-001"
            ]
            self.assertEqual(len(taint_findings), 1)
            self.assertEqual(taint_findings[0].line, 7)


class TestProjectGraphAndSupressionAndGit(unittest.TestCase):
    def test_circular_import_detection_and_type_checking_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "pkg"
            pkg.mkdir()
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "a.py").write_text("from pkg import b\n", encoding="utf-8")
            (pkg / "b.py").write_text("from pkg import a\n", encoding="utf-8")
            # Safe TYPE_CHECKING cycle should not flag
            (pkg / "c.py").write_text(
                "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from pkg import d\n",
                encoding="utf-8",
            )
            (pkg / "d.py").write_text("from pkg import c\n", encoding="utf-8")

            res = run_scan(ScanConfig(target=root))
            cycles = [f for f in res.findings if f.rule_id == "PROJ-BUG-001"]
            self.assertEqual(len(cycles), 1)
            self.assertIn("pkg.a", cycles[0].message)
            self.assertIn("pkg.b", cycles[0].message)

    def test_inline_suppression_python_and_js(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            py_file = Path(tmp) / "suppressed.py"
            py_file.write_text(
                "eval('1')  # aicode: ignore PY-SEC-001\n"
                "# aicode: ignore-next-line\n"
                "eval('2')\n"
                "eval('3')\n",
                encoding="utf-8",
            )
            findings = run_rules_on_file(py_file, "suppressed.py")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].line, 4)

    def test_git_changed_and_staged_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init"], cwd=str(root), capture_output=True, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(root), capture_output=True, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(root), capture_output=True, check=True)

            old_bad = root / "old_bad.py"
            old_bad.write_text("eval('old')\n", encoding="utf-8")
            subprocess.run(["git", "add", "old_bad.py"], cwd=str(root), capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=str(root), capture_output=True, check=True)

            staged_bad = root / "staged_bad.py"
            staged_bad.write_text("eval('staged')\n", encoding="utf-8")
            subprocess.run(["git", "add", "staged_bad.py"], cwd=str(root), capture_output=True, check=True)

            unstaged_bad = root / "unstaged_bad.py"
            unstaged_bad.write_text("eval('unstaged')\n", encoding="utf-8")

            res_staged = run_scan(ScanConfig(target=root, staged_only=True))
            self.assertEqual({f.file_path for f in res_staged.findings}, {"staged_bad.py"})

            res_changed = run_scan(ScanConfig(target=root, changed_only=True))
            self.assertEqual({f.file_path for f in res_changed.findings}, {"staged_bad.py", "unstaged_bad.py"})


class TestJsSupplyChainAndEntropy(unittest.TestCase):
    def test_multiline_js_ts_and_comment_skipping(self) -> None:
        js_code = '''// eval(ignoredComment)
/*
  el.innerHTML = ignoredBlockComment;
*/
const redos = /([a-z]+)+/;
if (userRole == "admin") {
  Object.assign(target, req.body);
}
async function loadProfile() {
  fetch("/api/profile");
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.ts"
            path.write_text(js_code, encoding="utf-8")
            ids = {f.rule_id for f in run_rules_on_file(path, "app.ts")}
            self.assertNotIn("GEN-SEC-001", ids)
            self.assertNotIn("GEN-SEC-002", ids)
            self.assertTrue({"JS-SEC-003", "JS-SEC-004", "JS-BUG-001", "JS-BUG-002"}.issubset(ids))

    def test_supply_chain_requirements_package_and_dockerfile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text("requests\nflask==3.0.3\n", encoding="utf-8")
            (root / "package.json").write_text(
                '{"dependencies": {"lodash": "latest", "express": "^4.19.2"}}\n',
                encoding="utf-8",
            )
            (root / "Dockerfile").write_text(
                "FROM python:latest\nRUN curl -sSL https://example.com/install.sh | sh\n",
                encoding="utf-8",
            )

            res = run_scan(ScanConfig(target=root))
            ids = {f.rule_id for f in res.findings}
            self.assertTrue({"DEP-SEC-001", "DEP-SEC-002", "DEP-SEC-003"}.issubset(ids))

    def test_shannon_entropy_secret_detection_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.py"
            random_token = "v9K2mP7xQ4nR8tW3yZ6bC1dF5gH0jL"
            path.write_text(
                f'WEBHOOK_SIGNING_TOKEN = "{random_token}"\n'
                'NORMAL_ID = "user-profile-settings-page"\n',
                encoding="utf-8",
            )
            findings = run_rules_on_file(path, "config.py")
            sec7 = [f for f in findings if f.rule_id == "SEC-007"]
            self.assertEqual(len(sec7), 1)
            self.assertNotIn(random_token, sec7[0].snippet)
            self.assertIn("<REDACTED_SECRET>", sec7[0].snippet)


if __name__ == "__main__":
    unittest.main()
