"""Comprehensive tests for the enterprise-style HTML audit report."""

from __future__ import annotations

import unittest

from aicode.models import Category, Explanation, Finding, FixAction, ScanResult, Severity
from aicode.reporters import format_html_report


class TestHtmlReportRedesign(unittest.TestCase):
    def test_renders_all_seven_sections_evidence_and_escaped_fields(self) -> None:
        xss = '"><script>alert(1)</script>'
        taint_finding = Finding(
            rule_id="PY-TAINT-001",
            rule_name="Tainted Input Flows to Dangerous Sink",
            category=Category.SECURITY,
            severity=Severity.CRITICAL,
            confidence="high",
            message=f"Tainted data flows into sink {xss}",
            file_path="app/routes.py",
            line=14,
            column=5,
            snippet=f"subprocess.run(cmd, shell=True)  # {xss}",
            fixable=False,
            fixed=False,
            evidence={
                "taint_origin": f"'cmd' (input() at line 10 {xss})",
                "sink": "subprocess.run(..., shell=True)",
                "correlated_rules": ["PY-SEC-002"],
            },
            explanation=Explanation(
                summary="User input reaches shell execution.",
                impact="Allows remote command execution.",
                fix="Pass a command list with shell=False.",
                source="fallback",
                fallback_reason="Ollama offline",
            ),
        )
        fix_finding = Finding(
            rule_id="PY-BUG-003",
            rule_name="Equality Comparison with None",
            category=Category.BUG,
            severity=Severity.LOW,
            confidence="high",
            message="Use 'is None' instead of '== None'.",
            file_path="app/utils.py",
            line=7,
            column=8,
            snippet="if val == None:",
            fixable=True,
            fixed=True,
        )
        result = ScanResult(
            target_path=f"/workspace/demo-app/{xss}",
            files_scanned=12,
            files_skipped=2,
            duration_ms=265998.5,
            findings=[taint_finding, fix_finding],
            fixes=[
                FixAction(
                    file_path="app/utils.py",
                    line=7,
                    rule_id="PY-BUG-003",
                    description="Replaced ==/!= None with is/is not None",
                    applied=True,
                )
            ],
            provider="ollama",
            explain_enabled=True,
            ai_calls=1,
            ai_cached=0,
            ai_fallbacks=1,
            errors=[f"Notice {xss}"],
        )

        doc = format_html_report(result)

        # 1. Structure & sections
        self.assertIn("aicode Audit Report", doc)
        self.assertIn("4m 26.0s", doc)
        self.assertIn("Executive Summary", doc)
        self.assertIn("Affected Files", doc)
        self.assertIn("Auto-Fix Summary", doc)
        self.assertIn("Findings Workspace", doc)
        self.assertIn("Technical Evidence", doc)
        self.assertIn("Remediation Guidance", doc)

        # 2. Evidence, fixes, warnings, and interactive filters
        self.assertIn("PY-SEC-002", doc)
        self.assertIn("subprocess.run(..., shell=True)", doc)
        self.assertIn("Applied fixes: <strong>1</strong>", doc)
        self.assertIn("Manual interventions required: <strong>1</strong>", doc)
        self.assertIn("Fallback reason: Ollama offline", doc)
        self.assertIn('id="confidenceFilter"', doc)
        self.assertIn('id="statusFilter"', doc)
        self.assertIn('id="sortBy"', doc)
        self.assertIn('id="expandAllBtn"', doc)
        self.assertIn("@media print", doc)

        # 3. XSS escaping & offline self-containment
        self.assertNotIn("<script>alert(1)</script>", doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", doc)
        self.assertNotIn("https://", doc)
        self.assertNotIn("http://", doc)

    def test_empty_findings_omits_toolbar_and_affected_files(self) -> None:
        result = ScanResult(
            target_path="/tmp/clean-repo",
            files_scanned=8,
            files_skipped=1,
            duration_ms=14.2,
        )
        doc = format_html_report(result)
        self.assertIn("No issues detected", doc)
        self.assertIn("14.2 ms", doc)
        self.assertNotIn('id="searchBox"', doc)
        self.assertNotIn("Affected Files", doc)
        self.assertNotIn("Auto-Fix Summary", doc)


if __name__ == "__main__":
    unittest.main()
