"""Generic text/regex static analysis rules for multi-language projects."""

from __future__ import annotations

import re
from pathlib import Path

from aicode.models import Finding
from aicode.rules.registry import RULES

_JS_EXTS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
_CONFIG_OR_CODE_EXTS = frozenset({".py", ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".js", ".ts"})

_JS_EVAL_RE = re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()")
_DOM_XSS_RE = re.compile(r"(?:\.innerHTML\s*=|\.outerHTML\s*=|\bdocument\.write\s*\(|\bdangerouslySetInnerHTML\b)")
_HTTP_URL_RE = re.compile(
    r"http://(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b|example\.com\b|www\.w3\.org\b)[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}[^\s'\"<>]*"
)
_DEBUG_FLAG_RE = re.compile(r"""(?i)(?:^\s*DEBUG\s*=\s*True\b|['"]?debug['"]?\s*:\s*true\b)""")
_JS_DEBUGGER_RE = re.compile(r"^\s*debugger\s*;?\s*$")
_JS_CONSOLE_LOG_RE = re.compile(r"\bconsole\.log\s*\(")


def _add_line_finding(
    findings: list[Finding],
    rule_id: str,
    file_path: str,
    line_no: int,
    col: int,
    raw_line: str,
) -> None:
    rule = RULES[rule_id]
    findings.append(
        Finding(
            rule_id=rule.rule_id,
            rule_name=rule.name,
            category=rule.category,
            severity=rule.severity,
            message=rule.description,
            file_path=file_path,
            line=line_no,
            column=col,
            snippet=raw_line.rstrip(),
            fixable=rule.fixable,
        )
    )


def scan_generic_text(file_path: str, lines: list[str]) -> list[Finding]:
    """Run language-aware regex checks across supported files."""
    ext = Path(file_path).suffix.lower()
    findings: list[Finding] = []

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        if ext in _JS_EXTS:
            m_eval = _JS_EVAL_RE.search(raw_line)
            if m_eval:
                _add_line_finding(findings, "GEN-SEC-001", file_path, line_no, m_eval.start() + 1, raw_line)

            m_xss = _DOM_XSS_RE.search(raw_line)
            if m_xss:
                _add_line_finding(findings, "GEN-SEC-002", file_path, line_no, m_xss.start() + 1, raw_line)

            m_dbg = _JS_DEBUGGER_RE.match(raw_line)
            if m_dbg:
                _add_line_finding(findings, "GEN-SMELL-001", file_path, line_no, 1, raw_line)

            m_log = _JS_CONSOLE_LOG_RE.search(raw_line)
            if m_log:
                _add_line_finding(findings, "GEN-SMELL-002", file_path, line_no, m_log.start() + 1, raw_line)

        m_http = _HTTP_URL_RE.search(raw_line)
        if m_http:
            _add_line_finding(findings, "GEN-SEC-003", file_path, line_no, m_http.start() + 1, raw_line)

        if ext in _CONFIG_OR_CODE_EXTS:
            m_debug = _DEBUG_FLAG_RE.search(raw_line)
            if m_debug:
                _add_line_finding(findings, "GEN-SEC-004", file_path, line_no, m_debug.start() + 1, raw_line)

    return findings
