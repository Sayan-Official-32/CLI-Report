"""Generic text/regex static analysis rules for configuration and non-AST files."""

from __future__ import annotations

import re
from pathlib import Path

from aicode.models import Finding
from aicode.rules.registry import RULES

_CONFIG_OR_CODE_EXTS = frozenset({".py", ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".js", ".ts"})

_HTTP_URL_RE = re.compile(
    r"http://(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b|example\.com\b|www\.w3\.org\b)[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}[^\s'\"<>]*"
)
_DEBUG_FLAG_RE = re.compile(r"""(?i)(?:^\s*DEBUG\s*=\s*True\b|['"]?debug['"]?\s*:\s*true\b)""")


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
            confidence=rule.confidence,
        )
    )


def scan_generic_text(file_path: str, lines: list[str]) -> list[Finding]:
    """Run shared cleartext-URL and debug-flag checks across supported files."""
    ext = Path(file_path).suffix.lower()
    findings: list[Finding] = []

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        m_http = _HTTP_URL_RE.search(raw_line)
        if m_http:
            _add_line_finding(findings, "GEN-SEC-003", file_path, line_no, m_http.start() + 1, raw_line)

        if ext in _CONFIG_OR_CODE_EXTS:
            m_debug = _DEBUG_FLAG_RE.search(raw_line)
            if m_debug:
                _add_line_finding(findings, "GEN-SEC-004", file_path, line_no, m_debug.start() + 1, raw_line)

    return findings
