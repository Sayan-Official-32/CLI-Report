"""Inline rule suppression parsing (# aicode: ignore / // aicode: ignore)."""

from __future__ import annotations

import re

from aicode.models import Finding

_INLINE_IGNORE_RE = re.compile(r"(?:#|//)\s*aicode\s*:\s*ignore\b(.*)$", re.IGNORECASE)
_NEXT_LINE_IGNORE_RE = re.compile(r"(?:#|//)\s*aicode\s*:\s*ignore-next-line\b(.*)$", re.IGNORECASE)
_RULE_ID_RE = re.compile(r"\b[A-Z]+-[A-Z]+-\d+\b")


def _parse_rule_set(tail: str) -> set[str] | None:
    """Return set of specific rule IDs, or None if all rules are suppressed."""
    ids = set(_RULE_ID_RE.findall(tail.upper()))
    return ids if ids else None


def filter_suppressed_findings(
    findings: list[Finding],
    lines: list[str],
) -> list[Finding]:
    """Remove findings suppressed by inline `# aicode: ignore` comments."""
    if not findings or not lines:
        return findings

    line_rules: dict[int, set[str] | None] = {}
    for idx, raw in enumerate(lines, start=1):
        m_next = _NEXT_LINE_IGNORE_RE.search(raw)
        if m_next:
            parsed = _parse_rule_set(m_next.group(1))
            target_line = idx + 1
            if parsed is None or line_rules.get(target_line) is None and target_line in line_rules:
                line_rules[target_line] = None
            elif target_line in line_rules and line_rules[target_line] is not None:
                line_rules[target_line] = line_rules[target_line] | parsed
            else:
                line_rules[target_line] = parsed
            continue

        m_inline = _INLINE_IGNORE_RE.search(raw)
        if m_inline:
            parsed = _parse_rule_set(m_inline.group(1))
            if parsed is None:
                line_rules[idx] = None
            elif idx not in line_rules:
                line_rules[idx] = parsed
            elif line_rules[idx] is not None:
                line_rules[idx] = line_rules[idx] | parsed

    kept: list[Finding] = []
    for finding in findings:
        if finding.line in line_rules:
            suppressed = line_rules[finding.line]
            if suppressed is None or finding.rule_id.upper() in suppressed:
                continue
        kept.append(finding)
    return kept
