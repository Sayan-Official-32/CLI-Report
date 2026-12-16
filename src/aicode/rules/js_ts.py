"""Comment- and string-aware JavaScript/TypeScript static analysis scanner."""

from __future__ import annotations

import re

from aicode.models import Finding
from aicode.rules.registry import RULES

_EVAL_RE = re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()")
_DOM_XSS_RE = re.compile(r"(?:\.innerHTML\s*=|\.outerHTML\s*=|\bdocument\.write\s*\(|\bdangerouslySetInnerHTML\b)")
_DEBUGGER_RE = re.compile(r"^\s*debugger\s*;?\s*$")
_CONSOLE_LOG_RE = re.compile(r"\bconsole\.log\s*\(")
_PROTO_POLLUTION_RE = re.compile(
    r"(?:__proto__|constructor\s*\.\s*prototype|\bObject\.assign\s*\([^)]*(?:req\.(?:body|query|params)|userInput|payload))"
)
_REDOS_RE = re.compile(r"(?:/[^/\n]*\([^)\n]*[+*][^)\n]*\)\s*[+*]|new\s+RegExp\([^)]*\([^)]*[+*][^)]*\)\s*[+*])")
_LOOSE_EQ_RE = re.compile(r"(?<![=!])(==|!=)(?!=)\s*(?!null\b|undefined\b)")
_ASYNC_FUNC_LINE_RE = re.compile(r"\basync\s+(?:function\b|\([^)]*\)\s*=>|[a-zA-Z_$][\w$]*\s*=>)")
_UNHANDLED_FETCH_RE = re.compile(r"^\s*fetch\s*\(")


def strip_js_comments_and_strings(source: str, strip_strings: bool = False) -> str:
    """Replace JS/TS comments (and optionally string literals) with spaces while keeping newlines."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        # Single-line comment
        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # Multi-line block comment
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n and not (source[i] == "*" and i + 1 < n and source[i + 1] == "/"):
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append("  ")
                i += 2
            continue

        # String / template literal
        if ch in ('"', "'", "`"):
            quote = ch
            out.append(quote if strip_strings else ch)
            i += 1
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    out.append("  " if strip_strings else source[i : i + 2])
                    i += 2
                    continue
                if c == quote:
                    out.append(quote if strip_strings else c)
                    i += 1
                    break
                out.append("\n" if c == "\n" else (" " if strip_strings else c))
                i += 1
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def _line_col_at(text: str, offset: int) -> tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    last_nl = text.rfind("\n", 0, offset)
    col = offset + 1 if last_nl == -1 else offset - last_nl
    return line, col


def _add_match(
    findings: list[Finding],
    rule_id: str,
    file_path: str,
    line_no: int,
    col: int,
    raw_lines: list[str],
) -> None:
    rule = RULES[rule_id]
    snippet = raw_lines[line_no - 1].rstrip() if 1 <= line_no <= len(raw_lines) else ""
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
            snippet=snippet,
            fixable=rule.fixable,
            confidence=rule.confidence,
        )
    )


_EMPTY_HTML_RESET_RE = re.compile(r"^\s*(?:\"\"|''|``)\s*(?:[;,\n]|$)")


def scan_js_ts(file_path: str, source: str, raw_lines: list[str]) -> list[Finding]:
    """Run multi-line, comment-aware analysis on JS/TS source code."""
    no_comments = strip_js_comments_and_strings(source, strip_strings=False)
    code_only = strip_js_comments_and_strings(source, strip_strings=True)
    findings: list[Finding] = []

    for rule_id, pattern, text in (
        ("GEN-SEC-001", _EVAL_RE, code_only),
        ("GEN-SEC-002", _DOM_XSS_RE, code_only),
        ("JS-SEC-003", _PROTO_POLLUTION_RE, no_comments),
        ("JS-SEC-004", _REDOS_RE, no_comments),
        ("JS-BUG-001", _LOOSE_EQ_RE, code_only),
        ("GEN-SMELL-002", _CONSOLE_LOG_RE, code_only),
    ):
        for match in pattern.finditer(text):
            if rule_id == "GEN-SEC-002" and _EMPTY_HTML_RESET_RE.match(no_comments[match.end() : match.end() + 12]):
                continue
            line_no, col = _line_col_at(text, match.start())
            _add_match(findings, rule_id, file_path, line_no, col, raw_lines)

    code_lines = code_only.splitlines()
    in_async = False
    brace_depth = 0
    for idx, line in enumerate(code_lines, start=1):
        if _DEBUGGER_RE.match(line):
            _add_match(findings, "GEN-SMELL-001", file_path, idx, 1, raw_lines)

        if _ASYNC_FUNC_LINE_RE.search(line):
            in_async = True
            brace_depth = line.count("{") - line.count("}")
        elif in_async:
            brace_depth += line.count("{") - line.count("}")
            if _UNHANDLED_FETCH_RE.search(line):
                window = " ".join(code_lines[idx - 1 : min(len(code_lines), idx + 3)])
                if ".then(" not in window and ".catch(" not in window:
                    _add_match(findings, "JS-BUG-002", file_path, idx, 1, raw_lines)
            if brace_depth <= 0:
                in_async = False

    return findings
