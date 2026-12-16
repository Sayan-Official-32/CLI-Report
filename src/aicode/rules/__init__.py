"""Rule execution entrypoints."""

from __future__ import annotations

import ast
from pathlib import Path

from aicode.models import Finding
from aicode.rules.dedup import deduplicate_findings
from aicode.rules.generic_text import scan_generic_text
from aicode.rules.js_ts import scan_js_ts
from aicode.rules.project_graph import detect_circular_imports
from aicode.rules.python_ast import scan_python_ast
from aicode.rules.python_flow import scan_python_flow
from aicode.rules.python_taint import scan_python_taint
from aicode.rules.registry import RULES, get_rule, list_rules
from aicode.rules.secrets import scan_secrets
from aicode.rules.supply_chain import scan_supply_chain
from aicode.rules.suppression import filter_suppressed_findings

_JS_EXTS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})


def run_rules_on_file(abs_path: Path, rel_path: str) -> list[Finding]:
    """Read a file and execute all applicable static analysis rules."""
    source = abs_path.read_text(encoding="utf-8", errors="replace")
    lines = source.splitlines()
    ext = abs_path.suffix.lower()

    findings: list[Finding] = []
    findings.extend(scan_secrets(rel_path, lines))

    if ext == ".py":
        try:
            tree = ast.parse(source, filename=rel_path)
        except SyntaxError:
            tree = None
        if tree is not None:
            findings.extend(scan_python_ast(rel_path, source, lines, tree=tree))
            findings.extend(scan_python_flow(rel_path, tree, lines))
            findings.extend(scan_python_taint(rel_path, tree, lines))
    elif ext in _JS_EXTS:
        findings.extend(scan_js_ts(rel_path, source, lines))

    findings.extend(scan_generic_text(rel_path, lines))
    findings.extend(scan_supply_chain(rel_path, source, lines))

    findings = deduplicate_findings(filter_suppressed_findings(findings, lines))
    findings.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line, f.column, f.rule_id))
    return findings


__all__ = [
    "RULES",
    "detect_circular_imports",
    "get_rule",
    "list_rules",
    "run_rules_on_file",
]
