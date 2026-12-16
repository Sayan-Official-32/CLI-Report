"""Safe, token- and AST-aware deterministic auto-fixers for simple findings."""

from __future__ import annotations

import ast
import io
import re
import tokenize
from collections import defaultdict
from pathlib import Path

from aicode.models import Finding, FixAction

_BARE_EXCEPT_RE = re.compile(r"^(\s*)except\s*:\s*(#.*)?$")
_JS_DEBUGGER_RE = re.compile(r"^\s*debugger\s*;?\s*$")
_SKIP_TOKENS = frozenset({tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.COMMENT, tokenize.ENCODING})


def _is_single_line_unused_import(line: str, unused_name: str) -> bool:
    stripped = line.strip()
    if "\\" in stripped or "(" in stripped:
        return False
    if stripped.startswith("import "):
        rest = stripped[len("import ") :].split("#", 1)[0].strip()
        if "," in rest:
            return False
        parts = [p.strip() for p in rest.split(" as ")]
        bound = parts[1] if len(parts) == 2 else parts[0].split(".")[0]
        return bound == unused_name
    if stripped.startswith("from "):
        rest = stripped.split(" import ", 1)
        if len(rest) != 2:
            return False
        imported = rest[1].split("#", 1)[0].strip()
        if "," in imported:
            return False
        parts = [p.strip() for p in imported.split(" as ")]
        bound = parts[1] if len(parts) == 2 else parts[0]
        return bound == unused_name
    return False


def _extract_unused_name(message: str) -> str | None:
    match = re.search(r"Imported name '([^']+)'", message)
    return match.group(1) if match else None


def _collect_none_compare_edits(source: str) -> dict[int, list[tuple[int, int, str]]]:
    """Return per-line (start_col, end_col, replacement) spans for `== None` / `!= None`."""
    edits: dict[int, list[tuple[int, int, str]]] = defaultdict(list)
    try:
        tokens = [
            tok
            for tok in tokenize.generate_tokens(io.StringIO(source).readline)
            if tok.type not in _SKIP_TOKENS
        ]
    except tokenize.TokenError:
        return edits

    for idx, tok in enumerate(tokens):
        if tok.type != tokenize.OP or tok.string not in {"==", "!="}:
            continue
        if tok.start[0] != tok.end[0]:
            continue
        prev_tok = tokens[idx - 1] if idx > 0 else None
        next_tok = tokens[idx + 1] if idx + 1 < len(tokens) else None
        is_right_none = (
            next_tok is not None
            and next_tok.type == tokenize.NAME
            and next_tok.string == "None"
            and next_tok.start[0] == tok.start[0]
        )
        is_left_none = (
            prev_tok is not None
            and prev_tok.type == tokenize.NAME
            and prev_tok.string == "None"
            and prev_tok.end[0] == tok.start[0]
        )
        if is_right_none or is_left_none:
            rep = "is" if tok.string == "==" else "is not"
            edits[tok.start[0]].append((tok.start[1], tok.end[1], rep))
    return edits


def _apply_column_spans(line: str, spans: list[tuple[int, int, str]]) -> str:
    """Apply non-overlapping character-column edits right-to-left on a single line."""
    updated = line
    for start_col, end_col, rep in sorted(spans, key=lambda s: s[0], reverse=True):
        prefix = " " if start_col > 0 and not updated[start_col - 1].isspace() else ""
        suffix = " " if end_col < len(updated) and not updated[end_col].isspace() else ""
        updated = f"{updated[:start_col]}{prefix}{rep}{suffix}{updated[end_col:]}"
    return updated


def _collect_yaml_load_spans(source: str) -> dict[int, list[tuple[int, int, str]]]:
    """Return per-line UTF-8-safe character spans for single-arg `yaml.load(...)` calls."""
    spans: dict[int, list[tuple[int, int, str]]] = defaultdict(list)
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return spans

    lines = source.splitlines()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id == "yaml"
            and func.attr == "load"
        ):
            continue
        if len(node.args) != 1 or node.keywords:
            continue
        end_col = getattr(func, "end_col_offset", None)
        end_line = getattr(func, "end_lineno", None)
        if end_col is None or end_line != func.lineno:
            continue
        raw_line_bytes = lines[func.lineno - 1].encode("utf-8")
        start_char = len(raw_line_bytes[: func.col_offset].decode("utf-8"))
        end_char = len(raw_line_bytes[:end_col].decode("utf-8"))
        spans[func.lineno].append((start_char, end_char, "yaml.safe_load"))
    return spans


def _apply_yaml_spans(line: str, spans: list[tuple[int, int, str]]) -> str:
    updated = line
    for start_col, end_col, rep in sorted(spans, key=lambda s: s[0], reverse=True):
        updated = f"{updated[:start_col]}{rep}{updated[end_col:]}"
    return updated


def _fix_single_file(
    abs_path: Path,
    file_findings: list[Finding],
    dry_run: bool,
) -> list[FixAction]:
    try:
        original_text = abs_path.read_text(encoding="utf-8")
    except OSError:
        return []

    is_python = abs_path.suffix.lower() == ".py"
    none_edits = _collect_none_compare_edits(original_text) if is_python else {}
    yaml_edits = _collect_yaml_load_spans(original_text) if is_python else {}

    had_trailing_newline = original_text.endswith("\n")
    lines = original_text.splitlines()
    modified = False
    candidate_actions: list[tuple[Finding, str]] = []

    for finding in sorted(file_findings, key=lambda f: f.line, reverse=True):
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            continue
        line = lines[idx]

        if finding.rule_id == "PY-BUG-003" and finding.line in none_edits:
            new_line = _apply_column_spans(line, none_edits[finding.line])
            if new_line != line:
                lines[idx] = new_line
                modified = True
                candidate_actions.append((finding, "Replaced ==/!= None with is/is not None"))
        elif finding.rule_id == "PY-BUG-002":
            match = _BARE_EXCEPT_RE.match(line)
            if match:
                indent = match.group(1)
                comment = f"  {match.group(2)}" if match.group(2) else ""
                lines[idx] = f"{indent}except Exception:{comment}"
                modified = True
                candidate_actions.append((finding, "Replaced bare except: with except Exception:"))
        elif finding.rule_id == "PY-SEC-004" and finding.line in yaml_edits:
            new_line = _apply_yaml_spans(line, yaml_edits[finding.line])
            if new_line != line:
                lines[idx] = new_line
                modified = True
                candidate_actions.append((finding, "Replaced yaml.load() with yaml.safe_load()"))
        elif finding.rule_id == "PY-SMELL-001":
            unused_name = _extract_unused_name(finding.message)
            if unused_name and _is_single_line_unused_import(line, unused_name):
                del lines[idx]
                modified = True
                candidate_actions.append((finding, f"Removed unused import '{unused_name}'"))
        elif finding.rule_id == "GEN-SMELL-001" and _JS_DEBUGGER_RE.match(line):
            del lines[idx]
            modified = True
            candidate_actions.append((finding, "Removed leftover debugger statement"))

    if not modified:
        return []

    suffix = "\n" if had_trailing_newline and lines else ""
    new_text = "\n".join(lines) + suffix

    if is_python:
        try:
            ast.parse(new_text, filename=str(abs_path))
        except SyntaxError:
            return []

    if not dry_run:
        abs_path.write_text(new_text, encoding="utf-8")

    actions: list[FixAction] = []
    for finding, desc in reversed(candidate_actions):
        if not dry_run:
            finding.fixed = True
        actions.append(
            FixAction(
                file_path=finding.file_path,
                line=finding.line,
                rule_id=finding.rule_id,
                description=desc,
                applied=not dry_run,
            )
        )
    return actions


def apply_fixes(
    root: Path,
    findings: list[Finding],
    dry_run: bool = False,
) -> list[FixAction]:
    """Apply safe deterministic auto-fixes for fixable findings."""
    by_file: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        if finding.fixable and not finding.fixed:
            by_file[finding.file_path].append(finding)

    actions: list[FixAction] = []
    base = root.resolve()
    for rel_path, file_findings in sorted(by_file.items()):
        abs_path = base if base.is_file() else base / rel_path
        if abs_path.is_file():
            actions.extend(_fix_single_file(abs_path, file_findings, dry_run=dry_run))
    return actions
