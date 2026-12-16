"""Safe deterministic auto-fixers for simple static analysis findings."""

from __future__ import annotations

import ast
import re
from collections import defaultdict
from pathlib import Path

from aicode.models import Finding, FixAction

_EQ_NONE_RE = re.compile(r"(\S)\s*==\s*None\b")
_NE_NONE_RE = re.compile(r"(\S)\s*!=\s*None\b")
_BARE_EXCEPT_RE = re.compile(r"^(\s*)except\s*:\s*(#.*)?$")
_SINGLE_YAML_LOAD_RE = re.compile(r"\byaml\.load\(\s*([^,()]+?)\s*\)")
_JS_DEBUGGER_RE = re.compile(r"^\s*debugger\s*;?\s*$")


def _is_single_line_unused_import(line: str, unused_name: str) -> bool:
    stripped = line.strip()
    if "\\" in stripped or "(" in stripped:
        return False
    if stripped.startswith("import "):
        # Handle simple single-module import: `import os` or `import os as operating_sys`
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


def apply_fixes(
    root: Path,
    findings: list[Finding],
    dry_run: bool = False,
) -> list[FixAction]:
    """Apply safe deterministic auto-fixes for fixable findings.

    Validates modified Python files with ast.parse before writing to disk.
    """
    by_file: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        if finding.fixable and not finding.fixed:
            by_file[finding.file_path].append(finding)

    actions: list[FixAction] = []
    base = root.resolve()

    for rel_path, file_findings in sorted(by_file.items()):
        abs_path = base if base.is_file() else base / rel_path
        if not abs_path.is_file():
            continue

        try:
            original_text = abs_path.read_text(encoding="utf-8")
        except OSError:
            continue

        had_trailing_newline = original_text.endswith("\n")
        lines = original_text.splitlines()
        modified = False
        candidate_actions: list[tuple[Finding, str]] = []

        # Process from bottom to top so line deletions don't shift earlier line numbers
        for finding in sorted(file_findings, key=lambda f: f.line, reverse=True):
            idx = finding.line - 1
            if not (0 <= idx < len(lines)):
                continue
            line = lines[idx]

            if finding.rule_id == "PY-BUG-003":
                new_line = _EQ_NONE_RE.sub(r"\1 is None", line)
                new_line = _NE_NONE_RE.sub(r"\1 is not None", new_line)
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

            elif finding.rule_id == "PY-SEC-004":
                new_line = _SINGLE_YAML_LOAD_RE.sub(r"yaml.safe_load(\1)", line)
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

            elif finding.rule_id == "GEN-SMELL-001":
                if _JS_DEBUGGER_RE.match(line):
                    del lines[idx]
                    modified = True
                    candidate_actions.append((finding, "Removed leftover debugger statement"))

        if not modified:
            continue

        suffix = "\n" if had_trailing_newline and lines else ""
        new_text = "\n".join(lines) + suffix

        # Safety check: never write invalid Python syntax
        if abs_path.suffix.lower() == ".py":
            try:
                ast.parse(new_text, filename=str(abs_path))
            except SyntaxError:
                continue

        if not dry_run:
            abs_path.write_text(new_text, encoding="utf-8")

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
