"""Cross-file Python import graph analysis (circular import detection)."""

from __future__ import annotations

import ast
from pathlib import Path

from aicode.models import Finding
from aicode.rules.registry import RULES


def _module_name_for_path(rel_posix: str) -> str:
    clean = rel_posix[:-3] if rel_posix.endswith(".py") else rel_posix
    if clean.endswith("/__init__"):
        clean = clean[: -len("/__init__")]
    elif clean == "__init__":
        clean = ""
    if clean.startswith("src/"):
        clean = clean[len("src/") :]
    return clean.replace("/", ".")


def _is_type_checking_guard(test: ast.expr) -> bool:
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
        return True
    return False


def _iter_top_level_imports(
    stmts: list[ast.stmt],
) -> list[ast.Import | ast.ImportFrom]:
    imports: list[ast.Import | ast.ImportFrom] = []
    for stmt in stmts:
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            imports.append(stmt)
        elif isinstance(stmt, ast.If) and not _is_type_checking_guard(stmt.test):
            imports.extend(_iter_top_level_imports(stmt.body))
            imports.extend(_iter_top_level_imports(stmt.orelse))
        elif isinstance(stmt, ast.Try):
            imports.extend(_iter_top_level_imports(stmt.body))
            imports.extend(_iter_top_level_imports(stmt.orelse))
            imports.extend(_iter_top_level_imports(stmt.finalbody))
    return imports


def _resolve_import_targets(
    node: ast.Import | ast.ImportFrom,
    current_mod: str,
    is_pkg_init: bool,
    known_modules: set[str],
) -> list[str]:
    targets: list[str] = []
    if isinstance(node, ast.Import):
        for alias in node.names:
            mod = alias.name
            if mod in known_modules:
                targets.append(mod)
        return targets

    base_parts = current_mod.split(".") if current_mod else []
    if node.level > 0:
        if not is_pkg_init and base_parts:
            base_parts = base_parts[:-1]
        up = node.level - 1
        if up > 0:
            base_parts = base_parts[:-up] if up <= len(base_parts) else []
        prefix = ".".join(base_parts)
        mod_base = f"{prefix}.{node.module}" if (prefix and node.module) else (node.module or prefix)
    else:
        mod_base = node.module or ""

    if mod_base in known_modules:
        targets.append(mod_base)
    for alias in node.names:
        sub = f"{mod_base}.{alias.name}" if mod_base else alias.name
        if sub in known_modules:
            targets.append(sub)
    return targets


def detect_circular_imports(file_entries: list[tuple[Path, str]]) -> list[Finding]:
    """Build a module import graph across scanned Python files and report cycles."""
    py_entries = [(abs_p, rel) for abs_p, rel in file_entries if rel.endswith(".py")]
    if len(py_entries) < 2:
        return []

    mod_to_entry: dict[str, tuple[Path, str]] = {}
    for abs_p, rel in py_entries:
        mod = _module_name_for_path(rel)
        if mod:
            mod_to_entry[mod] = (abs_p, rel)

    known = set(mod_to_entry)
    edges: dict[str, list[tuple[str, int, str]]] = {mod: [] for mod in known}

    for mod, (abs_p, rel) in sorted(mod_to_entry.items()):
        try:
            source = abs_p.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(source, filename=rel)
        except (OSError, SyntaxError):
            continue
        lines = source.splitlines()
        is_init = rel.endswith("__init__.py")
        for imp in _iter_top_level_imports(tree.body):
            snippet = lines[imp.lineno - 1].rstrip() if 1 <= imp.lineno <= len(lines) else ""
            for target_mod in _resolve_import_targets(imp, mod, is_init, known):
                if target_mod != mod:
                    edges[mod].append((target_mod, imp.lineno, snippet))

    # 3-state DFS cycle detection
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    stack: list[str] = []
    seen_cycles: set[tuple[str, ...]] = set()
    findings: list[Finding] = []
    rule = RULES["PROJ-BUG-001"]

    def dfs(node: str) -> None:
        state[node] = 1
        stack.append(node)
        for neighbor, line_no, snippet in edges.get(node, []):
            n_state = state.get(neighbor, 0)
            if n_state == 0:
                dfs(neighbor)
            elif n_state == 1 and neighbor in stack:
                idx = stack.index(neighbor)
                cycle = stack[idx:]
                min_pos = cycle.index(min(cycle))
                canonical = tuple(cycle[min_pos:] + cycle[:min_pos])
                if canonical not in seen_cycles:
                    seen_cycles.add(canonical)
                    cycle_str = " -> ".join([*cycle, neighbor])
                    _, rel_path = mod_to_entry[node]
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            category=rule.category,
                            severity=rule.severity,
                            message=f"Circular import cycle detected: {cycle_str}",
                            file_path=rel_path,
                            line=line_no,
                            column=1,
                            snippet=snippet,
                            confidence=rule.confidence,
                        )
                    )
        stack.pop()
        state[node] = 2

    for mod in sorted(known):
        if state.get(mod, 0) == 0:
            dfs(mod)

    return findings
