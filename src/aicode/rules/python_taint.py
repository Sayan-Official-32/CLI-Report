"""Lightweight intra-function taint tracking for Python security sinks."""

from __future__ import annotations

import ast

from aicode.models import Finding
from aicode.rules.registry import RULES

_TAINT_ATTR_ROOTS = frozenset({"request", "websocket", "sys"})
_TAINT_ATTR_NAMES = frozenset({"args", "form", "values", "json", "data", "cookies", "headers", "argv"})
_SANITIZER_FUNCS = frozenset({"int", "float", "bool", "len"})
_SANITIZER_ATTRS = frozenset({("shlex", "quote"), ("html", "escape"), ("os.path", "basename"), ("path", "basename")})
_SQL_METHODS = frozenset({"execute", "executemany", "executescript", "raw"})


def _snippet(lines: list[str], line_no: int) -> str:
    return lines[line_no - 1].rstrip() if 1 <= line_no <= len(lines) else ""


def _call_parts(call: ast.Call) -> tuple[str | None, str | None]:
    if isinstance(call.func, ast.Name):
        return None, call.func.id
    if isinstance(call.func, ast.Attribute):
        owner = call.func.value.id if isinstance(call.func.value, ast.Name) else None
        return owner, call.func.attr
    return None, None


def _is_sanitizer_call(expr: ast.expr) -> bool:
    if not isinstance(expr, ast.Call):
        return False
    owner, name = _call_parts(expr)
    if owner is None and name in _SANITIZER_FUNCS:
        return True
    return (owner, name) in _SANITIZER_ATTRS


def _expr_uses_tainted(expr: ast.expr, tainted: dict[str, str]) -> str | None:
    """Return origin description if expr depends on any tainted variable."""
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Name) and sub.id in tainted:
            return tainted[sub.id]
    return None


def _is_direct_taint_source(expr: ast.expr) -> str | None:
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Call):
            owner, name = _call_parts(sub)
            if owner is None and name == "input":
                return "input()"
            if owner == "request" and name in {"get_json", "get_data"}:
                return f"request.{name}()"
        elif isinstance(sub, ast.Attribute):
            if isinstance(sub.value, ast.Name) and sub.value.id in _TAINT_ATTR_ROOTS:
                if sub.attr in _TAINT_ATTR_NAMES:
                    return f"{sub.value.id}.{sub.attr}"
    return None


def _has_shell_true(call: ast.Call) -> bool:
    return any(
        kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
        for kw in call.keywords
    )


def _check_tainted_sink(
    call: ast.Call,
    tainted: dict[str, str],
) -> tuple[str, str] | None:
    """Return (sink_name, taint_origin) if a tainted variable reaches a dangerous sink."""
    owner, name = _call_parts(call)
    if not call.args:
        return None

    first_arg = call.args[0]
    origin = _expr_uses_tainted(first_arg, tainted)
    if origin is None:
        return None

    if owner is None and name in {"eval", "exec"}:
        return f"{name}()", origin
    if owner == "os" and name in {"system", "popen"}:
        return f"os.{name}()", origin
    if owner == "subprocess" and _has_shell_true(call):
        return f"subprocess.{name}(..., shell=True)", origin
    if name in _SQL_METHODS:
        return f".{name}()", origin
    if owner in {"pickle", "cPickle"} and name == "loads":
        return f"{owner}.loads()", origin
    if owner == "yaml" and name == "load":
        return "yaml.load()", origin
    if owner is None and name == "open":
        return "open()", origin
    return None


def _scan_function_taint(
    func: ast.FunctionDef | ast.AsyncFunctionDef,
    file_path: str,
    lines: list[str],
    findings: list[Finding],
) -> None:
    tainted: dict[str, str] = {}
    rule = RULES["PY-TAINT-001"]

    def walk_stmts(stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue

            # Check sinks inside expressions on this statement before updating assignments
            for sub in ast.walk(stmt):
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                if isinstance(sub, ast.Call):
                    hit = _check_tainted_sink(sub, tainted)
                    if hit is not None:
                        sink_name, origin = hit
                        findings.append(
                            Finding(
                                rule_id=rule.rule_id,
                                rule_name=rule.name,
                                category=rule.category,
                                severity=rule.severity,
                                message=f"Tainted data from {origin} flows into dangerous sink {sink_name}.",
                                file_path=file_path,
                                line=sub.lineno,
                                column=sub.col_offset + 1,
                                snippet=_snippet(lines, sub.lineno),
                                confidence=rule.confidence,
                                evidence={"taint_origin": origin, "sink": sink_name},
                            )
                        )

            if isinstance(stmt, ast.Assign):
                if _is_sanitizer_call(stmt.value):
                    for t in stmt.targets:
                        if isinstance(t, ast.Name):
                            tainted.pop(t.id, None)
                else:
                    src_origin = _is_direct_taint_source(stmt.value) or _expr_uses_tainted(stmt.value, tainted)
                    for t in stmt.targets:
                        if isinstance(t, ast.Name):
                            if src_origin is not None:
                                tainted[t.id] = f"'{t.id}' ({src_origin} at line {stmt.lineno})"
                            else:
                                tainted.pop(t.id, None)

            for attr in ("body", "orelse", "finalbody"):
                sub_stmts = getattr(stmt, attr, None)
                if isinstance(sub_stmts, list) and sub_stmts:
                    walk_stmts(sub_stmts)
            for handler in getattr(stmt, "handlers", []) or []:
                if getattr(handler, "body", None):
                    walk_stmts(handler.body)

    walk_stmts(func.body)


def scan_python_taint(file_path: str, tree: ast.Module, lines: list[str]) -> list[Finding]:
    """Trace intra-function taint flow from untrusted sources to security sinks."""
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _scan_function_taint(node, file_path, lines, findings)
    return findings
