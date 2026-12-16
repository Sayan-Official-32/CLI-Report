"""Deeper Python AST control-flow, bug, and resource-safety rules."""

from __future__ import annotations

import ast

from aicode.models import Finding
from aicode.rules.registry import RULES

_RESOURCE_FUNCS = frozenset({"open"})
_RESOURCE_ATTRS = frozenset({("sqlite3", "connect"), ("socket", "socket")})
_MUTATING_METHODS = frozenset({"append", "extend", "insert", "pop", "remove", "clear", "sort", "add", "discard", "update"})
_ASYNC_SCHEDULERS = frozenset({"gather", "create_task", "ensure_future", "wait_for", "shield", "run", "as_completed", "wait"})


def _snippet(lines: list[str], line_no: int) -> str:
    return lines[line_no - 1].rstrip() if 1 <= line_no <= len(lines) else ""


def _finding(
    rule_id: str,
    file_path: str,
    node: ast.AST,
    lines: list[str],
    detail: str | None = None,
) -> Finding:
    rule = RULES[rule_id]
    line = getattr(node, "lineno", 1)
    col = getattr(node, "col_offset", 0) + 1
    return Finding(
        rule_id=rule.rule_id,
        rule_name=rule.name,
        category=rule.category,
        severity=rule.severity,
        message=detail or rule.description,
        file_path=file_path,
        line=line,
        column=col,
        snippet=_snippet(lines, line),
        fixable=rule.fixable,
        confidence=rule.confidence,
    )


def _is_non_empty_literal(expr: ast.expr) -> bool:
    if isinstance(expr, ast.Constant):
        if isinstance(expr.value, (str, bytes)):
            return len(expr.value) > 0
        if isinstance(expr.value, bool):
            return expr.value is True
        if isinstance(expr.value, (int, float)):
            return expr.value != 0
    if isinstance(expr, (ast.Tuple, ast.List, ast.Dict, ast.Set)):
        elts = expr.keys if isinstance(expr, ast.Dict) else expr.elts
        return len(elts) > 0
    return False


def _target_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            names.add(child.id)
    return names


def _check_finally_jumps(
    stmts: list[ast.stmt],
    file_path: str,
    lines: list[str],
    findings: list[Finding],
    in_inner_loop: bool = False,
) -> None:
    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(stmt, ast.Return):
            findings.append(_finding("PY-BUG-009", file_path, stmt, lines))
        elif isinstance(stmt, (ast.Break, ast.Continue)) and not in_inner_loop:
            findings.append(_finding("PY-BUG-009", file_path, stmt, lines))
        loop_flag = in_inner_loop or isinstance(stmt, (ast.For, ast.AsyncFor, ast.While))
        for attr in ("body", "orelse", "finalbody"):
            sub = getattr(stmt, attr, None)
            if isinstance(sub, list) and sub:
                _check_finally_jumps(sub, file_path, lines, findings, loop_flag)
        for handler in getattr(stmt, "handlers", []) or []:
            if getattr(handler, "body", None):
                _check_finally_jumps(handler.body, file_path, lines, findings, loop_flag)


def _check_loop_closures(
    loop_node: ast.For | ast.AsyncFor,
    file_path: str,
    lines: list[str],
    findings: list[Finding],
) -> None:
    loop_vars = {n for n in _target_names(loop_node.target) if n != "_"}
    if not loop_vars:
        return

    for child in ast.walk(loop_node):
        if isinstance(child, ast.Lambda):
            param_names = {a.arg for a in child.args.posonlyargs + child.args.args + child.args.kwonlyargs}
            used_in_body = {
                n.id for n in ast.walk(child.body) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
            }
            captured = (loop_vars & used_in_body) - param_names
            if captured:
                names = ", ".join(sorted(captured))
                findings.append(
                    _finding(
                        "PY-BUG-010",
                        file_path,
                        child,
                        lines,
                        f"Lambda inside loop captures loop variable '{names}' lazily.",
                    )
                )


def _check_loop_mutations(
    loop_node: ast.For,
    file_path: str,
    lines: list[str],
    findings: list[Finding],
) -> None:
    if not isinstance(loop_node.iter, ast.Name):
        return
    container = loop_node.iter.id
    body = loop_node.body
    for idx, stmt in enumerate(body):
        # Allow mutation immediately followed by break/return in the same block
        next_exits = idx + 1 < len(body) and isinstance(body[idx + 1], (ast.Break, ast.Return))
        if next_exits:
            continue
        for sub in ast.walk(stmt):
            if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                if (
                    isinstance(sub.func.value, ast.Name)
                    and sub.func.value.id == container
                    and sub.func.attr in _MUTATING_METHODS
                ):
                    findings.append(
                        _finding(
                            "PY-BUG-011",
                            file_path,
                            sub,
                            lines,
                            f"Collection '{container}' mutated via .{sub.func.attr}() while iterating over it.",
                        )
                    )
            elif isinstance(sub, ast.Delete):
                for target in sub.targets:
                    if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
                        if target.value.id == container:
                            findings.append(
                                _finding(
                                    "PY-BUG-011",
                                    file_path,
                                    sub,
                                    lines,
                                    f"Collection '{container}' mutated via del while iterating over it.",
                                )
                            )


def _collect_with_and_closed_calls(node: ast.AST) -> tuple[set[int], set[str]]:
    safe_call_ids: set[int] = set()
    closed_vars: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, (ast.With, ast.AsyncWith)):
            for item in child.items:
                if isinstance(item.context_expr, ast.Call):
                    safe_call_ids.add(id(item.context_expr))
        elif isinstance(child, ast.Return) and isinstance(child.value, ast.Call):
            safe_call_ids.add(id(child.value))
        elif isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute):
            if child.func.attr == "enter_context" and child.args and isinstance(child.args[0], ast.Call):
                safe_call_ids.add(id(child.args[0]))
            elif child.func.attr == "close" and isinstance(child.func.value, ast.Name):
                closed_vars.add(child.func.value.id)
    return safe_call_ids, closed_vars


def _is_resource_call(call: ast.Call) -> bool:
    if isinstance(call.func, ast.Name) and call.func.id in _RESOURCE_FUNCS:
        return True
    if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
        return (call.func.value.id, call.func.attr) in _RESOURCE_ATTRS
    return False


def _check_unclosed_resources(
    scope: ast.AST,
    file_path: str,
    lines: list[str],
    findings: list[Finding],
) -> None:
    safe_ids, closed_vars = _collect_with_and_closed_calls(scope)
    body = getattr(scope, "body", [])
    for stmt in body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for sub in ast.walk(stmt):
            if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(sub, (ast.Assign, ast.AnnAssign)) and isinstance(sub.value, ast.Call):
                if _is_resource_call(sub.value) and id(sub.value) not in safe_ids:
                    targets = sub.targets if isinstance(sub, ast.Assign) else [sub.target]
                    assigned = {t.id for t in targets if isinstance(t, ast.Name)}
                    if not (assigned & closed_vars):
                        findings.append(_finding("PY-BUG-012", file_path, sub.value, lines))
            elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                if isinstance(sub.func.value, ast.Call) and _is_resource_call(sub.func.value):
                    if id(sub.func.value) not in safe_ids:
                        findings.append(_finding("PY-BUG-012", file_path, sub.func.value, lines))


def _record_branch_bindings(stmts: list[ast.stmt], defined: set[str], maybe_unbound: dict[str, ast.If], if_node: ast.If) -> None:
    ends_in_exit = bool(stmts) and isinstance(stmts[-1], (ast.Return, ast.Raise))
    if ends_in_exit:
        return
    for sub in stmts:
        if isinstance(sub, ast.Assign):
            for target in sub.targets:
                if isinstance(target, ast.Name) and target.id not in defined:
                    maybe_unbound.setdefault(target.id, if_node)
        elif isinstance(sub, ast.AnnAssign) and sub.value is not None:
            if isinstance(sub.target, ast.Name) and sub.target.id not in defined:
                maybe_unbound.setdefault(sub.target.id, if_node)


def _has_terminal_else(if_node: ast.If) -> bool:
    cur = if_node
    while cur.orelse:
        if len(cur.orelse) == 1 and isinstance(cur.orelse[0], ast.If):
            cur = cur.orelse[0]
        else:
            return True
    return False


def _collect_conditional_branch_bindings(
    if_node: ast.If,
    defined: set[str],
    maybe_unbound: dict[str, ast.If],
) -> None:
    if _has_terminal_else(if_node):
        return
    cur: ast.If | None = if_node
    while cur is not None:
        _record_branch_bindings(cur.body, defined, maybe_unbound, cur)
        if len(cur.orelse) == 1 and isinstance(cur.orelse[0], ast.If):
            cur = cur.orelse[0]
        else:
            cur = None


def _check_conditional_unbound(
    func: ast.FunctionDef | ast.AsyncFunctionDef,
    file_path: str,
    lines: list[str],
    findings: list[Finding],
) -> None:
    defined = {a.arg for a in func.args.posonlyargs + func.args.args + func.args.kwonlyargs}
    if func.args.vararg:
        defined.add(func.args.vararg.arg)
    if func.args.kwarg:
        defined.add(func.args.kwarg.arg)

    maybe_unbound: dict[str, ast.If] = {}
    for stmt in func.body:
        if not isinstance(stmt, ast.If):
            for sub in ast.walk(stmt):
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                if isinstance(sub, ast.NamedExpr) and isinstance(sub.target, ast.Name):
                    defined.add(sub.target.id)
                    maybe_unbound.pop(sub.target.id, None)
                elif isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
                    if sub.id in maybe_unbound and sub.id not in defined:
                        findings.append(
                            _finding(
                                "PY-BUG-014",
                                file_path,
                                sub,
                                lines,
                                f"Variable '{sub.id}' may be unbound if the 'if' branch at line {maybe_unbound[sub.id].lineno} is skipped.",
                            )
                        )
                        maybe_unbound.pop(sub.id, None)
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        defined.add(target.id)
                        maybe_unbound.pop(target.id, None)
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                for name in _target_names(stmt.target):
                    defined.add(name)
                    maybe_unbound.pop(name, None)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    if item.optional_vars is not None:
                        for name in _target_names(item.optional_vars):
                            defined.add(name)
                            maybe_unbound.pop(name, None)
            elif isinstance(stmt, (ast.Global, ast.Nonlocal)):
                defined.update(stmt.names)
            continue

        for sub in ast.walk(stmt.test):
            if isinstance(sub, ast.NamedExpr) and isinstance(sub.target, ast.Name):
                defined.add(sub.target.id)
                maybe_unbound.pop(sub.target.id, None)
            elif isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load) and sub.id in maybe_unbound:
                if sub.id not in defined:
                    findings.append(
                        _finding(
                            "PY-BUG-014",
                            file_path,
                            sub,
                            lines,
                            f"Variable '{sub.id}' may be unbound if the 'if' branch at line {maybe_unbound[sub.id].lineno} is skipped.",
                        )
                    )
                    maybe_unbound.pop(sub.id, None)

        _collect_conditional_branch_bindings(stmt, defined, maybe_unbound)


class _FlowVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str, lines: list[str], async_funcs: set[str]) -> None:
        self.file_path = file_path
        self.lines = lines
        self.async_funcs = async_funcs
        self.findings: list[Finding] = []
        self._in_async = False
        self._awaited_calls: set[int] = set()

    def _check_condition(self, test: ast.expr) -> None:
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
            for val in test.values:
                if _is_non_empty_literal(val):
                    self.findings.append(_finding("PY-BUG-007", self.file_path, test, self.lines))
                    break

    def visit_If(self, node: ast.If) -> None:
        self._check_condition(node.test)
        if node.body and node.orelse and len(node.body) == len(node.orelse):
            if [ast.dump(s) for s in node.body] == [ast.dump(s) for s in node.orelse]:
                self.findings.append(
                    _finding(
                        "PY-BUG-016",
                        self.file_path,
                        node,
                        self.lines,
                        "Identical code in both 'if' and 'else' branches.",
                    )
                )
        self.generic_visit(node)

    def visit_While(self, node: ast.While) -> None:
        self._check_condition(node.test)
        self.generic_visit(node)

    def visit_IfExp(self, node: ast.IfExp) -> None:
        self._check_condition(node.test)
        self.generic_visit(node)

    def visit_Assert(self, node: ast.Assert) -> None:
        if isinstance(node.test, ast.Tuple) and len(node.test.elts) > 0:
            self.findings.append(_finding("PY-BUG-008", self.file_path, node, self.lines))
        self.generic_visit(node)

    def visit_Try(self, node: ast.Try) -> None:
        if node.finalbody:
            _check_finally_jumps(node.finalbody, self.file_path, self.lines, self.findings)
        seen_broad = False
        for handler in node.handlers:
            if isinstance(handler.type, ast.Name) and handler.type.id in {"Exception", "BaseException"}:
                seen_broad = True
            elif seen_broad and handler.type is not None:
                self.findings.append(_finding("PY-BUG-013", self.file_path, handler, self.lines))
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        _check_loop_closures(node, self.file_path, self.lines, self.findings)
        _check_loop_mutations(node, self.file_path, self.lines, self.findings)
        self.generic_visit(node)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        _check_loop_closures(node, self.file_path, self.lines, self.findings)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Name):
            if node.targets[0].id == node.value.id:
                self.findings.append(
                    _finding(
                        "PY-BUG-016",
                        self.file_path,
                        node,
                        self.lines,
                        f"Self-assignment '{node.targets[0].id} = {node.value.id}' has no effect.",
                    )
                )
        self.generic_visit(node)

    def visit_Await(self, node: ast.Await) -> None:
        if isinstance(node.value, ast.Call):
            self._awaited_calls.add(id(node.value))
        self.generic_visit(node)

    def _collect_safe_coroutine_calls(self, func: ast.AsyncFunctionDef) -> set[int]:
        """Identify coroutine calls directly awaited, scheduled, or stored and awaited."""
        safe_ids: set[int] = set()
        awaited_or_scheduled_vars: set[str] = set()
        for sub in ast.walk(func):
            if isinstance(sub, ast.Await):
                if isinstance(sub.value, ast.Call):
                    safe_ids.add(id(sub.value))
                elif isinstance(sub.value, ast.Name):
                    awaited_or_scheduled_vars.add(sub.value.id)
            elif isinstance(sub, ast.Call):
                fn = sub.func
                attr_name = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else None)
                if attr_name in _ASYNC_SCHEDULERS:
                    for arg in sub.args:
                        if isinstance(arg, ast.Call):
                            safe_ids.add(id(arg))
                        elif isinstance(arg, ast.Name):
                            awaited_or_scheduled_vars.add(arg.id)
        for sub in ast.walk(func):
            if isinstance(sub, ast.Assign) and isinstance(sub.value, ast.Call):
                if any(isinstance(t, ast.Name) and t.id in awaited_or_scheduled_vars for t in sub.targets):
                    safe_ids.add(id(sub.value))
        return safe_ids

    def visit_Call(self, node: ast.Call) -> None:
        if self._in_async and isinstance(node.func, ast.Name) and node.func.id in self.async_funcs:
            if id(node) not in self._awaited_calls:
                self.findings.append(
                    _finding(
                        "PY-BUG-015",
                        self.file_path,
                        node,
                        self.lines,
                        f"Async function '{node.func.id}()' called without 'await'.",
                    )
                )
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        _check_unclosed_resources(node, self.file_path, self.lines, self.findings)
        _check_conditional_unbound(node, self.file_path, self.lines, self.findings)
        prev = self._in_async
        self._in_async = False
        self.generic_visit(node)
        self._in_async = prev

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        _check_unclosed_resources(node, self.file_path, self.lines, self.findings)
        _check_conditional_unbound(node, self.file_path, self.lines, self.findings)
        prev = self._in_async
        prev_awaited = self._awaited_calls
        self._in_async = True
        self._awaited_calls = prev_awaited | self._collect_safe_coroutine_calls(node)
        self.generic_visit(node)
        self._in_async = prev
        self._awaited_calls = prev_awaited


def scan_python_flow(file_path: str, tree: ast.Module, lines: list[str]) -> list[Finding]:
    """Run deeper Python control-flow, resource, and pitfall rules on a parsed AST."""
    async_funcs = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.AsyncFunctionDef)
    }
    visitor = _FlowVisitor(file_path, lines, async_funcs)
    _check_unclosed_resources(tree, file_path, lines, visitor.findings)
    visitor.visit(tree)
    return visitor.findings
