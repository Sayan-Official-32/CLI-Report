"""AST-based static analysis rules for Python source files."""

from __future__ import annotations

import ast

from aicode.models import Finding
from aicode.rules.registry import RULES

_CONTROL_FLOW_NODES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith)
_TERMINAL_NODES = (ast.Return, ast.Raise, ast.Break, ast.Continue)
_SQL_METHODS = frozenset({"execute", "executemany", "executescript", "raw"})
_SQL_KEYWORDS = ("select ", "insert ", "update ", "delete ", "drop ", "alter ", "create ", "replace ", "merge ", "truncate ", "pragma ")
_DB_RECEIVER_HINTS = ("cursor", "cur", "db", "conn", "session", "engine", "sqlite", "sql", "tx", "dao", "repo")
_HTTP_CLIENTS = frozenset({"requests", "httpx"})
_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "request"})


def _get_snippet(lines: list[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].rstrip()
    return ""


def _make_finding(
    rule_id: str,
    file_path: str,
    line: int,
    col: int,
    lines: list[str],
    detail: str | None = None,
) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule.rule_id,
        rule_name=rule.name,
        category=rule.category,
        severity=rule.severity,
        message=detail or rule.description,
        file_path=file_path,
        line=line,
        column=max(1, col + 1),
        snippet=_get_snippet(lines, line),
        fixable=rule.fixable,
        confidence=rule.confidence,
    )


def _call_name(node: ast.Call) -> tuple[str | None, str | None]:
    """Return (object_or_module_name, func_or_attr_name)."""
    func = node.func
    if isinstance(func, ast.Name):
        return None, func.id
    if isinstance(func, ast.Attribute):
        owner = func.value.id if isinstance(func.value, ast.Name) else None
        return owner, func.attr
    return None, None


def _extract_string_fragments(expr: ast.expr) -> list[str]:
    fragments: list[str] = []
    for node in ast.walk(expr):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            fragments.append(node.value)
    return fragments


def _is_dynamic_sql_expr(expr: ast.expr, owner: str | None = None) -> bool:
    is_dynamic = False
    if isinstance(expr, ast.JoinedStr):
        is_dynamic = any(
            isinstance(v, ast.FormattedValue) and not isinstance(v.value, ast.Constant)
            for v in expr.values
        )
    elif isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Mod, ast.Add)):
        has_str = any(isinstance(n, ast.Constant) and isinstance(n.value, str) for n in ast.walk(expr))
        is_dynamic = has_str
    elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute):
        is_dynamic = expr.func.attr == "format"

    if not is_dynamic:
        return False

    text_lower = " ".join(_extract_string_fragments(expr)).lower()
    if any(kw in text_lower for kw in _SQL_KEYWORDS):
        return True
    owner_lower = (owner or "").lower()
    return any(hint in owner_lower for hint in _DB_RECEIVER_HINTS)


def _has_keyword(call: ast.Call, name: str, expected_bool: bool | None = None) -> bool:
    for kw in call.keywords:
        if kw.arg == name:
            if expected_bool is None:
                return True
            if isinstance(kw.value, ast.Constant) and kw.value.value is expected_bool:
                return True
    return False


def _max_nesting_depth(stmts: list[ast.stmt], current_depth: int = 0) -> int:
    max_depth = current_depth
    for stmt in stmts:
        if isinstance(stmt, _CONTROL_FLOW_NODES):
            nested_depth = current_depth + 1
            max_depth = max(max_depth, nested_depth)
            for child_body in _iter_child_bodies(stmt):
                max_depth = max(max_depth, _max_nesting_depth(child_body, nested_depth))
    return max_depth


def _iter_child_bodies(node: ast.stmt) -> list[list[ast.stmt]]:
    bodies: list[list[ast.stmt]] = []
    for attr in ("body", "orelse", "finalbody"):
        val = getattr(node, attr, None)
        if isinstance(val, list) and val:
            bodies.append(val)
    handlers = getattr(node, "handlers", None)
    if isinstance(handlers, list):
        for handler in handlers:
            if getattr(handler, "body", None):
                bodies.append(handler.body)
    return bodies


def _check_unreachable_in_block(
    stmts: list[ast.stmt],
    file_path: str,
    lines: list[str],
    findings: list[Finding],
) -> None:
    terminated = False
    for stmt in stmts:
        if terminated:
            findings.append(_make_finding("PY-BUG-005", file_path, stmt.lineno, stmt.col_offset, lines))
            break
        if isinstance(stmt, _TERMINAL_NODES):
            terminated = True
        for child_body in _iter_child_bodies(stmt):
            _check_unreachable_in_block(child_body, file_path, lines, findings)


class _PythonAstVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str, lines: list[str]) -> None:
        self.file_path = file_path
        self.lines = lines
        self.findings: list[Finding] = []
        self._loop_depth = 0
        self._async_depth = 0

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._inspect_function(node, is_async=False)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._inspect_function(node, is_async=True)
        self._async_depth += 1
        self.generic_visit(node)
        self._async_depth -= 1

    def _inspect_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef, is_async: bool) -> None:
        # PY-BUG-001: Mutable default arguments
        all_defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
        for default in all_defaults:
            is_mutable_literal = isinstance(default, (ast.List, ast.Dict, ast.Set))
            is_mutable_call = (
                isinstance(default, ast.Call)
                and isinstance(default.func, ast.Name)
                and default.func.id in {"list", "dict", "set"}
            )
            if is_mutable_literal or is_mutable_call:
                self.findings.append(
                    _make_finding("PY-BUG-001", self.file_path, default.lineno, default.col_offset, self.lines)
                )

        # PY-SMELL-002: Too many parameters (> 6, excluding self/cls)
        param_names = [a.arg for a in (node.args.posonlyargs + node.args.args + node.args.kwonlyargs)]
        if param_names and param_names[0] in {"self", "cls"}:
            param_names = param_names[1:]
        if len(param_names) > 6:
            self.findings.append(
                _make_finding(
                    "PY-SMELL-002",
                    self.file_path,
                    node.lineno,
                    node.col_offset,
                    self.lines,
                    f"Function '{node.name}' accepts {len(param_names)} parameters (limit: 6).",
                )
            )

        # PY-SMELL-003: Deep nesting (> 4)
        depth = _max_nesting_depth(node.body, 0)
        if depth > 4:
            self.findings.append(
                _make_finding(
                    "PY-SMELL-003",
                    self.file_path,
                    node.lineno,
                    node.col_offset,
                    self.lines,
                    f"Function '{node.name}' has nesting depth {depth} (limit: 4).",
                )
            )

        # PY-SMELL-004: Overly long function (> 65 lines)
        end_line = getattr(node, "end_lineno", None)
        if end_line is not None and (end_line - node.lineno + 1) > 65:
            length = end_line - node.lineno + 1
            self.findings.append(
                _make_finding(
                    "PY-SMELL-004",
                    self.file_path,
                    node.lineno,
                    node.col_offset,
                    self.lines,
                    f"Function '{node.name}' is {length} lines long (limit: 65).",
                )
            )

        # PY-BUG-005: Unreachable code inside function body
        _check_unreachable_in_block(node.body, self.file_path, self.lines, self.findings)

    def visit_For(self, node: ast.For) -> None:
        self._loop_depth += 1
        self.generic_visit(node)
        self._loop_depth -= 1

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self._loop_depth += 1
        self.generic_visit(node)
        self._loop_depth -= 1

    def visit_While(self, node: ast.While) -> None:
        self._loop_depth += 1
        self.generic_visit(node)
        self._loop_depth -= 1

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is None:
            self.findings.append(
                _make_finding("PY-BUG-002", self.file_path, node.lineno, node.col_offset, self.lines)
            )
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        left = node.left
        for op, comparator in zip(node.ops, node.comparators):
            # PY-BUG-003: == None or != None
            if isinstance(op, (ast.Eq, ast.NotEq)):
                is_none_const = lambda expr: isinstance(expr, ast.Constant) and expr.value is None
                if is_none_const(left) or is_none_const(comparator):
                    self.findings.append(
                        _make_finding("PY-BUG-003", self.file_path, node.lineno, node.col_offset, self.lines)
                    )
            # PY-BUG-004: `is` / `is not` with str/int/float/bytes literal
            if isinstance(op, (ast.Is, ast.IsNot)):
                is_non_singleton_literal = (
                    lambda expr: isinstance(expr, ast.Constant)
                    and isinstance(expr.value, (str, int, float, bytes))
                    and not isinstance(expr.value, bool)
                )
                if is_non_singleton_literal(left) or is_non_singleton_literal(comparator):
                    self.findings.append(
                        _make_finding("PY-BUG-004", self.file_path, node.lineno, node.col_offset, self.lines)
                    )
            left = comparator
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        seen_keys: set[object] = set()
        for key in node.keys:
            if isinstance(key, ast.Constant):
                marker = (type(key.value), key.value)
                if marker in seen_keys:
                    self.findings.append(
                        _make_finding(
                            "PY-BUG-006",
                            self.file_path,
                            key.lineno,
                            key.col_offset,
                            self.lines,
                            f"Duplicate dictionary key {key.value!r}.",
                        )
                    )
                else:
                    seen_keys.add(marker)
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if self._loop_depth > 0 and isinstance(node.op, ast.Add):
            # Flag string literal concatenation (`s += "..."` or `s += f"..."`) in loops
            if isinstance(node.value, ast.JoinedStr) or (
                isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
            ):
                self.findings.append(
                    _make_finding("PY-PERF-001", self.file_path, node.lineno, node.col_offset, self.lines)
                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        owner, name = _call_name(node)

        # PY-SEC-001: eval() / exec()
        if owner is None and name in {"eval", "exec"}:
            self.findings.append(
                _make_finding("PY-SEC-001", self.file_path, node.lineno, node.col_offset, self.lines)
            )

        # PY-SEC-002: subprocess shell=True or os.system / os.popen
        if owner == "os" and name in {"system", "popen"}:
            self.findings.append(
                _make_finding("PY-SEC-002", self.file_path, node.lineno, node.col_offset, self.lines)
            )
        elif owner == "subprocess" and _has_keyword(node, "shell", expected_bool=True):
            self.findings.append(
                _make_finding("PY-SEC-002", self.file_path, node.lineno, node.col_offset, self.lines)
            )

        # PY-SEC-003: pickle/marshal deserialization
        if owner in {"pickle", "cPickle", "marshal"} and name in {"load", "loads"}:
            self.findings.append(
                _make_finding("PY-SEC-003", self.file_path, node.lineno, node.col_offset, self.lines)
            )

        # PY-SEC-004: yaml.load() without SafeLoader
        if owner == "yaml" and name == "load":
            has_safe_loader = False
            for kw in node.keywords:
                if kw.arg == "Loader" and (
                    (isinstance(kw.value, ast.Attribute) and kw.value.attr in {"SafeLoader", "CSafeLoader"})
                    or (isinstance(kw.value, ast.Name) and kw.value.id in {"SafeLoader", "CSafeLoader"})
                ):
                    has_safe_loader = True
            if not has_safe_loader:
                self.findings.append(
                    _make_finding("PY-SEC-004", self.file_path, node.lineno, node.col_offset, self.lines)
                )

        # PY-SEC-005: SQL injection via .execute(...) with dynamic string formatting
        if name in _SQL_METHODS and node.args:
            if _is_dynamic_sql_expr(node.args[0], owner=owner):
                self.findings.append(
                    _make_finding("PY-SEC-005", self.file_path, node.lineno, node.col_offset, self.lines)
                )

        # PY-SEC-006: Weak cryptographic hash
        if owner == "hashlib" and name in {"md5", "sha1"}:
            if not _has_keyword(node, "usedforsecurity", expected_bool=False):
                self.findings.append(
                    _make_finding("PY-SEC-006", self.file_path, node.lineno, node.col_offset, self.lines)
                )

        # PY-SEC-007: verify=False in HTTP requests
        if (owner in _HTTP_CLIENTS and name in _HTTP_METHODS) and _has_keyword(
            node, "verify", expected_bool=False
        ):
            self.findings.append(
                _make_finding("PY-SEC-007", self.file_path, node.lineno, node.col_offset, self.lines)
            )

        # PY-SEC-008: tempfile.mktemp
        if owner == "tempfile" and name == "mktemp":
            self.findings.append(
                _make_finding("PY-SEC-008", self.file_path, node.lineno, node.col_offset, self.lines)
            )

        # PY-PERF-002: time.sleep in async def
        if self._async_depth > 0 and owner == "time" and name == "sleep":
            self.findings.append(
                _make_finding("PY-PERF-002", self.file_path, node.lineno, node.col_offset, self.lines)
            )

        # PY-PERF-003: re.compile inside loop
        if self._loop_depth > 0 and owner == "re" and name == "compile":
            self.findings.append(
                _make_finding("PY-PERF-003", self.file_path, node.lineno, node.col_offset, self.lines)
            )

        self.generic_visit(node)


def _find_unused_imports(tree: ast.Module, file_path: str, lines: list[str]) -> list[Finding]:
    """Detect unused module-level imports conservatively to avoid false positives."""
    # Skip __init__.py re-export files
    if file_path.endswith("__init__.py"):
        return []

    # Collect __all__ exported names if statically defined
    exported: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "__all__":
                    if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                        for elt in node.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                exported.add(elt.value)

    # Collect all referenced Name/Attribute root identifiers outside import nodes
    used_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        if isinstance(node, ast.Name):
            used_names.add(node.id)
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            used_names.add(node.value.id)
        # Support string type annotations like "MyType"
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            for token in node.value.replace("[", " ").replace("]", " ").replace(",", " ").split():
                used_names.add(token.split(".")[0])

    findings: list[Finding] = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                if bound not in used_names and bound not in exported:
                    findings.append(
                        _make_finding(
                            "PY-SMELL-001",
                            file_path,
                            node.lineno,
                            node.col_offset,
                            lines,
                            f"Imported name '{bound}' is unused.",
                        )
                    )
        elif isinstance(node, ast.ImportFrom):
            if node.module == "__future__":
                continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                bound = alias.asname or alias.name
                if bound not in used_names and bound not in exported:
                    findings.append(
                        _make_finding(
                            "PY-SMELL-001",
                            file_path,
                            node.lineno,
                            node.col_offset,
                            lines,
                            f"Imported name '{bound}' from '{node.module}' is unused.",
                        )
                    )
    return findings


def scan_python_ast(
    file_path: str,
    source: str,
    lines: list[str],
    tree: ast.Module | None = None,
) -> list[Finding]:
    """Run Python AST rules on source text (reusing a pre-parsed AST when provided)."""
    if tree is None:
        try:
            tree = ast.parse(source, filename=file_path)
        except SyntaxError:
            return []

    visitor = _PythonAstVisitor(file_path, lines)
    visitor.visit(tree)
    visitor.findings.extend(_find_unused_imports(tree, file_path, lines))
    return visitor.findings
