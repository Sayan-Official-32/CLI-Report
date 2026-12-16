"""Dependency, package manifest, and container supply-chain rules."""

from __future__ import annotations

import json
import re
from pathlib import Path

from aicode.models import Finding
from aicode.rules.registry import RULES

_PINNED_REQ_RE = re.compile(r"(?:==|===|~=|<|<=)")
_PIPE_EXEC_RE = re.compile(r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b")


def _make_dep_finding(
    rule_id: str,
    file_path: str,
    line_no: int,
    snippet: str,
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
        line=line_no,
        column=1,
        snippet=snippet.rstrip(),
        confidence=rule.confidence,
    )


def _scan_requirements(file_path: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.split("#", 1)[0].strip()
        if not stripped or stripped.startswith(("-", "git+", "http://", "https://")):
            continue
        if not _PINNED_REQ_RE.search(stripped):
            findings.append(
                _make_dep_finding(
                    "DEP-SEC-001",
                    file_path,
                    idx,
                    raw,
                    f"Dependency '{stripped}' has no exact or upper-bound version pin.",
                )
            )
    return findings


def _scan_package_json(file_path: str, source: str, lines: list[str]) -> list[Finding]:
    try:
        data = json.loads(source)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []

    findings: list[Finding] = []
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for pkg, ver in deps.items():
            if not isinstance(ver, str):
                continue
            cleaned = ver.strip().lower()
            if cleaned in {"*", "latest", "x", ""}:
                line_no = next(
                    (i for i, ln in enumerate(lines, start=1) if f'"{pkg}"' in ln),
                    1,
                )
                snippet = lines[line_no - 1] if 1 <= line_no <= len(lines) else f'"{pkg}": "{ver}"'
                findings.append(
                    _make_dep_finding(
                        "DEP-SEC-001",
                        file_path,
                        line_no,
                        snippet,
                        f"NPM dependency '{pkg}' uses unpinned version '{ver}'.",
                    )
                )
    return findings


def _scan_dockerfile(file_path: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    last_from_line = 0
    last_from_text = ""
    last_user: str | None = None
    last_user_line = 0
    last_user_text = ""

    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if _PIPE_EXEC_RE.search(stripped):
            findings.append(_make_dep_finding("DEP-SEC-003", file_path, idx, raw))

        upper = stripped.upper()
        if upper.startswith("FROM "):
            last_from_line = idx
            last_from_text = raw
            image = stripped.split()[1] if len(stripped.split()) > 1 else ""
            image_no_alias = image.split("@")[0]
            if image_no_alias.lower() != "scratch":
                if ":" not in image_no_alias or image_no_alias.endswith(":latest"):
                    findings.append(
                        _make_dep_finding(
                            "DEP-SEC-002",
                            file_path,
                            idx,
                            raw,
                            f"Dockerfile base image '{image}' uses mutable or ':latest' tag.",
                        )
                    )
        elif upper.startswith("USER "):
            last_user = stripped.split()[1] if len(stripped.split()) > 1 else None
            last_user_line = idx
            last_user_text = raw

    if last_from_line > 0:
        if last_user is None:
            findings.append(
                _make_dep_finding(
                    "DEP-SEC-002",
                    file_path,
                    last_from_line,
                    last_from_text,
                    "Dockerfile does not define a non-root USER; container runs as root by default.",
                )
            )
        elif last_user.lower() in {"root", "0", "0:0"}:
            findings.append(
                _make_dep_finding(
                    "DEP-SEC-002",
                    file_path,
                    last_user_line,
                    last_user_text,
                    "Dockerfile sets final USER to root.",
                )
            )
    return findings


def scan_supply_chain(file_path: str, source: str, lines: list[str]) -> list[Finding]:
    """Run dependency manifest, Dockerfile, and shell script security checks."""
    name = Path(file_path).name
    ext = Path(file_path).suffix.lower()

    if name.startswith("requirements") and name.endswith(".txt"):
        return _scan_requirements(file_path, lines)
    if name == "package.json":
        return _scan_package_json(file_path, source, lines)
    if name == "Dockerfile" or name.startswith("Dockerfile."):
        return _scan_dockerfile(file_path, lines)
    if ext in {".sh", ".bash"}:
        findings: list[Finding] = []
        for idx, raw in enumerate(lines, start=1):
            if not raw.strip().startswith("#") and _PIPE_EXEC_RE.search(raw):
                findings.append(_make_dep_finding("DEP-SEC-003", file_path, idx, raw))
        return findings
    return []
