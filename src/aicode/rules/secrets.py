"""Hardcoded secret detection (regex patterns + Shannon entropy) and redaction."""

from __future__ import annotations

import math
import re

from aicode.models import Finding
from aicode.rules.registry import RULES

_PLACEHOLDER_MARKERS = (
    "example",
    "placeholder",
    "changeme",
    "your-",
    "your_",
    "<your",
    "dummy",
    "sample",
    "test_",
    "fake",
    "xxxx",
    "****",
    "replace_me",
    "todo",
)

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("SEC-001", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("SEC-002", re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{20,})\b")),
    ("SEC-003", re.compile(r"\b(ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{30,})\b")),
    (
        "SEC-004",
        re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"),
    ),
    (
        "SEC-005",
        re.compile(r"\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^:\s'\"]+:[^@\s'\"]+@[^\s'\"]+)"),
    ),
]

_GENERIC_ASSIGNMENT_RE = re.compile(
    r"""(?i)\b[a-z0-9_]*(?:api_?key|secret_?key|access_?token|auth_?token|client_?secret|private_?key|password|passwd|pwd)\b"""
    r"""\s*[:=]\s*(['"])([^'"\r\n]{8,})\1"""
)

_ENTROPY_CONTEXT_RE = re.compile(
    r"""(?i)(?:\b[a-z0-9_]*(?:token|secret|auth|bearer|credential|signing|jwt|x-api-key|key)\b\s*[:=]\s*['"]([^'"\s]{20,})['"]|\bBearer\s+([A-Za-z0-9._~+/=-]{20,}))"""
)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    if not lowered or "${" in lowered or "{{" in lowered or lowered.startswith("$"):
        return True
    if len(set(lowered)) <= 2:
        return True
    return any(marker in lowered for marker in _PLACEHOLDER_MARKERS)


def _looks_like_high_entropy_secret(value: str) -> bool:
    if _is_placeholder(value) or value.startswith(("http://", "https://", "/")):
        return False
    classes = sum(
        [
            any(c.islower() for c in value),
            any(c.isupper() for c in value),
            any(c.isdigit() for c in value),
            any(c in "_-+/=." for c in value),
        ]
    )
    return classes >= 3 and _shannon_entropy(value) >= 4.0


def redact_secret_text(text: str) -> str:
    """Redact recognized secret tokens and assigned credential literals from a snippet."""
    redacted = text
    for _, pattern in _SECRET_PATTERNS:
        redacted = pattern.sub("<REDACTED_SECRET>", redacted)
    redacted = _GENERIC_ASSIGNMENT_RE.sub(
        lambda m: m.group(0).replace(m.group(2), "<REDACTED_SECRET>"),
        redacted,
    )
    redacted = _ENTROPY_CONTEXT_RE.sub(
        lambda m: m.group(0).replace(m.group(1) or m.group(2), "<REDACTED_SECRET>"),
        redacted,
    )
    return redacted


def scan_secrets(file_path: str, lines: list[str]) -> list[Finding]:
    """Scan lines of text for hardcoded secrets and high-entropy credentials."""
    findings: list[Finding] = []

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        matched_specific = False
        for rule_id, pattern in _SECRET_PATTERNS:
            match = pattern.search(raw_line)
            if match:
                rule = RULES[rule_id]
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        category=rule.category,
                        severity=rule.severity,
                        message=rule.description,
                        file_path=file_path,
                        line=line_no,
                        column=match.start(1) + 1,
                        snippet=redact_secret_text(raw_line.rstrip()),
                        fixable=rule.fixable,
                        confidence=rule.confidence,
                    )
                )
                matched_specific = True
                break

        if matched_specific:
            continue

        assign_match = _GENERIC_ASSIGNMENT_RE.search(raw_line)
        if assign_match:
            secret_val = assign_match.group(2)
            if not _is_placeholder(secret_val):
                rule = RULES["SEC-006"]
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        category=rule.category,
                        severity=rule.severity,
                        message=rule.description,
                        file_path=file_path,
                        line=line_no,
                        column=assign_match.start() + 1,
                        snippet=redact_secret_text(raw_line.rstrip()),
                        fixable=rule.fixable,
                        confidence=rule.confidence,
                    )
                )
                continue

        entropy_match = _ENTROPY_CONTEXT_RE.search(raw_line)
        if entropy_match:
            candidate = entropy_match.group(1) or entropy_match.group(2) or ""
            if _looks_like_high_entropy_secret(candidate):
                rule = RULES["SEC-007"]
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        category=rule.category,
                        severity=rule.severity,
                        message=rule.description,
                        file_path=file_path,
                        line=line_no,
                        column=entropy_match.start() + 1,
                        snippet=redact_secret_text(raw_line.rstrip()),
                        fixable=rule.fixable,
                        confidence=rule.confidence,
                    )
                )

    return findings
