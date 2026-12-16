"""Core data models for aicode."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity levels ordered from highest to lowest."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER[self]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Category(str, Enum):
    """Finding categories aligned with software auditing concerns."""

    BUG = "bug"
    SECURITY = "security"
    SECRET = "secret"
    PERFORMANCE = "performance"
    SMELL = "smell"


@dataclass(frozen=True)
class RuleInfo:
    """Metadata and local guidance for a static analysis rule."""

    rule_id: str
    name: str
    category: Category
    severity: Severity
    description: str
    explanation: str
    impact: str
    fix_hint: str
    fixable: bool = False
    confidence: str = "high"


@dataclass
class Explanation:
    """Three-part explanation attached to a finding."""

    summary: str
    impact: str
    fix: str
    source: str = "local"  # "local" | "claude" | "fallback"
    cached: bool = False
    fallback_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "summary": self.summary,
            "impact": self.impact,
            "fix": self.fix,
            "source": self.source,
            "cached": self.cached,
        }
        if self.fallback_reason:
            data["fallback_reason"] = self.fallback_reason
        return data


@dataclass
class Finding:
    """A single static analysis issue discovered in source code."""

    rule_id: str
    rule_name: str
    category: Category
    severity: Severity
    message: str
    file_path: str
    line: int
    column: int = 1
    snippet: str = ""
    fixable: bool = False
    fixed: bool = False
    confidence: str = "high"
    evidence: dict[str, Any] | None = None
    explanation: Explanation | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "category": self.category.value,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "message": self.message,
            "file_path": self.file_path,
            "line": self.line,
            "column": self.column,
            "snippet": self.snippet,
            "fixable": self.fixable,
            "fixed": self.fixed,
        }
        if self.evidence:
            data["evidence"] = self.evidence
        if self.explanation is not None:
            data["explanation"] = self.explanation.to_dict()
        return data


@dataclass
class FixAction:
    """Record of an automatic fix applied or previewed."""

    file_path: str
    line: int
    rule_id: str
    description: str
    applied: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    """Complete result of an aicode scan run."""

    target_path: str
    files_scanned: int
    files_skipped: int
    duration_ms: float
    findings: list[Finding] = field(default_factory=list)
    fixes: list[FixAction] = field(default_factory=list)
    provider: str = "local"
    explain_enabled: bool = False
    ai_calls: int = 0
    ai_cached: int = 0
    ai_fallbacks: int = 0
    errors: list[str] = field(default_factory=list)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def counts_by_category(self) -> dict[str, int]:
        counts = {cat.value: 0 for cat in Category}
        for finding in self.findings:
            counts[finding.category.value] += 1
        return counts

    def has_findings_at_or_above(self, threshold: Severity | None) -> bool:
        if threshold is None:
            return False
        return any(f.severity >= threshold and not f.fixed for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_path": self.target_path,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "duration_ms": round(self.duration_ms, 2),
            "provider": self.provider,
            "explain_enabled": self.explain_enabled,
            "ai_stats": {
                "api_calls": self.ai_calls,
                "cached": self.ai_cached,
                "fallbacks": self.ai_fallbacks,
            },
            "summary": {
                "total": len(self.findings),
                "by_severity": self.counts_by_severity(),
                "by_category": self.counts_by_category(),
            },
            "fixes": [fix.to_dict() for fix in self.fixes],
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }
