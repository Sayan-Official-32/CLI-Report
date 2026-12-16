"""Built-in deterministic local explanations for offline and fallback use."""

from __future__ import annotations

from aicode.models import Explanation, Finding
from aicode.rules.registry import get_rule


def build_local_explanation(
    finding: Finding,
    fallback_reason: str | None = None,
) -> Explanation:
    """Return a structured 3-part local explanation from the rule registry."""
    rule = get_rule(finding.rule_id)
    if rule is not None:
        summary = rule.explanation
        impact = rule.impact
        fix = rule.fix_hint
    else:
        summary = finding.message
        impact = "This pattern may introduce reliability, maintainability, or security risks."
        fix = "Review the flagged line and refactor it to follow safe coding practices."

    source = "fallback" if fallback_reason else "local"
    return Explanation(
        summary=summary,
        impact=impact,
        fix=fix,
        source=source,
        cached=False,
        fallback_reason=fallback_reason,
    )
