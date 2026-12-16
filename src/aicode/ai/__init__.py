"""Explanation orchestration for local, Ollama, and optional Claude providers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from aicode.ai.cache import ExplanationCache
from aicode.ai.claude import ClaudeExplainer
from aicode.ai.local import build_local_explanation
from aicode.ai.ollama import OllamaExplainer
from aicode.ai.prompt import TransportFn
from aicode.models import Finding


@dataclass
class ExplainStats:
    api_calls: int = 0
    cached: int = 0
    fallbacks: int = 0


def _try_cached(
    finding: Finding,
    cache: ExplanationCache | None,
    provider: str,
    model: str,
) -> tuple[str | None, bool]:
    if cache is None:
        return None, False
    key = ExplanationCache.make_key(model, finding, provider=provider)
    cached_exp = cache.get(key, default_source=provider)
    if cached_exp is not None:
        finding.explanation = cached_exp
        return key, True
    return key, False


def _should_short_circuit(reason: str | None) -> bool:
    if not reason:
        return False
    return "ANTHROPIC_API_KEY" in reason or "unreachable" in reason


def attach_explanations(
    findings: list[Finding],
    provider: str = "local",
    api_key: str | None = None,
    model: str = "claude-sonnet-4-20250514",
    cache: ExplanationCache | None = None,
    max_ai_findings: int = 10,
    transport: TransportFn | None = None,
    ollama_host: str = "http://localhost:11434",
    on_progress: Callable[[str], None] | None = None,
) -> ExplainStats:
    """Attach 3-part explanations to findings using local rules, Ollama, or Claude."""
    stats = ExplainStats()

    if provider not in {"claude", "ollama"}:
        if on_progress is not None:
            on_progress("Attaching local explanations...")
        for finding in findings:
            finding.explanation = build_local_explanation(finding)
        return stats

    explainer: ClaudeExplainer | OllamaExplainer = (
        OllamaExplainer(model=model, host=ollama_host, transport=transport)
        if provider == "ollama"
        else ClaudeExplainer(api_key=api_key, model=model, transport=transport)
    )

    total = len(findings)
    uncached_calls = 0
    for idx, finding in enumerate(findings):
        if on_progress is not None:
            on_progress(f"Explaining finding {idx + 1}/{total} ({provider})...")
        cache_key, hit = _try_cached(finding, cache, provider, model)
        if hit:
            stats.cached += 1
            continue

        if max_ai_findings >= 0 and uncached_calls >= max_ai_findings:
            finding.explanation = build_local_explanation(
                finding,
                fallback_reason=f"AI cap reached ({max_ai_findings} findings per run)",
            )
            stats.fallbacks += 1
            continue

        explanation = explainer.explain(finding)
        finding.explanation = explanation

        if explanation.source == provider:
            uncached_calls += 1
            stats.api_calls += 1
            if cache is not None and cache_key is not None:
                cache.set(cache_key, explanation)
            continue

        stats.fallbacks += 1
        if _should_short_circuit(explanation.fallback_reason):
            for remaining in findings[idx + 1 :]:
                _, rem_hit = _try_cached(remaining, cache, provider, model)
                if rem_hit:
                    stats.cached += 1
                    continue
                remaining.explanation = build_local_explanation(
                    remaining,
                    fallback_reason=explanation.fallback_reason,
                )
                stats.fallbacks += 1
            break

    return stats


__all__ = [
    "ClaudeExplainer",
    "ExplainStats",
    "ExplanationCache",
    "OllamaExplainer",
    "TransportFn",
    "attach_explanations",
    "build_local_explanation",
]
