"""Core scan orchestration tying together walker, rules, fixer, and AI explanations."""

from __future__ import annotations

import time
from typing import Callable

from aicode.ai import ExplanationCache, TransportFn, attach_explanations
from aicode.config import DEFAULT_CACHE_DIR, ScanConfig, get_anthropic_api_key
from aicode.fixer import apply_fixes
from aicode.models import Finding, FixAction, ScanResult
from aicode.rules import run_rules_on_file
from aicode.walker import walk_project


def run_scan(
    config: ScanConfig,
    transport: TransportFn | None = None,
    on_progress: Callable[[str], None] | None = None,
) -> ScanResult:
    """Execute a complete local-first audit scan according to ScanConfig."""
    start = time.perf_counter()
    target = config.target.resolve()

    if on_progress is not None:
        on_progress("Discovering source files...")
    files, skipped = walk_project(target, excludes=config.excludes)
    all_findings: list[Finding] = []
    errors: list[str] = []

    base_dir = target if target.is_dir() else target.parent
    total_files = len(files)
    for idx, file_path in enumerate(files, start=1):
        if on_progress is not None:
            on_progress(f"Scanning files ({idx}/{total_files})...")
        try:
            rel_path = file_path.relative_to(base_dir).as_posix()
        except ValueError:
            rel_path = file_path.name
        try:
            file_findings = run_rules_on_file(file_path, rel_path)
            all_findings.extend(file_findings)
        except OSError as exc:
            errors.append(f"Failed to read {rel_path}: {exc}")

    filtered = [f for f in all_findings if f.severity >= config.min_severity]
    filtered.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line, f.column, f.rule_id))

    fixes: list[FixAction] = []
    if config.fix or config.dry_run:
        if on_progress is not None:
            on_progress("Running auto-fix...")
        fixes = apply_fixes(target, filtered, dry_run=config.dry_run)

    ai_calls = 0
    ai_cached = 0
    ai_fallbacks = 0

    if config.explain and filtered:
        api_key = get_anthropic_api_key(target) if config.provider == "claude" else None
        cache = None
        if config.use_cache and config.provider in {"claude", "ollama"}:
            cache_dir = config.cache_dir or (base_dir / DEFAULT_CACHE_DIR)
            cache = ExplanationCache(cache_dir)

        stats = attach_explanations(
            filtered,
            provider=config.provider,
            api_key=api_key,
            model=config.model,
            cache=cache,
            max_ai_findings=config.max_ai_findings,
            transport=transport,
            ollama_host=config.ollama_host,
            on_progress=on_progress,
        )
        ai_calls = stats.api_calls
        ai_cached = stats.cached
        ai_fallbacks = stats.fallbacks

    elapsed_ms = (time.perf_counter() - start) * 1000.0

    return ScanResult(
        target_path=str(target),
        files_scanned=len(files),
        files_skipped=skipped,
        duration_ms=elapsed_ms,
        findings=filtered,
        fixes=fixes,
        provider=config.provider,
        explain_enabled=config.explain,
        ai_calls=ai_calls,
        ai_cached=ai_cached,
        ai_fallbacks=ai_fallbacks,
        errors=errors,
    )
