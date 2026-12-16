"""Core scan orchestration tying together walker, rules, fixer, and AI explanations."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Callable

from aicode.ai import ExplanationCache, TransportFn, attach_explanations
from aicode.config import DEFAULT_CACHE_DIR, ScanConfig, get_anthropic_api_key
from aicode.fixer import apply_fixes
from aicode.git_diff import get_git_changed_files
from aicode.models import Finding, FixAction, ScanResult
from aicode.rules import detect_circular_imports, run_rules_on_file
from aicode.rules.suppression import filter_suppressed_findings
from aicode.walker import walk_project


def _rel_path(file_path: Path, base_dir: Path) -> str:
    try:
        return file_path.relative_to(base_dir).as_posix()
    except ValueError:
        return file_path.name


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
    walked_files, skipped = walk_project(target, excludes=config.excludes)
    all_findings: list[Finding] = []
    errors: list[str] = []

    base_dir = target if target.is_dir() else target.parent
    all_walked_entries = [(f, _rel_path(f, base_dir)) for f in walked_files]

    files = walked_files
    if config.changed_only or config.staged_only:
        changed_set, git_warn = get_git_changed_files(target, staged_only=config.staged_only)
        if git_warn:
            errors.append(git_warn)
        else:
            files = [f for f in walked_files if f.resolve() in changed_set]
            skipped += len(walked_files) - len(files)

    scanned_entries = [(f, _rel_path(f, base_dir)) for f in files]
    total_files = len(scanned_entries)
    for idx, (file_path, rel_path) in enumerate(scanned_entries, start=1):
        if on_progress is not None:
            on_progress(f"Scanning files ({idx}/{total_files})...")
        try:
            all_findings.extend(run_rules_on_file(file_path, rel_path))
        except OSError as exc:
            errors.append(f"Failed to read {rel_path}: {exc}")

    if len(all_walked_entries) >= 2:
        if on_progress is not None:
            on_progress("Analyzing cross-file import graph...")
        scanned_rels = {rel for _, rel in scanned_entries}
        path_by_rel = {rel: abs_p for abs_p, rel in all_walked_entries}
        for cycle_finding in detect_circular_imports(all_walked_entries):
            if (config.changed_only or config.staged_only) and cycle_finding.file_path not in scanned_rels:
                continue
            src_path = path_by_rel.get(cycle_finding.file_path)
            if src_path is not None:
                lines = src_path.read_text(encoding="utf-8", errors="replace").splitlines()
                if not filter_suppressed_findings([cycle_finding], lines):
                    continue
            all_findings.append(cycle_finding)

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
