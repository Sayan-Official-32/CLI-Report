"""Human-readable terminal reporter and execution summary for aicode."""

from __future__ import annotations

import sys

from aicode.models import Finding, ScanResult, Severity

_ANSI_RESET = "\033[0m"
_ANSI_BOLD = "\033[1m"
_ANSI_DIM = "\033[2m"
_ANSI_RED = "\033[31m"
_ANSI_BRIGHT_RED = "\033[91m"
_ANSI_YELLOW = "\033[33m"
_ANSI_CYAN = "\033[36m"
_ANSI_GREEN = "\033[32m"
_ANSI_BLUE = "\033[34m"

_SEVERITY_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: _ANSI_BRIGHT_RED + _ANSI_BOLD,
    Severity.HIGH: _ANSI_RED + _ANSI_BOLD,
    Severity.MEDIUM: _ANSI_YELLOW,
    Severity.LOW: _ANSI_CYAN,
    Severity.INFO: _ANSI_BLUE,
}


def _supports_color(no_color: bool, ci: bool) -> bool:
    if no_color or ci:
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _paint(text: str, code: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"{code}{text}{_ANSI_RESET}"


def _scan_mode_label(result: ScanResult) -> str:
    if result.explain_enabled and result.provider == "claude":
        return "claude (cloud AI, snippets only)"
    if result.explain_enabled and result.provider == "ollama":
        return "ollama (local LLM, offline)"
    if result.explain_enabled:
        return "local-first (offline, built-in explanations)"
    return "local-first (offline, zero code sent to cloud)"


def _format_explanation_source(finding: Finding) -> str:
    exp = finding.explanation
    if exp is None:
        return ""
    if exp.source in {"claude", "ollama"}:
        return f"{exp.source} (cached)" if exp.cached else exp.source
    if exp.source == "fallback":
        reason = exp.fallback_reason or "AI provider unavailable"
        return f"fallback: {reason}"
    return "local"


def _format_severity_breakdown(result: ScanResult, use_color: bool) -> str:
    counts = result.counts_by_severity()
    parts: list[str] = []
    for sev in Severity:
        val = counts[sev.value]
        token = f"{sev.value}={val}"
        if val > 0:
            token = _paint(token, _SEVERITY_COLORS[sev], use_color)
        parts.append(token)
    return f"{len(result.findings)} total (" + ", ".join(parts) + ")"


def _resolve_exit_status(
    result: ScanResult,
    fail_on: Severity | None,
) -> tuple[str, str]:
    failed_threshold = result.has_findings_at_or_above(fail_on)
    if failed_threshold and fail_on is not None:
        return f"FAILED (exit 1: unfixed findings >= {fail_on.value})", _ANSI_RED + _ANSI_BOLD
    if result.errors or result.ai_fallbacks > 0:
        return "PASSED WITH WARNINGS (exit 0)", _ANSI_YELLOW + _ANSI_BOLD
    return "PASSED (exit 0)", _ANSI_GREEN + _ANSI_BOLD


def format_execution_summary(
    result: ScanResult,
    *,
    command_line: str | None = None,
    fail_on: Severity | None = None,
    scope_label: str | None = None,
    total_elapsed_s: float | None = None,
    no_color: bool = False,
    ci: bool = False,
) -> str:
    """Render a compact, aligned execution summary block for a completed scan."""
    use_color = _supports_color(no_color, ci)
    elapsed_s = total_elapsed_s if total_elapsed_s is not None else (result.duration_ms / 1000.0)
    discovered = result.files_scanned + result.files_skipped
    failed_files = sum(1 for err in result.errors if err.startswith("Failed to read "))
    scan_secs = result.duration_ms / 1000.0
    speed = (result.files_scanned / scan_secs) if scan_secs > 0 else 0.0
    mode_text = _scan_mode_label(result)
    if scope_label:
        mode_text = f"{mode_text} [{scope_label}]"

    lines: list[str] = [
        "",
        "=" * 68,
        _paint("Execution Summary", _ANSI_BOLD, use_color),
    ]
    if command_line:
        lines.append(f"  Command   : {command_line}")
    lines.append(f"  Mode      : {mode_text}")
    lines.append(f"  Directory : {result.target_path}")
    lines.append(f"  Duration  : {elapsed_s:.2f}s (scan {result.duration_ms:.1f} ms)")
    lines.append(
        f"  Files     : {discovered} discovered, {result.files_scanned} scanned, "
        f"{result.files_skipped} skipped, {failed_files} failed"
    )
    lines.append(f"  Speed     : {speed:.1f} files/sec")
    lines.append(f"  Findings  : {_format_severity_breakdown(result, use_color)}")

    applied = sum(1 for f in result.fixes if f.applied)
    previewed = sum(1 for f in result.fixes if not f.applied)
    fixable_left = sum(1 for f in result.findings if f.fixable and not f.fixed)
    if result.fixes or fixable_left > 0:
        lines.append(
            f"  Auto-Fix  : {applied} applied, {previewed} previewed, {fixable_left} available"
        )

    if result.explain_enabled and result.provider in {"claude", "ollama"}:
        lines.append(
            f"  AI Usage  : {result.provider} ({result.ai_calls} API calls, "
            f"{result.ai_cached} cache hits, {result.ai_fallbacks} fallbacks)"
        )

    status_text, status_color = _resolve_exit_status(result, fail_on)
    lines.append(f"  Status    : {_paint(status_text, status_color, use_color)}")
    lines.append("=" * 68)
    return "\n".join(lines)


def format_command_summary(
    command_line: str,
    elapsed_s: float,
    exit_code: int = 0,
    no_color: bool = False,
    ci: bool = False,
) -> str:
    """Render a compact execution summary for non-scan subcommands."""
    use_color = _supports_color(no_color, ci)
    status_text = "PASSED (exit 0)" if exit_code == 0 else f"FAILED (exit {exit_code})"
    status_color = (_ANSI_GREEN if exit_code == 0 else _ANSI_RED) + _ANSI_BOLD
    return "\n".join(
        [
            "-" * 52,
            f"  Command   : {command_line}",
            f"  Duration  : {elapsed_s:.2f}s",
            f"  Status    : {_paint(status_text, status_color, use_color)}",
        ]
    )


def _render_finding_block(idx: int, finding: Finding, use_color: bool) -> list[str]:
    sev_tag = f"[{finding.severity.value.upper()}]"
    sev_colored = _paint(sev_tag, _SEVERITY_COLORS[finding.severity], use_color)
    badges: list[str] = []
    if finding.fixed:
        badges.append(_paint("[FIXED]", _ANSI_GREEN + _ANSI_BOLD, use_color))
    elif finding.fixable:
        badges.append(_paint("[FIXABLE]", _ANSI_CYAN, use_color))
    badge_str = f" {' '.join(badges)}" if badges else ""

    loc = f"{finding.file_path}:{finding.line}:{finding.column}"
    block = [
        f"\n{idx}. {sev_colored} {finding.rule_id} - {finding.rule_name}{badge_str}",
        f"   Location : {loc} ({finding.category.value}, confidence: {finding.confidence})",
        f"   Problem  : {finding.message}",
    ]
    if finding.evidence and finding.evidence.get("correlated_rules"):
        corr = ", ".join(str(r) for r in finding.evidence["correlated_rules"])
        block.append(f"   Related  : Also matched {corr}")
    if finding.snippet:
        block.append(f"   Code     : {_paint(finding.snippet.strip(), _ANSI_DIM, use_color)}")
    if finding.explanation is not None:
        exp = finding.explanation
        src = _format_explanation_source(finding)
        block.append(f"   Analysis [{src}]:")
        block.append(f"     - Explanation : {exp.summary}")
        block.append(f"     - Why it matters: {exp.impact}")
        block.append(f"     - How to fix  : {exp.fix}")
    return block


def format_terminal_report(
    result: ScanResult,
    no_color: bool = False,
    ci: bool = False,
    command_line: str | None = None,
    fail_on: Severity | None = None,
    scope_label: str | None = None,
    total_elapsed_s: float | None = None,
) -> str:
    """Render ScanResult as a clear terminal report with an execution summary."""
    use_color = _supports_color(no_color, ci)
    lines: list[str] = [
        _paint("aicode Security & Quality Audit", _ANSI_BOLD, use_color),
        f"Target   : {result.target_path}",
        f"Files    : {result.files_scanned} scanned, {result.files_skipped} skipped",
        f"Mode     : {_scan_mode_label(result)}",
        f"Duration : {result.duration_ms:.1f} ms",
        "-" * 68,
    ]

    if not result.findings:
        lines.append(_paint("No issues found. Your scanned files look clean!", _ANSI_GREEN + _ANSI_BOLD, use_color))
    else:
        for idx, finding in enumerate(result.findings, start=1):
            lines.extend(_render_finding_block(idx, finding, use_color))

    if result.fixes:
        lines.append("\n" + "-" * 68)
        applied_count = sum(1 for fix in result.fixes if fix.applied)
        header = (
            f"Auto-fixes applied ({applied_count}):"
            if applied_count > 0
            else f"Auto-fix dry-run preview ({len(result.fixes)}):"
        )
        lines.append(_paint(header, _ANSI_BOLD, use_color))
        for fix in result.fixes:
            status = "APPLIED" if fix.applied else "WOULD FIX"
            lines.append(f"  - [{status}] {fix.file_path}:{fix.line} ({fix.rule_id}): {fix.description}")

    if result.errors:
        lines.append("\nWarnings:")
        for err in result.errors:
            lines.append(f"  - {err}")

    lines.append(
        format_execution_summary(
            result,
            command_line=command_line,
            fail_on=fail_on,
            scope_label=scope_label,
            total_elapsed_s=total_elapsed_s,
            no_color=no_color,
            ci=ci,
        )
    )

    fixable_remaining = sum(1 for f in result.findings if f.fixable and not f.fixed)
    if fixable_remaining > 0:
        lines.append(
            f"Tip: {fixable_remaining} issue(s) can be auto-fixed safely. Run with --dry-run or --fix."
        )
    if result.findings and not result.explain_enabled:
        lines.append(
            "Tip: Run with --explain for local explanations, --provider ollama for local LLM, or --provider claude."
        )

    return "\n".join(lines)
