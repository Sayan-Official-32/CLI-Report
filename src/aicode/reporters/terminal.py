"""Human-readable terminal reporter for aicode."""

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


def format_terminal_report(
    result: ScanResult,
    no_color: bool = False,
    ci: bool = False,
) -> str:
    """Render ScanResult as a clear terminal report."""
    use_color = _supports_color(no_color, ci)
    lines: list[str] = []

    if result.explain_enabled and result.provider == "claude":
        privacy_label = "claude (cloud AI, snippets only)"
    elif result.explain_enabled and result.provider == "ollama":
        privacy_label = "ollama (local LLM, offline)"
    else:
        privacy_label = "local-first (offline, zero code sent to cloud)"

    lines.append(_paint("aicode Security & Quality Audit", _ANSI_BOLD, use_color))
    lines.append(f"Target   : {result.target_path}")
    lines.append(f"Files    : {result.files_scanned} scanned, {result.files_skipped} skipped")
    lines.append(f"Mode     : {privacy_label}")
    lines.append(f"Duration : {result.duration_ms:.1f} ms")
    lines.append("-" * 68)

    if not result.findings:
        lines.append(_paint("No issues found. Your scanned files look clean!", _ANSI_GREEN + _ANSI_BOLD, use_color))
    else:
        for idx, finding in enumerate(result.findings, start=1):
            sev_tag = f"[{finding.severity.value.upper()}]"
            sev_colored = _paint(sev_tag, _SEVERITY_COLORS[finding.severity], use_color)

            badges: list[str] = []
            if finding.fixed:
                badges.append(_paint("[FIXED]", _ANSI_GREEN + _ANSI_BOLD, use_color))
            elif finding.fixable:
                badges.append(_paint("[FIXABLE]", _ANSI_CYAN, use_color))
            badge_str = f" {' '.join(badges)}" if badges else ""

            loc = f"{finding.file_path}:{finding.line}:{finding.column}"
            lines.append(
                f"\n{idx}. {sev_colored} {finding.rule_id} - {finding.rule_name}{badge_str}"
            )
            lines.append(f"   Location : {loc} ({finding.category.value})")
            lines.append(f"   Problem  : {finding.message}")
            if finding.snippet:
                lines.append(f"   Code     : {_paint(finding.snippet.strip(), _ANSI_DIM, use_color)}")

            if finding.explanation is not None:
                exp = finding.explanation
                src = _format_explanation_source(finding)
                lines.append(f"   Analysis [{src}]:")
                lines.append(f"     - Explanation : {exp.summary}")
                lines.append(f"     - Why it matters: {exp.impact}")
                lines.append(f"     - How to fix  : {exp.fix}")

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

    counts = result.counts_by_severity()
    lines.append("\n" + "=" * 68)
    lines.append(
        "Summary: "
        f"{len(result.findings)} total | "
        f"critical={counts['critical']}, high={counts['high']}, "
        f"medium={counts['medium']}, low={counts['low']}, info={counts['info']}"
    )

    if result.explain_enabled and result.provider in {"claude", "ollama"}:
        label = result.provider.capitalize()
        lines.append(
            f"{label} stats: api_calls={result.ai_calls}, "
            f"cached={result.ai_cached}, fallbacks={result.ai_fallbacks}"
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
