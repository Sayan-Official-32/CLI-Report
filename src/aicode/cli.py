"""Command-line interface for aicode."""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from aicode import __version__
from aicode.ai.cache import ExplanationCache
from aicode.config import (
    DEFAULT_CACHE_DIR,
    DEFAULT_MAX_AI_FINDINGS,
    DEFAULT_OLLAMA_HOST,
    ScanConfig,
    resolve_model,
    resolve_ollama_host,
)
from aicode.models import Severity
from aicode.progress import TerminalProgress
from aicode.reporters import (
    format_command_summary,
    format_execution_summary,
    format_html_report,
    format_json_report,
    format_terminal_report,
)
from aicode.rules import list_rules
from aicode.scanner import run_scan

_SUBCOMMANDS = frozenset({"scan", "rules", "cache"})


def _parse_severity(value: str) -> Severity:
    try:
        return Severity(value.lower())
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"Invalid severity '{value}'. Choose from: critical, high, medium, low, info"
        ) from exc


def _parse_fail_on(value: str) -> Severity | None:
    if value.lower() == "none":
        return None
    return _parse_severity(value)


def _parse_provider(value: str) -> tuple[str, str | None]:
    raw = value.strip()
    if ":" in raw:
        provider_name, model_name = raw.split(":", 1)
        provider_name = provider_name.lower()
        model_name = model_name.strip() or None
    else:
        provider_name = raw.lower()
        model_name = None
    if provider_name not in {"local", "ollama", "claude"}:
        raise argparse.ArgumentTypeError(
            f"Invalid provider '{value}'. Choose from: local, ollama[:model], claude[:model]"
        )
    return provider_name, model_name


def _add_scan_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="File or directory to scan (default: current directory).",
    )
    explain_group = parser.add_mutually_exclusive_group()
    explain_group.add_argument(
        "--explain",
        "-e",
        dest="explain",
        action="store_true",
        default=None,
        help="Attach 3-part explanations and fix guidance to findings.",
    )
    explain_group.add_argument(
        "--no-explain",
        dest="explain",
        action="store_false",
        help="Disable explanations even if --provider is set.",
    )
    parser.add_argument(
        "--provider",
        "-p",
        type=_parse_provider,
        default=("local", None),
        metavar="{local,ollama[:model],claude[:model]}",
        help="Explanation provider: local, ollama[:model], or claude[:model].",
    )
    parser.add_argument(
        "--model",
        "-m",
        default=None,
        help="Model name to use with -p ollama or -p claude.",
    )
    parser.add_argument(
        "--ollama-host",
        default=None,
        help=f"Ollama server URL when using -p ollama (default: {DEFAULT_OLLAMA_HOST}).",
    )
    parser.add_argument(
        "--max-ai-findings",
        "-n",
        type=int,
        default=DEFAULT_MAX_AI_FINDINGS,
        help=f"Max uncached findings sent to AI per run (default: {DEFAULT_MAX_AI_FINDINGS}).",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Bypass the local AI explanation cache.",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help=f"Custom cache directory (default: <target>/{DEFAULT_CACHE_DIR}).",
    )
    parser.add_argument(
        "--severity",
        "-s",
        type=_parse_severity,
        default=Severity.INFO,
        help="Minimum severity to include in report (default: info).",
    )
    parser.add_argument(
        "--fail-on",
        type=_parse_fail_on,
        default=Severity.HIGH,
        help="Exit with code 1 if unfixed findings >= threshold exist (default: high; use 'none' to disable).",
    )
    parser.add_argument(
        "--fix",
        "-f",
        action="store_true",
        help="Automatically apply safe deterministic fixes for supported rules.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview safe auto-fixes without modifying files.",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Glob pattern or directory name to exclude (can be passed multiple times).",
    )
    parser.add_argument(
        "--changed",
        action="store_true",
        help="Scan only modified or untracked files in Git.",
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Scan only staged Git files (useful for pre-commit).",
    )
    parser.add_argument(
        "--format",
        choices=["terminal", "html", "json"],
        default="terminal",
        help="Primary output format (default: terminal).",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        default=None,
        help="Write the primary report to a file instead of stdout.",
    )
    parser.add_argument(
        "--html",
        type=Path,
        default=None,
        help="Also write an HTML report to a custom file path.",
    )
    parser.add_argument(
        "--report",
        "-r",
        action="store_true",
        help="Auto-save HTML report as aicode-report.html inside the target folder.",
    )
    parser.add_argument(
        "--ci",
        action="store_true",
        help="CI-friendly mode (disables ANSI colors).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in terminal output.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aicode",
        description="Local-first intelligent software auditor with optional Claude explanations.",
    )
    parser.add_argument(
        "--version",
        "-V",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command")

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan a file or project directory for bugs, security issues, secrets, performance, and smells.",
    )
    _add_scan_arguments(scan_parser)

    subparsers.add_parser(
        "rules",
        help="List all built-in static analysis rules.",
    )

    cache_parser = subparsers.add_parser(
        "cache",
        help="Inspect or clear the local AI explanation cache.",
    )
    cache_parser.add_argument(
        "cache_action",
        choices=["stats", "clear"],
        help="Action to perform on the explanation cache.",
    )
    cache_parser.add_argument(
        "--cache-dir",
        type=Path,
        default=Path(DEFAULT_CACHE_DIR),
        help=f"Cache directory path (default: ./{DEFAULT_CACHE_DIR}).",
    )

    return parser


def _safe_print(text: str) -> None:
    try:
        print(text)
    except UnicodeEncodeError:
        encoded = text.encode(sys.stdout.encoding or "utf-8", errors="replace")
        sys.stdout.buffer.write(encoded + b"\n")


def _cmd_rules(command_line: str) -> int:
    start = time.perf_counter()
    rules = list_rules()
    print(f"Built-in rules ({len(rules)} total):\n")
    for rule in rules:
        fix_flag = " [auto-fix]" if rule.fixable else ""
        print(
            f"  {rule.rule_id:<12} [{rule.severity.value.upper():<8}] "
            f"({rule.category.value:<11}) {rule.name}{fix_flag}"
        )
    print(format_command_summary(command_line, time.perf_counter() - start, exit_code=0))
    return 0


def _cmd_cache(action: str, cache_dir: Path, command_line: str) -> int:
    start = time.perf_counter()
    cache = ExplanationCache(cache_dir)
    if action == "stats":
        count, path = cache.stats()
        print(f"Cache file: {path}")
        print(f"Cached explanations: {count}")
    else:
        removed = cache.clear()
        print(f"Cleared {removed} cached explanation(s) from {cache.cache_file}")
    print(format_command_summary(command_line, time.perf_counter() - start, exit_code=0))
    return 0


def _cmd_scan(args: argparse.Namespace, command_line: str) -> int:
    target = Path(args.path)
    if not target.exists():
        print(f"Error: target path does not exist: {target}", file=sys.stderr)
        return 2

    provider, inline_model = args.provider
    explicit_model = args.model or inline_model

    if args.explain is None:
        explain_enabled = provider in {"claude", "ollama"}
    else:
        explain_enabled = args.explain

    html_path = args.html
    if html_path is None and args.report:
        base_dir = target if target.is_dir() else target.parent
        html_path = base_dir / "aicode-report.html"

    config = ScanConfig(
        target=target,
        explain=explain_enabled,
        provider=provider,
        model=resolve_model(provider, explicit_model),
        ollama_host=resolve_ollama_host(args.ollama_host),
        max_ai_findings=args.max_ai_findings,
        use_cache=not args.no_cache,
        cache_dir=args.cache_dir,
        min_severity=args.severity,
        fail_on=args.fail_on,
        fix=args.fix,
        dry_run=args.dry_run,
        excludes=args.exclude,
        changed_only=args.changed,
        staged_only=args.staged,
        output_format=args.format,
        output_path=args.output,
        html_path=html_path,
        ci=args.ci,
        no_color=args.no_color,
    )

    scope_label = "git staged" if config.staged_only else ("git changed" if config.changed_only else None)
    show_progress = None if not config.ci else False
    with TerminalProgress("Starting audit...", enabled=show_progress) as progress:
        result = run_scan(config, on_progress=progress.update)

        progress.update("Generating report...")
        if config.output_format == "html":
            rendered = format_html_report(result)
        elif config.output_format == "json":
            rendered = format_json_report(result)
        else:
            rendered = format_terminal_report(
                result,
                no_color=config.no_color,
                ci=config.ci,
                command_line=command_line,
                fail_on=config.fail_on,
                scope_label=scope_label,
                total_elapsed_s=progress.elapsed,
            )

        if config.output_path is not None:
            progress.update("Writing report file...")
            config.output_path.parent.mkdir(parents=True, exist_ok=True)
            config.output_path.write_text(rendered, encoding="utf-8")

        if config.html_path is not None and config.output_format != "html":
            progress.update("Generating HTML report...")
            html_rendered = format_html_report(result)
            config.html_path.parent.mkdir(parents=True, exist_ok=True)
            config.html_path.write_text(html_rendered, encoding="utf-8")

    if config.output_path is not None:
        print(f"Report written to {config.output_path} ({progress.elapsed:.1f}s)")
    else:
        _safe_print(rendered)

    if config.html_path is not None and config.output_format != "html":
        print(f"HTML report written to {config.html_path} ({progress.elapsed:.1f}s)")

    if config.output_path is not None and config.output_format != "terminal":
        _safe_print(
            format_execution_summary(
                result,
                command_line=command_line,
                fail_on=config.fail_on,
                scope_label=scope_label,
                total_elapsed_s=progress.elapsed,
                no_color=config.no_color,
                ci=config.ci,
            )
        )

    return 1 if result.has_findings_at_or_above(config.fail_on) else 0


def main(argv: list[str] | None = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)

    if not raw_args:
        build_parser().print_help()
        return 0

    command_line = "aicode " + " ".join(raw_args)
    first = raw_args[0]
    if first not in _SUBCOMMANDS and first not in {"-h", "--help", "-V", "--version"}:
        raw_args = ["scan", *raw_args]

    parser = build_parser()
    args = parser.parse_args(raw_args)

    if args.command == "rules":
        return _cmd_rules(command_line)
    if args.command == "cache":
        return _cmd_cache(args.cache_action, args.cache_dir, command_line)
    if args.command == "scan":
        return _cmd_scan(args, command_line)

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
