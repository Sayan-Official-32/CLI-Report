"""Configuration and safe .env loading for aicode."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from aicode.models import Severity

DEFAULT_CLAUDE_MODEL = "claude-sonnet-4-20250514"
DEFAULT_OLLAMA_MODEL = "llama3.2"
DEFAULT_OLLAMA_HOST = "http://localhost:11434"
DEFAULT_MAX_AI_FINDINGS = 10
DEFAULT_CACHE_DIR = ".aicode_cache"

DEFAULT_IGNORE_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".aicode_cache",
        "dist",
        "build",
        "coverage",
        ".next",
        ".nuxt",
        "target",
        "vendor",
        ".idea",
        ".vscode",
        "eggs",
    }
)

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".java",
        ".go",
        ".rb",
        ".php",
        ".sh",
        ".bash",
        ".yml",
        ".yaml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
    }
)


@dataclass
class ScanConfig:
    """Runtime configuration for a scan."""

    target: Path
    explain: bool = False
    provider: str = "local"
    model: str = DEFAULT_CLAUDE_MODEL
    ollama_host: str = DEFAULT_OLLAMA_HOST
    max_ai_findings: int = DEFAULT_MAX_AI_FINDINGS
    use_cache: bool = True
    cache_dir: Path | None = None
    min_severity: Severity = Severity.INFO
    fail_on: Severity | None = Severity.HIGH
    fix: bool = False
    dry_run: bool = False
    excludes: list[str] = field(default_factory=list)
    changed_only: bool = False
    staged_only: bool = False
    output_format: str = "terminal"
    output_path: Path | None = None
    html_path: Path | None = None
    ci: bool = False
    no_color: bool = False


def load_dotenv(search_dirs: list[Path] | None = None) -> dict[str, str]:
    """Load key=value pairs from .env files without overriding existing env vars.

    Returns a dictionary of keys loaded from .env files.
    """
    loaded: dict[str, str] = {}
    dirs = search_dirs or [Path.cwd()]
    seen: set[Path] = set()

    for directory in dirs:
        try:
            env_path = (directory / ".env").resolve()
        except OSError:
            continue
        if env_path in seen or not env_path.is_file():
            continue
        seen.add(env_path)

        try:
            content = env_path.read_text(encoding="utf-8")
        except OSError:
            continue

        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[len("export ") :].strip()
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip()
            if not key:
                continue
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
                value = value[1:-1]
            if key not in os.environ:
                os.environ[key] = value
                loaded[key] = value
    return loaded


def get_anthropic_api_key(target_path: Path | None = None) -> str | None:
    """Resolve ANTHROPIC_API_KEY from environment or local .env files."""
    search_dirs: list[Path] = [Path.cwd()]
    if target_path is not None:
        base = target_path if target_path.is_dir() else target_path.parent
        search_dirs.insert(0, base)
    load_dotenv(search_dirs)
    key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    if not key or key == "your-anthropic-api-key-here":
        return None
    return key


def resolve_claude_model(explicit_model: str | None = None) -> str:
    """Determine Claude model name from CLI flag, env var, or default."""
    if explicit_model:
        return explicit_model
    env_model = os.environ.get("AICODE_CLAUDE_MODEL", "").strip()
    return env_model or DEFAULT_CLAUDE_MODEL


def resolve_model(provider: str, explicit_model: str | None = None) -> str:
    """Determine model name for the selected provider."""
    if explicit_model:
        return explicit_model
    if provider == "ollama":
        env_model = os.environ.get("AICODE_OLLAMA_MODEL", "").strip()
        return env_model or DEFAULT_OLLAMA_MODEL
    return resolve_claude_model(None)


def resolve_ollama_host(explicit_host: str | None = None) -> str:
    """Determine Ollama server URL from CLI flag, env var, or default."""
    host = (explicit_host or os.environ.get("OLLAMA_HOST", "")).strip()
    if not host:
        return DEFAULT_OLLAMA_HOST
    if not host.startswith(("http://", "https://")):
        return f"http://{host}"
    return host.rstrip("/")
