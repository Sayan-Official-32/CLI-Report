"""Project file walker for local source scanning."""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path

from aicode.config import DEFAULT_IGNORE_DIRS, SUPPORTED_EXTENSIONS

MAX_FILE_SIZE_BYTES = 1_000_000  # 1 MB per source file


def _is_binary(path: Path) -> bool:
    """Check if a file contains null bytes in its initial chunk."""
    try:
        with path.open("rb") as handle:
            chunk = handle.read(8192)
        return b"\x00" in chunk
    except OSError:
        return True


def _load_aicodeignore(root: Path) -> list[str]:
    ignore_file = root / ".aicodeignore"
    if not ignore_file.is_file():
        return []
    patterns: list[str] = []
    try:
        for line in ignore_file.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                patterns.append(stripped)
    except OSError:
        pass
    return patterns


def _is_supported_file(file_path: Path) -> bool:
    name = file_path.name
    if name == "Dockerfile" or name.startswith("Dockerfile."):
        return True
    if name.startswith("requirements") and name.endswith(".txt"):
        return True
    return file_path.suffix.lower() in SUPPORTED_EXTENSIONS


def _matches_any(rel_posix: str, name: str, patterns: list[str]) -> bool:
    for pattern in patterns:
        clean = pattern.rstrip("/")
        if fnmatch.fnmatch(rel_posix, clean) or fnmatch.fnmatch(name, clean):
            return True
        if rel_posix.startswith(clean + "/"):
            return True
    return False


def walk_project(
    target: Path,
    excludes: list[str] | None = None,
    max_file_size_bytes: int = MAX_FILE_SIZE_BYTES,
) -> tuple[list[Path], int]:
    """Collect scannable source files under target.

    Returns (sorted_files, skipped_count).
    """
    resolved = target.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    if resolved.is_file():
        if _is_binary(resolved):
            return [], 1
        return [resolved], 0

    ignore_patterns = _load_aicodeignore(resolved) + (excludes or [])
    files: list[Path] = []
    skipped = 0

    for dirpath, dirnames, filenames in os.walk(resolved):
        current_dir = Path(dirpath)
        rel_dir = current_dir.relative_to(resolved)

        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in DEFAULT_IGNORE_DIRS or dirname.endswith(".egg-info"):
                continue
            rel_sub = (rel_dir / dirname).as_posix() if rel_dir != Path(".") else dirname
            if _matches_any(rel_sub, dirname, ignore_patterns):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            file_path = current_dir / filename
            rel_file = file_path.relative_to(resolved).as_posix()

            # Skip .env files during directory walks so local API keys aren't flagged
            if filename == ".env" or filename.startswith(".env."):
                if filename != ".env.example":
                    skipped += 1
                    continue

            if _matches_any(rel_file, filename, ignore_patterns):
                skipped += 1
                continue

            if not _is_supported_file(file_path):
                skipped += 1
                continue

            try:
                if file_path.stat().st_size > max_file_size_bytes:
                    skipped += 1
                    continue
            except OSError:
                skipped += 1
                continue

            if _is_binary(file_path):
                skipped += 1
                continue

            files.append(file_path)

    return files, skipped
