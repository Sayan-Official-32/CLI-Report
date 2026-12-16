"""Git integration helpers for scanning only changed or staged files."""

from __future__ import annotations

import subprocess
from pathlib import Path


def get_git_changed_files(root: Path, staged_only: bool = False) -> tuple[set[Path], str | None]:
    """Return resolved paths of modified/staged files in a Git repository.

    Returns (changed_paths, warning_or_error_message).
    """
    resolved_root = root.resolve()
    base_dir = resolved_root if resolved_root.is_dir() else resolved_root.parent

    try:
        top_proc = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(base_dir),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return set(), f"Git executable unavailable ({exc}); scanning all files instead."

    if top_proc.returncode != 0:
        return set(), "Target is not inside a Git repository; scanning all files instead."

    git_root = Path(top_proc.stdout.strip()).resolve()
    changed: set[Path] = set()

    commands = (
        [["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"]]
        if staged_only
        else [
            ["git", "diff", "--name-only", "--diff-filter=ACMR"],
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            ["git", "ls-files", "--others", "--exclude-standard"],
        ]
    )

    for cmd in commands:
        proc = subprocess.run(
            cmd,
            cwd=str(git_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            continue
        for rel_line in proc.stdout.splitlines():
            rel = rel_line.strip()
            if rel:
                changed.add((git_root / rel).resolve())

    return changed, None
