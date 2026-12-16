"""Persistent local JSON cache for AI explanations."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from aicode.models import Explanation, Finding


class ExplanationCache:
    """Caches AI explanations by normalized finding signature."""

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = cache_dir
        self.cache_file = cache_dir / "explanations.json"
        self._data: dict[str, dict[str, str]] = {}
        self._loaded = False

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        if not self.cache_file.is_file():
            self._data = {}
            return
        try:
            raw = json.loads(self.cache_file.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._data = raw
        except (OSError, json.JSONDecodeError):
            self._data = {}

    @staticmethod
    def make_key(model: str, finding: Finding, provider: str = "claude") -> str:
        payload = json.dumps(
            {
                "provider": provider,
                "model": model,
                "rule_id": finding.rule_id,
                "severity": finding.severity.value,
                "message": finding.message,
                "snippet": finding.snippet.strip(),
            },
            sort_keys=True,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def get(self, key: str, default_source: str = "claude") -> Explanation | None:
        self._ensure_loaded()
        entry = self._data.get(key)
        if not isinstance(entry, dict):
            return None
        summary = entry.get("summary")
        impact = entry.get("impact")
        fix = entry.get("fix")
        source = entry.get("source") or default_source
        if not (isinstance(summary, str) and isinstance(impact, str) and isinstance(fix, str)):
            return None
        return Explanation(
            summary=summary,
            impact=impact,
            fix=fix,
            source=str(source),
            cached=True,
        )

    def set(self, key: str, explanation: Explanation) -> None:
        self._ensure_loaded()
        self._data[key] = {
            "summary": explanation.summary,
            "impact": explanation.impact,
            "fix": explanation.fix,
            "source": explanation.source,
        }
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            self.cache_file.write_text(json.dumps(self._data, indent=2), encoding="utf-8")
        except OSError:
            pass

    def stats(self) -> tuple[int, Path]:
        self._ensure_loaded()
        return len(self._data), self.cache_file

    def clear(self) -> int:
        self._ensure_loaded()
        count = len(self._data)
        self._data = {}
        try:
            if self.cache_file.is_file():
                self.cache_file.unlink()
        except OSError:
            pass
        return count
