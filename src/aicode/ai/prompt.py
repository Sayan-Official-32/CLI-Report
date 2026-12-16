"""Shared prompt builder, response parser, and HTTP transport helpers for AI explainers."""

from __future__ import annotations

import json
import re
import urllib.request
from typing import Callable

from aicode.models import Finding

AI_SYSTEM_PROMPT = (
    "You are helping the aicode static analysis tool. "
    "Explain the given finding clearly and suggest a practical fix. "
    "Do not invent new problems."
)

TransportFn = Callable[[str, dict[str, str], bytes, float], bytes]


def default_http_post(url: str, headers: dict[str, str], body: bytes, timeout: float) -> bytes:
    """Send an HTTP POST request and return raw response bytes."""
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def build_finding_prompt(finding: Finding) -> str:
    """Build a minimal, privacy-preserving prompt containing only finding metadata and snippet."""
    snippet = finding.snippet or "(snippet unavailable)"
    return (
        "Analyze this single static analysis finding and reply ONLY with a JSON object "
        'containing exactly three string keys: "explanation", "impact", and "fix".\n\n'
        f"Rule: {finding.rule_name} ({finding.rule_id})\n"
        f"Severity: {finding.severity.value}\n"
        f"Description: {finding.message}\n"
        f"Location: {finding.file_path}:{finding.line}\n"
        f"Code snippet:\n```\n{snippet}\n```\n\n"
        "Requirements for the three fields:\n"
        '- "explanation": Simple explanation of the problem in plain language\n'
        '- "impact": Why it matters (security, correctness, or performance impact)\n'
        '- "fix": Concrete, practical way to fix it'
    )


def parse_ai_reply(text: str) -> tuple[str, str, str] | None:
    """Parse structured JSON or labeled 3-part response from an AI model."""
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)

    try:
        data = json.loads(cleaned)
        if isinstance(data, dict):
            exp = str(data.get("explanation", "")).strip()
            imp = str(data.get("impact", "")).strip()
            fix = str(data.get("fix", "")).strip()
            if exp and imp and fix:
                return exp, imp, fix
    except json.JSONDecodeError:
        pass

    pattern = re.compile(
        r"(?is)(?:simple explanation|explanation)\s*[:\-]\s*(.+?)\n+"
        r"(?:why it matters|impact)\s*[:\-]\s*(.+?)\n+"
        r"(?:how to fix it|how to fix|fix)\s*[:\-]\s*(.+)$"
    )
    match = pattern.search(cleaned)
    if match:
        return match.group(1).strip(), match.group(2).strip(), match.group(3).strip()

    return None
