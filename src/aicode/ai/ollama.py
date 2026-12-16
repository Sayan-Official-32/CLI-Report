"""Local Ollama AI explanation client (100% offline, zero cloud calls)."""

from __future__ import annotations

import json
import urllib.error

from aicode.ai.local import build_local_explanation
from aicode.ai.prompt import (
    AI_SYSTEM_PROMPT,
    TransportFn,
    build_finding_prompt,
    default_http_post,
    parse_ai_reply,
)
from aicode.models import Explanation, Finding


class OllamaExplainer:
    """Requests concise 3-part explanations from a local Ollama server."""

    def __init__(
        self,
        model: str = "llama3.2",
        host: str = "http://localhost:11434",
        timeout: float = 30.0,
        transport: TransportFn | None = None,
    ) -> None:
        self.model = model
        self.host = host.rstrip("/")
        self.timeout = timeout
        self._transport = transport or default_http_post

    def explain(self, finding: Finding) -> Explanation:
        url = f"{self.host}/api/chat"
        payload = json.dumps(
            {
                "model": self.model,
                "stream": False,
                "format": "json",
                "messages": [
                    {"role": "system", "content": AI_SYSTEM_PROMPT},
                    {"role": "user", "content": build_finding_prompt(finding)},
                ],
            }
        ).encode("utf-8")

        headers = {"content-type": "application/json"}

        try:
            raw_bytes = self._transport(url, headers, payload, self.timeout)
            response = json.loads(raw_bytes.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = f"Ollama HTTP {exc.code}"
            if exc.code == 404:
                detail = f"Ollama model '{self.model}' not found (run: ollama pull {self.model})"
            return build_local_explanation(finding, fallback_reason=detail)
        except (urllib.error.URLError, TimeoutError, OSError):
            return build_local_explanation(
                finding,
                fallback_reason=f"Ollama unreachable at {self.host} (start with: ollama serve)",
            )
        except json.JSONDecodeError:
            return build_local_explanation(
                finding,
                fallback_reason="Ollama returned invalid JSON",
            )

        message = response.get("message", {})
        content = message.get("content", "") if isinstance(message, dict) else ""
        parsed = parse_ai_reply(str(content))
        if parsed is None:
            return build_local_explanation(
                finding,
                fallback_reason="Ollama response could not be parsed into 3 parts",
            )

        summary, impact, fix = parsed
        return Explanation(
            summary=summary,
            impact=impact,
            fix=fix,
            source="ollama",
            cached=False,
        )
