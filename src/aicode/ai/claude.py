"""Optional Claude API explanation client with strict privacy scope and robust fallback."""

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

CLAUDE_API_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_VERSION = "2023-06-01"
CLAUDE_SYSTEM_PROMPT = AI_SYSTEM_PROMPT
parse_claude_reply = parse_ai_reply


class ClaudeExplainer:
    """Requests concise 3-part explanations from Claude with fallback on any error."""

    def __init__(
        self,
        api_key: str | None,
        model: str,
        timeout: float = 20.0,
        transport: TransportFn | None = None,
    ) -> None:
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self._transport = transport or default_http_post

    def explain(self, finding: Finding) -> Explanation:
        if not self.api_key:
            return build_local_explanation(
                finding,
                fallback_reason="ANTHROPIC_API_KEY is not set",
            )

        payload = json.dumps(
            {
                "model": self.model,
                "max_tokens": 450,
                "temperature": 0.2,
                "system": CLAUDE_SYSTEM_PROMPT,
                "messages": [
                    {
                        "role": "user",
                        "content": build_finding_prompt(finding),
                    }
                ],
            }
        ).encode("utf-8")

        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": ANTHROPIC_VERSION,
            "content-type": "application/json",
        }

        try:
            raw_bytes = self._transport(CLAUDE_API_URL, headers, payload, self.timeout)
            response = json.loads(raw_bytes.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return build_local_explanation(
                finding,
                fallback_reason=f"Claude API HTTP {exc.code}",
            )
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return build_local_explanation(
                finding,
                fallback_reason=f"Claude API unreachable ({exc.__class__.__name__})",
            )
        except json.JSONDecodeError:
            return build_local_explanation(
                finding,
                fallback_reason="Claude API returned invalid JSON",
            )

        content_blocks = response.get("content", [])
        text_parts = [
            block.get("text", "")
            for block in content_blocks
            if isinstance(block, dict) and block.get("type") == "text"
        ]
        combined_text = "\n".join(text_parts).strip()
        parsed = parse_claude_reply(combined_text)
        if parsed is None:
            return build_local_explanation(
                finding,
                fallback_reason="Claude response could not be parsed into 3 parts",
            )

        summary, impact, fix = parsed
        return Explanation(
            summary=summary,
            impact=impact,
            fix=fix,
            source="claude",
            cached=False,
        )
