from __future__ import annotations

import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import httpx

from .config import RagSettings


def _retry_delay(response: httpx.Response, attempt: int) -> float:
    retry_after = response.headers.get("Retry-After")
    if retry_after:
        try:
            return max(0.0, float(retry_after))
        except ValueError:
            try:
                retry_at = parsedate_to_datetime(retry_after)
                if retry_at.tzinfo is None:
                    retry_at = retry_at.replace(tzinfo=timezone.utc)
                return max(0.0, (retry_at - datetime.now(timezone.utc)).total_seconds())
            except (TypeError, ValueError, OverflowError):
                pass
    return min(2 ** (attempt + 1), 30)


class OpenAICompatibleClient:
    def __init__(self, settings: RagSettings) -> None:
        self.settings = settings

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        base = self.settings.api_base_url
        endpoint = base if base.endswith("/chat/completions") else f"{base}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self.settings.api_key:
            headers["Authorization"] = f"Bearer {self.settings.api_key}"
        payload = {
            "model": self.settings.model,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }

        last_error: Exception | None = None
        for attempt in range(3):
            retry_delay = min(2 ** (attempt + 1), 30)
            try:
                response = httpx.post(
                    endpoint,
                    headers=headers,
                    json=payload,
                    timeout=self.settings.request_timeout_s,
                )
                response.raise_for_status()
                body = response.json()
                content = body["choices"][0]["message"]["content"]
                if not isinstance(content, str) or not content.strip():
                    raise ValueError("LLM response has no non-empty text content")
                return _strip_json_fence(content)
            except httpx.TransportError as exc:
                last_error = exc
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code != 429 and exc.response.status_code < 500:
                    raise RuntimeError(f"LLM API returned HTTP {exc.response.status_code}") from exc
                last_error = exc
                retry_delay = _retry_delay(exc.response, attempt)
            if attempt < 2:
                time.sleep(retry_delay)
        if last_error is None:
            raise RuntimeError("LLM request failed without an error response")
        if isinstance(last_error, httpx.HTTPStatusError):
            raise RuntimeError(
                f"LLM API remained unavailable after retries "
                f"(HTTP {last_error.response.status_code})"
            ) from last_error
        raise RuntimeError(f"LLM API request failed after retries: {last_error}") from last_error


def _strip_json_fence(content: str) -> str:
    value = content.strip()
    if value.startswith("```"):
        lines = value.splitlines()
        if len(lines) >= 3 and lines[-1].strip() == "```":
            return "\n".join(lines[1:-1]).strip()
    return value
