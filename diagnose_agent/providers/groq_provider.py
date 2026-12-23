"""Groq chat completions provider using httpx."""

from __future__ import annotations

import os
import time
from typing import Any

import httpx

from diagnose_agent.security import mask_secret

GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"


class GroqProviderError(RuntimeError):
    """Raised when Groq API call fails (with API key always masked)."""


class GroqProvider:
    """Calls Groq chat completions in JSON object mode with one retry on 429/5xx."""

    provider_name = "groq"

    def __init__(
        self,
        *,
        api_key: str | None = None,
        model: str | None = None,
        timeout_seconds: float | None = None,
        backoff_seconds: float = 0.5,
        client: httpx.Client | None = None,
    ) -> None:
        self._api_key = api_key if api_key is not None else os.environ.get("GROQ_API_KEY", "")
        self.model_name = model if model is not None else os.environ.get("GROQ_MODEL", "")
        raw_timeout = os.environ.get("GROQ_TIMEOUT_SECONDS", "30")
        self.timeout_seconds = (
            timeout_seconds if timeout_seconds is not None else float(raw_timeout or 30)
        )
        self.backoff_seconds = backoff_seconds
        self._client = client
        self.last_tokens_in = 0
        self.last_tokens_out = 0

        if not self._api_key:
            raise GroqProviderError("GROQ_API_KEY is not set in the environment.")
        if not self.model_name:
            raise GroqProviderError("GROQ_MODEL is not set in the environment.")

    def _safe_error(self, message: str) -> GroqProviderError:
        return GroqProviderError(mask_secret(message, self._api_key))

    def _post_once(self, payload: dict[str, Any]) -> httpx.Response:
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        if self._client is not None:
            return self._client.post(
                GROQ_API_URL,
                headers=headers,
                json=payload,
                timeout=self.timeout_seconds,
            )
        with httpx.Client(timeout=self.timeout_seconds) as client:
            return client.post(GROQ_API_URL, headers=headers, json=payload)

    def complete(self, system: str, user: str, schema_hint: str = "") -> str:
        """Send a chat completion request to Groq and return the JSON message content."""
        user_content = user
        if schema_hint:
            user_content = f"{user}\n\nRequired JSON schema:\n{schema_hint}"

        payload: dict[str, Any] = {
            "model": self.model_name,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user_content},
            ],
            "response_format": {"type": "json_object"},
            "temperature": 0,
        }

        last_err: str | None = None
        for attempt in range(2):
            try:
                response = self._post_once(payload)
            except httpx.HTTPError as exc:
                last_err = f"Groq HTTP request failed: {exc}"
                if attempt == 0:
                    time.sleep(self.backoff_seconds)
                    continue
                raise self._safe_error(last_err) from None

            if response.status_code == 429 or 500 <= response.status_code < 600:
                last_err = f"Groq API returned HTTP {response.status_code}: {response.text[:300]}"
                if attempt == 0:
                    time.sleep(self.backoff_seconds)
                    continue
                raise self._safe_error(last_err)

            if response.status_code >= 400:
                raise self._safe_error(
                    f"Groq API returned HTTP {response.status_code}: {response.text[:300]}"
                )

            try:
                data = response.json()
                usage = data.get("usage") or {}
                self.last_tokens_in = int(usage.get("prompt_tokens", 0))
                self.last_tokens_out = int(usage.get("completion_tokens", 0))
                content = data["choices"][0]["message"]["content"]
            except (KeyError, IndexError, ValueError, TypeError) as exc:
                raise self._safe_error(f"Unexpected Groq response structure: {exc}") from None

            if not isinstance(content, str):
                raise self._safe_error("Groq response content was not a string.")
            return content

        raise self._safe_error(last_err or "Groq API request failed.")
