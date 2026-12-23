"""Protocol definition for pluggable LLM providers."""

from __future__ import annotations

from typing import Protocol


class LLMProvider(Protocol):
    """Minimal provider interface used by Reasoner."""

    provider_name: str
    model_name: str
    last_tokens_in: int
    last_tokens_out: int

    def complete(self, system: str, user: str, schema_hint: str = "") -> str:
        """Return raw JSON text response from the provider."""
        ...
