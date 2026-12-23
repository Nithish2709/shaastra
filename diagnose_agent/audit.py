"""Append-only JSONL trace logger for Agent 3."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from diagnose_agent.schemas import TraceStep


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with trailing Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_short(text: str) -> str:
    """Return a short deterministic SHA-256 hash prefix for tracing."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


class TraceLogger:
    """Writes one JSON object per line to traces/<trace_id>_diagnose.jsonl."""

    def __init__(self, trace_path: Path) -> None:
        self.trace_path = trace_path
        self._step_counter = 0

    def log_step(
        self,
        *,
        action: str,
        provider: str | None = None,
        model: str | None = None,
        prompt_hash: str | None = None,
        response_hash: str | None = None,
        validation_ok: bool | None = None,
        fallback_used: bool = False,
        guardrail_actions: list[str] | None = None,
        security_flags: list[dict[str, Any]] | None = None,
        usage: dict[str, Any] | None = None,
    ) -> TraceStep:
        self._step_counter += 1
        step = TraceStep(
            step=self._step_counter,
            timestamp_utc=utc_now_iso(),
            action=action,
            provider=provider,
            model=model,
            prompt_hash=prompt_hash,
            response_hash=response_hash,
            validation_ok=validation_ok,
            fallback_used=fallback_used,
            guardrail_actions=guardrail_actions or [],
            security_flags=security_flags or [],
            usage=usage or {},
        )
        self.trace_path.parent.mkdir(parents=True, exist_ok=True)
        with self.trace_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(step.model_dump(), ensure_ascii=False) + "\n")
        return step
