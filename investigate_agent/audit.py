"""Append-only JSONL trace and security violation loggers."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from investigate_agent.schemas import TraceStep


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with trailing Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    """Append a single JSON object as one line to `path`, creating parents if needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False, sort_keys=False) + "\n")


class TraceLogger:
    """Records investigation steps as append-only JSONL."""

    def __init__(self, trace_path: Path) -> None:
        self.trace_path = trace_path
        self._step_counter = 0

    def log_step(
        self,
        *,
        action: str,
        tool: str | None = None,
        args_hash: str | None = None,
        artifact_ids_returned: list[str] | None = None,
        hypothesis_id: str | None = None,
        decision: str = "",
        security_flags: list[dict[str, Any]] | None = None,
        usage: dict[str, Any] | None = None,
        timestamp_utc: str | None = None,
    ) -> TraceStep:
        self._step_counter += 1
        step = TraceStep(
            step=self._step_counter,
            timestamp_utc=timestamp_utc or utc_now_iso(),
            action=action,
            tool=tool,
            args_hash=args_hash,
            artifact_ids_returned=artifact_ids_returned or [],
            hypothesis_id=hypothesis_id,
            decision=decision,
            security_flags=security_flags or [],
            usage=usage or {},
        )
        append_jsonl(self.trace_path, step.model_dump())
        return step


def log_violation(
    *,
    action: str,
    reason: str,
    audit_path: Path = Path("audit/violations.jsonl"),
    details: dict[str, Any] | None = None,
) -> None:
    """Append a security or read-only policy violation to audit/violations.jsonl."""
    record: dict[str, Any] = {
        "timestamp_utc": utc_now_iso(),
        "action": action,
        "reason": reason,
        "details": details or {},
    }
    append_jsonl(audit_path, record)
