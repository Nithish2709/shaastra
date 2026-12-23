"""Verify offline fallback produces a valid package when GROQ_API_KEY is absent."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from diagnose_agent.agent import run


def test_missing_groq_key_falls_back_to_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_MODEL", raising=False)

    out_dir = tmp_path / "out"
    trace_dir = tmp_path / "traces"
    pkg = run(
        input_path="fixtures/agent2_output.json",
        out_dir=out_dir,
        provider="groq",
        trace_dir=trace_dir,
        env_path=tmp_path / "nonexistent.env",
    )

    assert pkg.approval_status == "pending_human_approval"
    assert pkg.security.llm_provider == "offline"
    assert all(act.requires_human_approval is True for act in pkg.proposed_actions)

    # Confirm trace recorded fallback_used=True.
    trace_file = next(trace_dir.glob("*_diagnose.jsonl"))
    steps = [json.loads(line) for line in trace_file.read_text(encoding="utf-8").splitlines()]
    assert any(step.get("fallback_used") is True for step in steps)
