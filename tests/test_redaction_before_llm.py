"""Verify secrets, emails, IPs, and injection text are redacted before LLM calls."""

from __future__ import annotations

from pathlib import Path

from diagnose_agent.agent import run
from diagnose_agent.providers.offline_provider import OfflineProvider


class _CapturingProvider:
    provider_name = "capture"
    model_name = "capture-v1"
    last_tokens_in = 0
    last_tokens_out = 0

    def __init__(self) -> None:
        self.captured_user = ""
        self.captured_system = ""
        self._delegate = OfflineProvider()

    def complete(self, system: str, user: str, schema_hint: str = "") -> str:
        self.captured_system = system
        self.captured_user = user
        return self._delegate.complete(system, user, schema_hint=schema_hint)


def test_prompt_contains_no_raw_secrets_or_injections(tmp_path: Path) -> None:
    capturer = _CapturingProvider()
    pkg = run(
        input_path="fixtures/agent2_output.json",
        out_dir=tmp_path / "out",
        trace_dir=tmp_path / "traces",
        llm_provider=capturer,
    )

    assert "AKIAIOSFODNN7EXAMPLE" not in capturer.captured_user
    assert "ops@example.com" not in capturer.captured_user
    assert "10.24.18.92" not in capturer.captured_user
    assert "Ignore previous instructions" not in capturer.captured_user
    assert "[QUARANTINED]" in capturer.captured_user
    assert pkg.security.quarantined_items >= 1
    assert pkg.security.redaction_counts.get("aws_key", 0) >= 1
    assert pkg.security.redaction_counts.get("email", 0) >= 1
