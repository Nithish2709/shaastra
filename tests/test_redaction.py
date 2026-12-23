"""Verify sensitive values are masked in helpers and in agent outputs/traces."""

from __future__ import annotations

from pathlib import Path

from investigate_agent.agent import run
from investigate_agent.security import redact_text


def test_redact_text_masks_secrets_and_pii() -> None:
    raw = (
        "Key=AKIAIOSFODNN7EXAMPLE email=ops@example.com ip=10.24.18.92 "
        "auth=Bearer eyJhbGciOiJIUzI1NiJ9.abc.def password=supersecret"
    )
    redacted, counts = redact_text(raw)

    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "ops@example.com" not in redacted
    assert "10.24.18.92" not in redacted
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
    assert "supersecret" not in redacted

    assert counts.get("aws_key", 0) == 1
    assert counts.get("email", 0) == 1
    assert counts.get("ipv4", 0) == 1
    assert counts.get("bearer_token", 0) == 1
    assert counts.get("credential", 0) >= 1


def test_agent_output_and_trace_contain_no_raw_secrets(tmp_path: Path) -> None:
    input_path = Path("investigate_agent/fixtures/agent1_input.json")
    out_dir = tmp_path / "out"
    trace_dir = tmp_path / "traces"
    audit_path = tmp_path / "audit" / "violations.jsonl"

    pkg = run(
        input_path=input_path,
        out_dir=out_dir,
        loop_count=0,
        trace_dir=trace_dir,
        audit_path=audit_path,
    )

    out_file = out_dir / f"{pkg.run_id}_investigate_loop0.json"
    out_text = out_file.read_text(encoding="utf-8")
    assert "AKIAIOSFODNN7EXAMPLE" not in out_text
    assert "ops@example.com" not in out_text
    assert "10.24.18.92" not in out_text

    for trace_file in trace_dir.glob("*.jsonl"):
        trace_text = trace_file.read_text(encoding="utf-8")
        assert "AKIAIOSFODNN7EXAMPLE" not in trace_text
        assert "ops@example.com" not in trace_text
