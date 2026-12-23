"""Verify GroqProvider uses httpx correctly, retries on 429/5xx, and masks keys."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from diagnose_agent.agent import run
from diagnose_agent.providers.groq_provider import GroqProvider, GroqProviderError


def _valid_llm_json() -> str:
    return json.dumps(
        {
            "severity": "high",
            "diagnosis": {
                "summary": "DB config drift changed host/port and exhausted connections.",
                "most_likely_root_cause": "Misconfigured db.host and db.port in billing config.",
                "confidence": "medium",
                "confidence_rationale": "Confirmed by config and commit artifacts.",
                "root_cause_hypothesis_ids": ["hyp_config_drift"],
                "ruled_out_hypothesis_ids": ["hyp_schema_mismatch"],
            },
            "blast_radius": {
                "affected_components": ["daily_billing_etl", "rev_dashboard_bq"],
                "downstream_impact": "Revenue dashboard freshness delayed.",
                "evidence_refs": ["art_meta_001"],
            },
            "proposed_actions": [
                {
                    "action_id": "A1",
                    "description": "Review db.host and db.port configuration diff.",
                    "action_type": "config_review",
                    "risk_level": "low",
                    "requires_human_approval": True,
                    "rollback_plan": "Read-only review; no rollback needed.",
                    "evidence_refs": ["art_cfg_001", "art_commit_001"],
                }
            ],
            "missing_evidence_summary": ["past_incidents unavailable"],
            "open_questions": ["Was the config change approved?"],
            "citations": ["art_cfg_001", "art_commit_001", "art_meta_001"],
        }
    )


def test_groq_provider_mocked_retry_and_env_model(tmp_path: Path) -> None:
    calls = {"count": 0}
    seen_models: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        body = json.loads(request.content.decode("utf-8"))
        seen_models.append(body["model"])
        assert body["response_format"] == {"type": "json_object"}
        if calls["count"] == 1:
            return httpx.Response(429, text="rate limited")
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": _valid_llm_json()}}],
                "usage": {"prompt_tokens": 120, "completion_tokens": 80},
            },
        )

    transport = httpx.MockTransport(handler)
    mock_client = httpx.Client(transport=transport)
    provider = GroqProvider(
        api_key="gsk_test_secret_123",
        model="llama-3.3-70b-versatile",
        backoff_seconds=0.0,
        client=mock_client,
    )

    pkg = run(
        input_path="fixtures/agent2_output.json",
        out_dir=tmp_path / "out",
        provider="groq",
        trace_dir=tmp_path / "traces",
        llm_provider=provider,
    )

    assert calls["count"] == 2
    assert seen_models == ["llama-3.3-70b-versatile", "llama-3.3-70b-versatile"]
    assert pkg.security.llm_provider == "groq"
    assert pkg.security.llm_model == "llama-3.3-70b-versatile"
    assert pkg.usage.tokens_in == 120
    assert pkg.usage.tokens_out == 80
    assert pkg.approval_status == "pending_human_approval"


def test_groq_provider_masks_api_key_in_error() -> None:
    secret = "gsk_super_secret_key_xyz"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text=f"Invalid key {secret}")

    mock_client = httpx.Client(transport=httpx.MockTransport(handler))
    provider = GroqProvider(
        api_key=secret,
        model="test-model",
        backoff_seconds=0.0,
        client=mock_client,
    )

    with pytest.raises(GroqProviderError) as exc_info:
        provider.complete("sys", "user")

    assert secret not in str(exc_info.value)
    assert "[REDACTED_SECRET]" in str(exc_info.value)
