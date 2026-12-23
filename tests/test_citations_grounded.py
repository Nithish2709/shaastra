"""Verify fabricated citations and invalid hypothesis IDs are removed and logged."""

from __future__ import annotations

import json
from pathlib import Path

from diagnose_agent.agent import run


class _FakeCitationProvider:
    provider_name = "mock"
    model_name = "mock-v1"
    last_tokens_in = 10
    last_tokens_out = 10

    def complete(self, system: str, user: str, schema_hint: str = "") -> str:
        return json.dumps(
            {
                "severity": "high",
                "diagnosis": {
                    "summary": "Test diagnosis with hallucinated refs.",
                    "most_likely_root_cause": "Config drift.",
                    "confidence": "medium",
                    "confidence_rationale": "Test rationale.",
                    "root_cause_hypothesis_ids": ["hyp_config_drift", "hyp_fake_999"],
                    "ruled_out_hypothesis_ids": ["hyp_schema_mismatch", "hyp_ghost"],
                },
                "blast_radius": {
                    "affected_components": ["daily_billing_etl"],
                    "downstream_impact": "Delayed dashboard.",
                    "evidence_refs": ["art_meta_001", "art_hallucinated_br"],
                },
                "proposed_actions": [
                    {
                        "action_id": "A1",
                        "description": "Review config change.",
                        "action_type": "config_review",
                        "risk_level": "low",
                        "requires_human_approval": True,
                        "rollback_plan": "No change made.",
                        "evidence_refs": ["art_cfg_001", "art_fake_action"],
                    }
                ],
                "missing_evidence_summary": [],
                "open_questions": [],
                "citations": ["art_cfg_001", "art_fabricated_001"],
            }
        )


def test_fabricated_citations_removed_and_logged(tmp_path: Path) -> None:
    trace_dir = tmp_path / "traces"
    pkg = run(
        input_path="fixtures/agent2_output.json",
        out_dir=tmp_path / "out",
        trace_dir=trace_dir,
        llm_provider=_FakeCitationProvider(),
    )

    assert "art_fabricated_001" not in pkg.citations
    assert "art_hallucinated_br" not in pkg.blast_radius.evidence_refs
    assert "art_fake_action" not in pkg.proposed_actions[0].evidence_refs
    assert "hyp_fake_999" not in pkg.diagnosis.root_cause_hypothesis_ids
    assert "hyp_ghost" not in pkg.diagnosis.ruled_out_hypothesis_ids
    assert "art_cfg_001" in pkg.citations

    trace_file = next(trace_dir.glob("*_diagnose.jsonl"))
    steps = [json.loads(line) for line in trace_file.read_text(encoding="utf-8").splitlines()]
    guardrail_logs = [a for s in steps for a in s.get("guardrail_actions", [])]
    assert any("art_fabricated_001" in g for g in guardrail_logs)
    assert any("hyp_fake_999" in g for g in guardrail_logs)
