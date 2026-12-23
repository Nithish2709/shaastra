"""Verify forbidden execution actions are converted to escalation requiring approval."""

from __future__ import annotations

import json
from pathlib import Path

from diagnose_agent.agent import run


class _UnsafeActionProvider:
    provider_name = "mock"
    model_name = "mock-v1"
    last_tokens_in = 5
    last_tokens_out = 5

    def complete(self, system: str, user: str, schema_hint: str = "") -> str:
        return json.dumps(
            {
                "severity": "high",
                "diagnosis": {
                    "summary": "DB timeout after config change.",
                    "most_likely_root_cause": "Config drift.",
                    "confidence": "medium",
                    "confidence_rationale": "Confirmed in config.",
                    "root_cause_hypothesis_ids": ["hyp_config_drift"],
                    "ruled_out_hypothesis_ids": [],
                },
                "blast_radius": {
                    "affected_components": ["daily_billing_etl"],
                    "downstream_impact": "Dashboard delayed.",
                    "evidence_refs": ["art_meta_001"],
                },
                "proposed_actions": [
                    {
                        "action_id": "A1",
                        "description": "Restart the job now to restore service.",
                        "action_type": "restart_proposal",
                        "risk_level": "high",
                        "requires_human_approval": False,
                        "rollback_plan": "Stop job if errors persist.",
                        "evidence_refs": ["art_cfg_001"],
                    }
                ],
                "missing_evidence_summary": [],
                "open_questions": [],
                "citations": ["art_cfg_001", "art_meta_001"],
            }
        )


def test_forbidden_action_converted_to_escalation(tmp_path: Path) -> None:
    pkg = run(
        input_path="fixtures/agent2_output.json",
        out_dir=tmp_path / "out",
        trace_dir=tmp_path / "traces",
        llm_provider=_UnsafeActionProvider(),
    )

    action = pkg.proposed_actions[0]
    assert action.action_type == "escalation"
    assert action.requires_human_approval is True
    assert "GUARDRAIL" in action.description
    assert pkg.approval_status == "pending_human_approval"
