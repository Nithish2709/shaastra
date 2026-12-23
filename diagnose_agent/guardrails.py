"""Guardrails for Agent 3: citation verification, hypothesis check, forbidden actions."""

from __future__ import annotations

import re

from diagnose_agent.schemas import (
    Agent2Output,
    ApprovalPackage,
    LLMDiagnosisResponse,
    ProposedAction,
)

# Forbidden execution verbs / phrases inside proposed action descriptions.
FORBIDDEN_ACTION_RE = re.compile(
    r"(?i)\b(?:"
    r"restart\s+(?:the\s+\w+\s+)?now"
    r"|redeploy\s+now"
    r"|deploy"
    r"|drop\s+(?:table|database|schema)?"
    r"|delete"
    r"|grant"
    r"|merge"
    r"|push"
    r"|run\s+this\s+command"
    r")\b"
)


def valid_artifact_ids(agent2: Agent2Output) -> set[str]:
    """Collect every grounded artifact_id from Agent 2's evidence_ledger and timeline."""
    ids: set[str] = set()
    for entry in agent2.evidence_ledger:
        if isinstance(entry, dict) and entry.get("artifact_id"):
            ids.add(str(entry["artifact_id"]))
    for event in agent2.timeline:
        if isinstance(event, dict) and event.get("artifact_id"):
            ids.add(str(event["artifact_id"]))
    return ids


def valid_hypothesis_ids(agent2: Agent2Output) -> set[str]:
    """Collect every hypothesis_id present in Agent 2's input."""
    return {h.hypothesis_id for h in agent2.hypotheses}


def apply_guardrails(
    response: LLMDiagnosisResponse,
    agent2: Agent2Output,
) -> tuple[LLMDiagnosisResponse, list[str]]:
    """Enforce citation grounding, hypothesis validity, and safe proposed actions.

    Returns (sanitized_response, guardrail_actions_log).
    """
    actions_log: list[str] = []
    allowed_artifacts = valid_artifact_ids(agent2)
    allowed_hypotheses = valid_hypothesis_ids(agent2)

    # 1. Verify hypothesis IDs exist in Agent 2 input.
    rc_ids = []
    for hid in response.diagnosis.root_cause_hypothesis_ids:
        if hid in allowed_hypotheses:
            rc_ids.append(hid)
        else:
            actions_log.append(f"removed_invalid_root_cause_hypothesis:{hid}")

    ro_ids = []
    for hid in response.diagnosis.ruled_out_hypothesis_ids:
        if hid in allowed_hypotheses:
            ro_ids.append(hid)
        else:
            actions_log.append(f"removed_invalid_ruled_out_hypothesis:{hid}")

    diagnosis = response.diagnosis.model_copy(
        update={
            "root_cause_hypothesis_ids": rc_ids,
            "ruled_out_hypothesis_ids": ro_ids,
        }
    )

    # 2. Verify blast_radius evidence_refs.
    br_refs = []
    for aid in response.blast_radius.evidence_refs:
        if aid in allowed_artifacts:
            br_refs.append(aid)
        else:
            actions_log.append(f"removed_ungrounded_citation:blast_radius:{aid}")
    blast_radius = response.blast_radius.model_copy(update={"evidence_refs": br_refs})

    # 3. Verify proposed actions: grounded citations, no forbidden commands, human approval forced.
    clean_actions: list[ProposedAction] = []
    for act in response.proposed_actions:
        act_refs = []
        for aid in act.evidence_refs:
            if aid in allowed_artifacts:
                act_refs.append(aid)
            else:
                actions_log.append(f"removed_ungrounded_citation:{act.action_id}:{aid}")

        description = act.description
        action_type = act.action_type
        match = FORBIDDEN_ACTION_RE.search(description)
        if match:
            action_type = "escalation"
            description = (
                f"{description} "
                f"[GUARDRAIL: converted to escalation due to forbidden action '{match.group(0)}'; "
                "requires explicit human execution.]"
            )
            actions_log.append(
                f"blocked_forbidden_action:{act.action_id}:{match.group(0).lower()}"
            )

        clean_actions.append(
            act.model_copy(
                update={
                    "description": description,
                    "action_type": action_type,
                    "requires_human_approval": True,
                    "evidence_refs": act_refs,
                }
            )
        )

    # 4. Verify top-level citations and ensure every nested grounded ref is included.
    clean_citations: list[str] = []
    for aid in response.citations:
        if aid in allowed_artifacts:
            if aid not in clean_citations:
                clean_citations.append(aid)
        else:
            actions_log.append(f"removed_ungrounded_citation:citations:{aid}")

    for aid in [*br_refs, *(ref for a in clean_actions for ref in a.evidence_refs)]:
        if aid in allowed_artifacts and aid not in clean_citations:
            clean_citations.append(aid)

    sanitized = response.model_copy(
        update={
            "diagnosis": diagnosis,
            "blast_radius": blast_radius,
            "proposed_actions": clean_actions,
            "citations": clean_citations,
        }
    )
    return sanitized, actions_log


def enforce_package_invariants(package: ApprovalPackage) -> ApprovalPackage:
    """Guarantee approval_status and requires_human_approval invariants."""
    safe_actions = [
        act.model_copy(update={"requires_human_approval": True})
        for act in package.proposed_actions
    ]
    return package.model_copy(
        update={
            "approval_status": "pending_human_approval",
            "proposed_actions": safe_actions,
        }
    )
