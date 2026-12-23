"""Deterministic rule-based offline fallback provider for Agent 3."""

from __future__ import annotations

import json
from typing import Any


class OfflineProvider:
    """Produces a valid grounded approval package without any LLM or network call."""

    provider_name = "offline"
    model_name = "rule-based-offline-v1"

    def __init__(self) -> None:
        self.last_tokens_in = 0
        self.last_tokens_out = 0

    def complete(self, system: str, user: str, schema_hint: str = "") -> str:
        """Analyze the redacted Agent 2 JSON in `user` deterministically."""
        del system, schema_hint  # Not needed for deterministic offline logic.
        payload = self._extract_payload(user)

        hypotheses = payload.get("hypotheses", [])
        confirmed = [h for h in hypotheses if h.get("status") == "confirmed"]
        rejected = [h for h in hypotheses if h.get("status") == "rejected"]
        inconclusive = [h for h in hypotheses if h.get("status") == "inconclusive"]

        root_ids = [str(h["hypothesis_id"]) for h in confirmed if h.get("hypothesis_id")]
        ruled_out_ids = [str(h["hypothesis_id"]) for h in rejected if h.get("hypothesis_id")]

        # Per spec: "medium" when exactly one hypothesis is confirmed, "low" otherwise.
        confidence = "medium" if len(confirmed) == 1 else "low"
        if len(confirmed) == 1:
            rationale = (
                f"Exactly one hypothesis ({root_ids[0]}) was confirmed by Agent 2 evidence; "
                "offline rule-based mode caps confidence at medium pending human review."
            )
            most_likely = str(confirmed[0].get("statement", ""))
        elif len(confirmed) > 1:
            rationale = (
                f"{len(confirmed)} hypotheses were confirmed ({', '.join(root_ids)}); "
                "multiple contributing candidates keep offline confidence low until human triage."
            )
            most_likely = "; ".join(str(h.get("statement", "")) for h in confirmed)
        else:
            rationale = "No hypothesis was confirmed by Agent 2 evidence; confidence is low."
            most_likely = "Undetermined from current investigation evidence."

        dep_graph = payload.get("dependency_graph") or {}
        upstream = [str(c) for c in dep_graph.get("upstream", [])]
        downstream = [str(c) for c in dep_graph.get("downstream", [])]
        dep_refs = [str(r) for r in dep_graph.get("evidence_refs", [])]
        affected: list[str] = []
        for comp in [*upstream, *downstream]:
            if comp not in affected:
                affected.append(comp)
        for ev in payload.get("timeline", []):
            comp_id = ev.get("component_id")
            if comp_id and str(comp_id) not in affected:
                affected.append(str(comp_id))

        downstream_impact = str(
            dep_graph.get("blast_radius_summary")
            or (
                f"Potential downstream impact on: {', '.join(downstream)}."
                if downstream
                else "No downstream impact confirmed."
            )
        )

        # Gather grounded supporting evidence refs from confirmed hypotheses.
        confirmed_refs: list[str] = []
        for h in confirmed:
            for aid in h.get("supporting_evidence", []):
                s = str(aid)
                if s not in confirmed_refs:
                    confirmed_refs.append(s)

        actions: list[dict[str, Any]] = []
        if confirmed:
            actions.append(
                {
                    "action_id": "A1",
                    "description": (
                        "Review configuration and change history associated with confirmed "
                        f"hypothesis candidate(s): {', '.join(root_ids)}."
                    ),
                    "action_type": "config_review",
                    "risk_level": "low",
                    "requires_human_approval": True,
                    "rollback_plan": "Read-only review; no state changes made.",
                    "evidence_refs": confirmed_refs[:5],
                }
            )
            actions.append(
                {
                    "action_id": "A2",
                    "description": (
                        "Prepare a rollback proposal to revert the suspected change to the "
                        "last known-good state for human sign-off."
                    ),
                    "action_type": "rollback_proposal",
                    "risk_level": "medium",
                    "requires_human_approval": True,
                    "rollback_plan": "Re-apply the proposed change only after post-mortem approval.",
                    "evidence_refs": confirmed_refs[:5],
                }
            )
        actions.append(
            {
                "action_id": f"A{len(actions) + 1}",
                "description": (
                    "Monitor error rates and downstream SLA metrics until the incident is "
                    "cleared by an on-call engineer."
                ),
                "action_type": "monitoring",
                "risk_level": "low",
                "requires_human_approval": True,
                "rollback_plan": "Remove temporary monitoring alert overrides after recovery.",
                "evidence_refs": (confirmed_refs or dep_refs)[:5],
            }
        )

        missing_entries = payload.get("missing_evidence", [])
        missing_summary = [
            f"{m.get('source_type', 'unknown')} ({m.get('reason', 'unavailable')}): "
            f"{m.get('impact_on_investigation', '')}".strip()
            for m in missing_entries
            if isinstance(m, dict)
        ]

        if missing_summary:
            actions.append(
                {
                    "action_id": f"A{len(actions) + 1}",
                    "description": "Gather missing evidence sources to reduce diagnostic uncertainty.",
                    "action_type": "investigate",
                    "risk_level": "low",
                    "requires_human_approval": True,
                    "rollback_plan": "Read-only evidence collection; no rollback required.",
                    "evidence_refs": dep_refs[:3],
                }
            )

        open_questions = [
            f"Verify inconclusive hypothesis '{h.get('hypothesis_id')}': {h.get('statement')}"
            for h in inconclusive
        ]
        if not open_questions and missing_summary:
            open_questions.append("Can the unavailable evidence sources be retrieved before approval?")

        # Collect all citations referenced in this package.
        citations: list[str] = []
        for aid in [*confirmed_refs, *dep_refs]:
            if aid not in citations:
                citations.append(aid)
        for act in actions:
            for aid in act["evidence_refs"]:
                if aid not in citations:
                    citations.append(aid)

        severity = "high" if confirmed and downstream else ("medium" if confirmed else "low")
        summary = (
            f"Offline rule-based diagnosis for incident {payload.get('incident_id', 'unknown')}. "
            f"Confirmed hypothesis count: {len(confirmed)}; rejected: {len(rejected)}; "
            f"inconclusive: {len(inconclusive)}. "
            "All proposed actions are non-executing proposals awaiting human approval."
        )

        result = {
            "severity": severity,
            "diagnosis": {
                "summary": summary,
                "most_likely_root_cause": most_likely,
                "confidence": confidence,
                "confidence_rationale": rationale,
                "root_cause_hypothesis_ids": root_ids,
                "ruled_out_hypothesis_ids": ruled_out_ids,
            },
            "blast_radius": {
                "affected_components": affected,
                "downstream_impact": downstream_impact,
                "evidence_refs": dep_refs,
            },
            "proposed_actions": actions,
            "missing_evidence_summary": missing_summary,
            "open_questions": open_questions,
            "citations": citations,
        }
        return json.dumps(result)

    @staticmethod
    def _extract_payload(user: str) -> dict[str, Any]:
        """Parse the Agent 2 JSON object from the user message."""
        text = user.strip()
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                return data
        except json.JSONDecodeError:
            pass
        # Fallback if prompt wrapper text preceded the JSON object.
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end > start:
            return json.loads(text[start : end + 1])
        return {}
