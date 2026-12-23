"""Deterministic Markdown renderer built strictly from ApprovalPackage JSON."""

from __future__ import annotations

from diagnose_agent.schemas import ApprovalPackage


def render_approval_markdown(package: ApprovalPackage) -> str:
    """Render an ApprovalPackage into a human-readable Markdown document.

    Adds NO facts absent from the JSON package.
    """
    lines: list[str] = []

    # Incident header
    lines.append(f"# Approval Package: {package.package_id}")
    lines.append("")
    lines.append(f"- **Incident ID:** `{package.incident_id}`")
    lines.append(f"- **Run ID:** `{package.run_id}`")
    lines.append(f"- **Trace ID:** `{package.trace_id}`")
    lines.append(f"- **Generated At (UTC):** `{package.generated_at_utc}`")
    lines.append(f"- **Severity:** `{package.severity}`")
    lines.append("")

    # Approval status banner
    lines.append("> **STATUS: PENDING HUMAN APPROVAL**")
    lines.append(f"> (`approval_status`: `{package.approval_status}`)")
    lines.append("")

    # Diagnosis
    lines.append("## Diagnosis")
    lines.append("")
    lines.append(package.diagnosis.summary)
    lines.append("")
    lines.append(f"- **Most Likely Root Cause:** {package.diagnosis.most_likely_root_cause}")
    lines.append(f"- **Confidence:** `{package.diagnosis.confidence}`")
    lines.append(f"- **Confidence Rationale:** {package.diagnosis.confidence_rationale}")
    rc = (
        ", ".join(f"`{hid}`" for hid in package.diagnosis.root_cause_hypothesis_ids)
        if package.diagnosis.root_cause_hypothesis_ids
        else "None"
    )
    ro = (
        ", ".join(f"`{hid}`" for hid in package.diagnosis.ruled_out_hypothesis_ids)
        if package.diagnosis.ruled_out_hypothesis_ids
        else "None"
    )
    lines.append(f"- **Root Cause Hypothesis IDs:** {rc}")
    lines.append(f"- **Ruled Out Hypothesis IDs:** {ro}")
    lines.append("")

    # Blast radius
    lines.append("## Blast Radius")
    lines.append("")
    comps = (
        ", ".join(f"`{c}`" for c in package.blast_radius.affected_components)
        if package.blast_radius.affected_components
        else "None"
    )
    br_refs = (
        ", ".join(f"`{r}`" for r in package.blast_radius.evidence_refs)
        if package.blast_radius.evidence_refs
        else "None"
    )
    lines.append(f"- **Affected Components:** {comps}")
    lines.append(f"- **Downstream Impact:** {package.blast_radius.downstream_impact}")
    lines.append(f"- **Evidence Refs:** {br_refs}")
    lines.append("")

    # Proposed actions table
    lines.append("## Proposed Actions")
    lines.append("")
    lines.append(
        "| Action ID | Type | Risk | Human Approval | Description | Rollback Plan | Evidence Refs |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for act in package.proposed_actions:
        refs = ", ".join(f"`{r}`" for r in act.evidence_refs) if act.evidence_refs else "None"
        desc = act.description.replace("|", "\\|").replace("\n", " ")
        rollback = act.rollback_plan.replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| `{act.action_id}` | `{act.action_type}` | `{act.risk_level}` | "
            f"`{str(act.requires_human_approval).lower()}` | {desc} | {rollback} | {refs} |"
        )
    lines.append("")

    # Missing evidence
    lines.append("## Missing Evidence")
    lines.append("")
    if package.missing_evidence_summary:
        for item in package.missing_evidence_summary:
            lines.append(f"- {item}")
    else:
        lines.append("- None")
    lines.append("")

    # Open questions
    lines.append("## Open Questions")
    lines.append("")
    if package.open_questions:
        for item in package.open_questions:
            lines.append(f"- {item}")
    else:
        lines.append("- None")
    lines.append("")

    # Citations
    lines.append("## Citations")
    lines.append("")
    if package.citations:
        for cid in package.citations:
            lines.append(f"- `{cid}`")
    else:
        lines.append("- None")
    lines.append("")

    return "\n".join(lines)
