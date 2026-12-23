"""Pydantic v2 schemas for Agent 3 (Diagnose & Approval Agent)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Agent2Hypothesis(BaseModel):
    """Single hypothesis entry produced by Agent 2."""

    model_config = ConfigDict(extra="allow")

    hypothesis_id: str
    statement: str
    status: Literal["confirmed", "rejected", "inconclusive"]
    supporting_evidence: list[str] = Field(default_factory=list)
    contradicting_evidence: list[str] = Field(default_factory=list)
    notes: str = ""


class Agent2Output(BaseModel):
    """Normalized investigation package JSON input from Agent 2."""

    model_config = ConfigDict(extra="allow")

    schema_version: str
    run_id: str
    trace_id: str
    incident_id: str
    loop_count: int
    hypotheses: list[Agent2Hypothesis]
    timeline: list[dict[str, Any]]
    dependency_graph: dict[str, Any]
    evidence_ledger: list[dict[str, Any]]
    missing_evidence: list[dict[str, Any]]

    security_flags: list[dict[str, Any]] = Field(default_factory=list)
    usage: dict[str, Any] = Field(default_factory=dict)
    trace_export_ref: str | None = None


class Diagnosis(BaseModel):
    """Root-cause diagnosis block inside the approval package."""

    summary: str
    most_likely_root_cause: str
    confidence: Literal["high", "medium", "low"]
    confidence_rationale: str
    root_cause_hypothesis_ids: list[str] = Field(default_factory=list)
    ruled_out_hypothesis_ids: list[str] = Field(default_factory=list)


class BlastRadius(BaseModel):
    """Affected components and downstream impact."""

    affected_components: list[str] = Field(default_factory=list)
    downstream_impact: str
    evidence_refs: list[str] = Field(default_factory=list)


class ProposedAction(BaseModel):
    """Proposed remediation action awaiting human approval."""

    action_id: str
    description: str
    action_type: Literal[
        "investigate",
        "config_review",
        "rollback_proposal",
        "restart_proposal",
        "escalation",
        "monitoring",
    ]
    risk_level: Literal["low", "medium", "high"]
    requires_human_approval: bool = True
    rollback_plan: str
    evidence_refs: list[str] = Field(default_factory=list)


class LLMDiagnosisResponse(BaseModel):
    """Schema the LLM (or offline provider) must return.

    Excludes package_id, generated_at_utc, approval_status, security, and usage,
    which are always populated deterministically by Agent 3 code.
    """

    model_config = ConfigDict(extra="allow")

    severity: Literal["low", "medium", "high", "critical"]
    diagnosis: Diagnosis
    blast_radius: BlastRadius
    proposed_actions: list[ProposedAction]
    missing_evidence_summary: list[str] = Field(default_factory=list)
    open_questions: list[str] = Field(default_factory=list)
    citations: list[str] = Field(default_factory=list)


class SecurityMetadata(BaseModel):
    """Security and provider audit metadata attached to the approval package."""

    redaction_counts: dict[str, int] = Field(default_factory=dict)
    quarantined_items: int = 0
    llm_provider: str
    llm_model: str


class UsageStats(BaseModel):
    """LLM and wall-clock usage stats."""

    tokens_in: int = 0
    tokens_out: int = 0
    llm_calls: int = 0
    wall_clock_seconds: float = 0.0


class ApprovalPackage(BaseModel):
    """Final machine-readable approval package emitted for human review."""

    schema_version: str = "1.0.0"
    package_id: str
    incident_id: str
    run_id: str
    trace_id: str
    generated_at_utc: str
    approval_status: Literal["pending_human_approval"] = "pending_human_approval"
    severity: Literal["low", "medium", "high", "critical"]
    diagnosis: Diagnosis
    blast_radius: BlastRadius
    proposed_actions: list[ProposedAction]
    missing_evidence_summary: list[str] = Field(default_factory=list)
    open_questions: list[str] = Field(default_factory=list)
    citations: list[str] = Field(default_factory=list)
    security: SecurityMetadata
    usage: UsageStats = Field(default_factory=UsageStats)


class TraceStep(BaseModel):
    """Single step in traces/<trace_id>_diagnose.jsonl."""

    step: int
    timestamp_utc: str
    action: str
    provider: str | None = None
    model: str | None = None
    prompt_hash: str | None = None
    response_hash: str | None = None
    validation_ok: bool | None = None
    fallback_used: bool = False
    guardrail_actions: list[str] = Field(default_factory=list)
    security_flags: list[dict[str, Any]] = Field(default_factory=list)
    usage: dict[str, Any] = Field(default_factory=dict)
