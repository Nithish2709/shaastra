"""Pydantic v2 schemas for Agent 2 (Investigate Agent) input, output, and trace."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class EvidenceEnvelope(BaseModel):
    """Normalized evidence envelope produced by Agent 1."""

    model_config = ConfigDict(extra="allow")

    artifact_id: str
    source_category: str
    source_system: str
    source_ts_utc: str
    ingested_ts_utc: str
    read_only_verified: bool
    content_sha256: str
    mime_type: str
    parse_status: str
    fingerprint: str
    structured_payload: dict[str, Any] = Field(default_factory=dict)
    unstructured_summary: str = ""
    security: dict[str, Any] = Field(default_factory=dict)
    lineage_hints: dict[str, Any] = Field(default_factory=dict)


class Agent1Input(BaseModel):
    """Normalized observation JSON input from Agent 1."""

    model_config = ConfigDict(extra="allow")

    schema_version: str
    run_id: str
    incident_id: str
    playbook_id: str
    first_affected_component: str
    evidence_envelopes: list[EvidenceEnvelope]

    classification: str = "unknown"
    failure_domain: str = "unknown"
    severity: str = "medium"
    loop_count: int = 0
    focus_directive: str = "initial"
    previously_rejected_hypotheses: list[str] = Field(default_factory=list)
    security_flags: list[dict[str, Any]] = Field(default_factory=list)


class HypothesisResult(BaseModel):
    """Outcome of testing a single failure hypothesis."""

    hypothesis_id: str
    statement: str
    status: Literal["confirmed", "rejected", "inconclusive"]
    supporting_evidence: list[str] = Field(default_factory=list)
    contradicting_evidence: list[str] = Field(default_factory=list)
    notes: str = ""


class TimelineEvent(BaseModel):
    """Chronological event grounded in a retrieved artifact."""

    timestamp_utc: str
    source_ts_utc: str
    ingested_ts_utc: str
    clock_skew_flag: bool = False
    artifact_id: str
    component_id: str
    event_type: Literal["change", "error", "metric_anomaly", "alert", "recovery"]
    summary: str


class DependencyGraph(BaseModel):
    """Upstream/downstream lineage and blast radius grounded in retrieved artifacts."""

    upstream: list[str] = Field(default_factory=list)
    downstream: list[str] = Field(default_factory=list)
    blast_radius_summary: str = ""
    evidence_refs: list[str] = Field(default_factory=list)


class EvidenceLedgerEntry(BaseModel):
    """Ledger record for every artifact retrieved during this investigation."""

    artifact_id: str
    source_category: str
    retrieved_via: str
    redacted: bool = False
    summary: str = ""


class MissingEvidenceEntry(BaseModel):
    """Honest record of unavailable or skipped evidence sources."""

    source_type: str
    reason: Literal[
        "unavailable",
        "expired",
        "permission_denied",
        "truncated",
        "not_queried",
    ]
    impact_on_investigation: str


class UsageStats(BaseModel):
    """Resource usage metrics for the investigation run."""

    model: str = "rule-based-v1"
    tokens_in: int = 0
    tokens_out: int = 0
    tool_calls: int = 0
    wall_clock_seconds: float = 0.0


class InvestigationPackage(BaseModel):
    """Output JSON package produced by Agent 2 for Agent 3."""

    schema_version: str = "1.0.0"
    run_id: str
    trace_id: str
    incident_id: str
    loop_count: int = 0
    hypotheses: list[HypothesisResult] = Field(default_factory=list)
    timeline: list[TimelineEvent] = Field(default_factory=list)
    dependency_graph: DependencyGraph = Field(default_factory=DependencyGraph)
    evidence_ledger: list[EvidenceLedgerEntry] = Field(default_factory=list)
    missing_evidence: list[MissingEvidenceEntry] = Field(default_factory=list)
    security_flags: list[dict[str, Any]] = Field(default_factory=list)
    trace_export_ref: str
    usage: UsageStats = Field(default_factory=UsageStats)


class TraceStep(BaseModel):
    """Single step in the append-only JSONL investigation trace."""

    step: int
    timestamp_utc: str
    action: str
    tool: str | None = None
    args_hash: str | None = None
    artifact_ids_returned: list[str] = Field(default_factory=list)
    hypothesis_id: str | None = None
    decision: str = ""
    security_flags: list[dict[str, Any]] = Field(default_factory=list)
    usage: dict[str, Any] = Field(default_factory=dict)
