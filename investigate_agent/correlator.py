"""Timeline builder, dependency/blast-radius mapper, and citation verifier."""

from __future__ import annotations

from typing import Any

from investigate_agent.schemas import DependencyGraph, HypothesisResult, TimelineEvent
from investigate_agent.tools.mock_sources import parse_utc

VALID_EVENT_TYPES = {"change", "error", "metric_anomaly", "alert", "recovery"}
CLOCK_SKEW_THRESHOLD_SECONDS = 60.0


def _infer_event_type(record: dict[str, Any], source: str) -> str:
    explicit = str(record.get("event_type", "")).lower()
    if explicit in VALID_EVENT_TYPES:
        return explicit
    if source in {"git_commits", "config"}:
        return "change"
    if source == "metrics":
        return "metric_anomaly"
    if source == "execution_history":
        status = str(record.get("status", "")).lower()
        return "recovery" if status == "success" else "error"
    if source == "logs":
        level = str(record.get("level", "")).upper()
        if level in {"ERROR", "FATAL", "CRITICAL"}:
            return "error"
        return "alert"
    return "alert"


def _summarize_record(record: dict[str, Any]) -> str:
    for key in ("summary", "message", "unstructured_summary"):
        val = record.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return f"Event from {record.get('source_system', 'unknown')}"


def build_timeline(
    retrieved_records: list[tuple[str, dict[str, Any]]],
    default_component: str,
) -> list[TimelineEvent]:
    """Build a chronologically sorted timeline from retrieved artifacts."""
    events: list[TimelineEvent] = []
    seen_ids: set[str] = set()

    for source, rec in retrieved_records:
        artifact_id = rec.get("artifact_id")
        if not artifact_id or artifact_id in seen_ids:
            continue
        seen_ids.add(str(artifact_id))

        source_ts = str(rec.get("source_ts_utc") or rec.get("timestamp_utc") or "")
        ingested_ts = str(rec.get("ingested_ts_utc") or source_ts)
        timestamp_utc = str(rec.get("timestamp_utc") or source_ts)
        if not timestamp_utc:
            continue

        skew = False
        dt_src = parse_utc(source_ts)
        dt_ing = parse_utc(ingested_ts)
        if dt_src is not None and dt_ing is not None:
            delta = (dt_ing - dt_src).total_seconds()
            skew = delta < 0 or abs(delta) > CLOCK_SKEW_THRESHOLD_SECONDS

        event_type = _infer_event_type(rec, source)
        component_id = str(rec.get("component_id") or default_component)

        events.append(
            TimelineEvent(
                timestamp_utc=timestamp_utc,
                source_ts_utc=source_ts,
                ingested_ts_utc=ingested_ts,
                clock_skew_flag=skew,
                artifact_id=str(artifact_id),
                component_id=component_id,
                event_type=event_type,  # type: ignore[arg-type]
                summary=_summarize_record(rec),
            )
        )

    events.sort(key=lambda ev: parse_utc(ev.timestamp_utc) or parse_utc("1970-01-01T00:00:00Z"))
    return events


def build_dependency_graph(
    retrieved_records: list[tuple[str, dict[str, Any]]],
    first_affected_component: str,
) -> DependencyGraph:
    """Derive upstream/downstream lineage and blast radius from retrieved metadata."""
    upstream: list[str] = []
    downstream: list[str] = []
    evidence_refs: list[str] = []
    sla_notes: list[str] = []

    for _source, rec in retrieved_records:
        artifact_id = rec.get("artifact_id")
        up = rec.get("upstream")
        down = rec.get("downstream")
        lineage = rec.get("lineage_hints")
        if isinstance(lineage, dict):
            up = up or lineage.get("upstream")
            down = down or lineage.get("downstream")

        contributed = False
        if isinstance(up, list):
            for item in up:
                s = str(item)
                if s not in upstream:
                    upstream.append(s)
                    contributed = True
        if isinstance(down, list):
            for item in down:
                s = str(item)
                if s not in downstream:
                    downstream.append(s)
                    contributed = True

        sla = rec.get("sla")
        if isinstance(sla, list) and sla:
            names = [str(item.get("name", "unnamed_sla")) for item in sla if isinstance(item, dict)]
            if names:
                sla_notes.append(f"SLAs at risk: {', '.join(names)}")
                contributed = True

        if contributed and artifact_id and str(artifact_id) not in evidence_refs:
            evidence_refs.append(str(artifact_id))

    if downstream:
        blast = (
            f"Failure in {first_affected_component} may impact downstream: "
            f"{', '.join(downstream)}."
        )
    else:
        blast = f"No downstream dependencies confirmed for {first_affected_component}."

    if sla_notes:
        blast = f"{blast} {' '.join(sla_notes)}."

    return DependencyGraph(
        upstream=upstream,
        downstream=downstream,
        blast_radius_summary=blast,
        evidence_refs=evidence_refs,
    )


def verify_citations(
    hypotheses: list[HypothesisResult],
    timeline: list[TimelineEvent],
    dependency_graph: DependencyGraph,
    retrieved_artifact_ids: set[str],
) -> tuple[list[HypothesisResult], list[TimelineEvent], DependencyGraph, int]:
    """Drop any artifact_id citation not present in `retrieved_artifact_ids`.

    Returns (clean_hypotheses, clean_timeline, clean_graph, dropped_count).
    """
    dropped = 0

    clean_hypotheses: list[HypothesisResult] = []
    for hyp in hypotheses:
        sup = [aid for aid in hyp.supporting_evidence if aid in retrieved_artifact_ids]
        con = [aid for aid in hyp.contradicting_evidence if aid in retrieved_artifact_ids]
        dropped += (len(hyp.supporting_evidence) - len(sup)) + (
            len(hyp.contradicting_evidence) - len(con)
        )
        status = hyp.status
        notes = hyp.notes
        if status == "confirmed" and not sup:
            status = "inconclusive"
            notes = f"{notes} [downgraded: no grounded supporting evidence]".strip()
        elif status == "rejected" and not con:
            status = "inconclusive"
            notes = f"{notes} [downgraded: no grounded contradicting evidence]".strip()

        clean_hypotheses.append(
            hyp.model_copy(
                update={
                    "status": status,
                    "supporting_evidence": sup,
                    "contradicting_evidence": con,
                    "notes": notes,
                }
            )
        )

    clean_timeline = [ev for ev in timeline if ev.artifact_id in retrieved_artifact_ids]
    dropped += len(timeline) - len(clean_timeline)

    clean_refs = [aid for aid in dependency_graph.evidence_refs if aid in retrieved_artifact_ids]
    dropped += len(dependency_graph.evidence_refs) - len(clean_refs)
    clean_graph = dependency_graph.model_copy(update={"evidence_refs": clean_refs})

    return clean_hypotheses, clean_timeline, clean_graph, dropped
