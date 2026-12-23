"""Verify correlator drops any citation not retrieved during this run."""

from __future__ import annotations

from investigate_agent.correlator import verify_citations
from investigate_agent.schemas import DependencyGraph, HypothesisResult, TimelineEvent


def test_ungrounded_citations_are_dropped() -> None:
    retrieved = {"art_log_001", "art_meta_001"}

    hypotheses = [
        HypothesisResult(
            hypothesis_id="h1",
            statement="test hypothesis",
            status="confirmed",
            supporting_evidence=["art_log_001", "art_hallucinated_999"],
            contradicting_evidence=["art_fake_888"],
            notes="note",
        ),
        HypothesisResult(
            hypothesis_id="h2",
            statement="only fake evidence",
            status="confirmed",
            supporting_evidence=["art_hallucinated_777"],
            contradicting_evidence=[],
            notes="note",
        ),
    ]
    timeline = [
        TimelineEvent(
            timestamp_utc="2026-12-23T18:10:00Z",
            source_ts_utc="2026-12-23T18:10:00Z",
            ingested_ts_utc="2026-12-23T18:10:01Z",
            clock_skew_flag=False,
            artifact_id="art_log_001",
            component_id="comp_a",
            event_type="error",
            summary="real event",
        ),
        TimelineEvent(
            timestamp_utc="2026-12-23T18:11:00Z",
            source_ts_utc="2026-12-23T18:11:00Z",
            ingested_ts_utc="2026-12-23T18:11:01Z",
            clock_skew_flag=False,
            artifact_id="art_hallucinated_123",
            component_id="comp_a",
            event_type="error",
            summary="fake event",
        ),
    ]
    graph = DependencyGraph(
        upstream=["raw_events_gcs"],
        downstream=["rev_dashboard_bq"],
        blast_radius_summary="impact",
        evidence_refs=["art_meta_001", "art_fake_meta"],
    )

    clean_h, clean_t, clean_g, dropped = verify_citations(
        hypotheses, timeline, graph, retrieved
    )

    assert dropped == 5
    assert clean_h[0].supporting_evidence == ["art_log_001"]
    assert clean_h[0].contradicting_evidence == []
    assert clean_h[0].status == "confirmed"
    # h2 lost all supporting evidence, so it must be downgraded to inconclusive.
    assert clean_h[1].supporting_evidence == []
    assert clean_h[1].status == "inconclusive"
    assert [ev.artifact_id for ev in clean_t] == ["art_log_001"]
    assert clean_g.evidence_refs == ["art_meta_001"]
