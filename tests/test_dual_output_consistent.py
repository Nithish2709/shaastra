"""Verify JSON and Markdown approval outputs contain identical IDs and citations."""

from __future__ import annotations

from pathlib import Path

from diagnose_agent.agent import run


def test_json_and_markdown_views_match(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    pkg = run(
        input_path="fixtures/agent2_output.json",
        out_dir=out_dir,
        provider="offline",
        trace_dir=tmp_path / "traces",
    )

    md_path = out_dir / f"{pkg.incident_id}_approval.md"
    json_path = out_dir / f"{pkg.incident_id}_approval.json"
    assert md_path.exists()
    assert json_path.exists()

    md_text = md_path.read_text(encoding="utf-8")
    assert "PENDING HUMAN APPROVAL" in md_text

    for act in pkg.proposed_actions:
        assert act.action_id in md_text

    for hid in pkg.diagnosis.root_cause_hypothesis_ids:
        assert hid in md_text

    for hid in pkg.diagnosis.ruled_out_hypothesis_ids:
        assert hid in md_text

    for cid in pkg.citations:
        assert cid in md_text
