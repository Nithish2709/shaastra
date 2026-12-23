"""Verify missing or empty fixtures are honestly reported in missing_evidence."""

from __future__ import annotations

import shutil
from pathlib import Path

from investigate_agent.agent import run


def test_missing_and_empty_fixtures_reported(tmp_path: Path) -> None:
    fixtures_copy = tmp_path / "fixtures"
    shutil.copytree("investigate_agent/fixtures", fixtures_copy)

    # Delete git_commits.json and empty out metrics.json.
    (fixtures_copy / "git_commits.json").unlink()
    (fixtures_copy / "metrics.json").write_text("", encoding="utf-8")

    out_dir = tmp_path / "out"
    trace_dir = tmp_path / "traces"
    pkg = run(
        input_path=fixtures_copy / "agent1_input.json",
        out_dir=out_dir,
        loop_count=0,
        fixtures_dir=fixtures_copy,
        trace_dir=trace_dir,
        audit_path=tmp_path / "audit" / "violations.jsonl",
    )

    missing_by_source = {m.source_type: m.reason for m in pkg.missing_evidence}
    assert missing_by_source.get("git_commits") == "unavailable"
    assert missing_by_source.get("metrics") == "unavailable"
