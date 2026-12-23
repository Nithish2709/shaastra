"""Verify targeted_retry skips previously rejected hypotheses and writes loop1 output."""

from __future__ import annotations

import json
from pathlib import Path

from investigate_agent.agent import run


def test_targeted_retry_skips_rejected_hypotheses(tmp_path: Path) -> None:
    base = json.loads(Path("investigate_agent/fixtures/agent1_input.json").read_text(encoding="utf-8"))
    base["loop_count"] = 1
    base["focus_directive"] = "targeted_retry"
    base["previously_rejected_hypotheses"] = ["hyp_schema_mismatch", "hyp_upstream_freshness"]

    input_path = tmp_path / "agent1_loop1.json"
    input_path.write_text(json.dumps(base), encoding="utf-8")

    out_dir = tmp_path / "out"
    trace_dir = tmp_path / "traces"
    pkg = run(
        input_path=input_path,
        out_dir=out_dir,
        loop_count=1,
        focus_directive="targeted_retry",
        trace_dir=trace_dir,
        audit_path=tmp_path / "audit" / "violations.jsonl",
    )

    assert pkg.loop_count == 1
    out_file = out_dir / f"{pkg.run_id}_investigate_loop1.json"
    assert out_file.exists()

    tested_ids = {h.hypothesis_id for h in pkg.hypotheses}
    assert "hyp_schema_mismatch" not in tested_ids
    assert "hyp_upstream_freshness" not in tested_ids
    assert "hyp_config_drift" in tested_ids

    # Trace must record skipping rejected hypotheses.
    trace_files = list(trace_dir.glob("*_investigate_loop1.jsonl"))
    assert len(trace_files) == 1
    steps = [json.loads(line) for line in trace_files[0].read_text(encoding="utf-8").splitlines()]
    skipped = {s["hypothesis_id"] for s in steps if s["action"] == "skip_rejected_hypothesis"}
    assert {"hyp_schema_mismatch", "hyp_upstream_freshness"}.issubset(skipped)
