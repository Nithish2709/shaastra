"""Verify missing required fields in Agent 2 input fail with a clear error."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from diagnose_agent.agent import load_agent2_output


def test_missing_required_field_raises_clear_error(tmp_path: Path) -> None:
    base = json.loads(Path("fixtures/agent2_output.json").read_text(encoding="utf-8"))
    del base["hypotheses"]
    del base["dependency_graph"]

    bad_file = tmp_path / "bad_agent2.json"
    bad_file.write_text(json.dumps(base), encoding="utf-8")

    with pytest.raises(ValueError) as exc_info:
        load_agent2_output(bad_file)

    msg = str(exc_info.value)
    assert "hypotheses" in msg
    assert "dependency_graph" in msg


def test_extra_fields_allowed() -> None:
    agent2 = load_agent2_output("fixtures/agent2_output.json")
    assert agent2.incident_id == "inc_20261223_001"
