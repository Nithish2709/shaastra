"""Verify ReadOnlyClient blocks every forbidden write verb and logs violations."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from investigate_agent.tools.readonly_client import FORBIDDEN_WRITE_VERBS, ReadOnlyClient


@pytest.mark.parametrize("verb", sorted(FORBIDDEN_WRITE_VERBS))
def test_forbidden_write_verbs_raise_and_log(tmp_path: Path, verb: str) -> None:
    audit_file = tmp_path / "violations.jsonl"
    client = ReadOnlyClient(audit_path=audit_file)

    with pytest.raises(PermissionError):
        getattr(client, verb)("logs", {"id": "art_log_001"})

    assert audit_file.exists()
    lines = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 1
    assert lines[0]["action"] == f"ReadOnlyClient.{verb}"
    assert "forbidden" in lines[0]["reason"].lower()


def test_allowed_read_verbs_work() -> None:
    client = ReadOnlyClient()
    sources = client.list()
    assert sources["source"] == "registry"
    assert len(sources["records"]) > 0

    logs = client.query("logs", {})
    assert logs["missing_reason"] is None
    assert "art_log_001" in logs["artifact_ids"]

    one = client.get("logs", "art_log_001")
    assert one["artifact_ids"] == ["art_log_001"]

    meta = client.inspect("metadata", {})
    assert meta["artifact_ids"] == ["art_meta_001"]
