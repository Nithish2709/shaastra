"""File-backed read-only connectors over local fixture JSON files."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Maps logical source names to fixture filenames inside fixtures_dir.
SOURCE_FILES: dict[str, str] = {
    "logs": "logs.json",
    "metrics": "metrics.json",
    "git_commits": "git_commits.json",
    "execution_history": "execution_history.json",
    "past_incidents": "past_incidents.json",
    "metadata": "metadata.json",
    "config": "config.json",
}

DEFAULT_FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


def parse_utc(ts: str | None) -> datetime | None:
    """Parse an ISO-8601 UTC timestamp string into an aware datetime."""
    if not ts or not isinstance(ts, str):
        return None
    normalized = ts.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _matches_window(record: dict[str, Any], start: datetime | None, end: datetime | None) -> bool:
    if start is None and end is None:
        return True
    ts_str = record.get("timestamp_utc") or record.get("source_ts_utc")
    ts = parse_utc(ts_str)
    if ts is None:
        return True
    if start is not None and ts < start:
        return False
    if end is not None and ts > end:
        return False
    return True


def _matches_filters(record: dict[str, Any], filters: dict[str, Any]) -> bool:
    for key, expected in filters.items():
        if key in {"window_start_utc", "window_end_utc", "contains", "tags_any", "keywords_any"}:
            continue
        actual = record.get(key)
        if expected is None:
            continue
        if isinstance(actual, list):
            if expected not in actual:
                return False
        elif actual != expected:
            return False

    contains = filters.get("contains")
    if contains:
        haystack = json.dumps(record, ensure_ascii=False).lower()
        if str(contains).lower() not in haystack:
            return False

    tags_any = filters.get("tags_any")
    if tags_any:
        rec_tags = {str(t).lower() for t in record.get("tags", [])}
        wanted = {str(t).lower() for t in tags_any}
        if not (rec_tags & wanted):
            return False

    keywords_any = filters.get("keywords_any")
    if keywords_any:
        haystack = json.dumps(record, ensure_ascii=False).lower()
        if not any(str(kw).lower() in haystack for kw in keywords_any):
            return False

    return True


class MockSources:
    """Read-only connector layer reading fixture files from disk."""

    def __init__(self, fixtures_dir: Path | str | None = None) -> None:
        self.fixtures_dir = Path(fixtures_dir) if fixtures_dir is not None else DEFAULT_FIXTURES_DIR

    def _source_path(self, source: str) -> Path:
        filename = SOURCE_FILES.get(source, f"{source}.json")
        return self.fixtures_dir / filename

    def load_source(self, source: str) -> tuple[list[dict[str, Any]], str | None]:
        """Load records for `source`.

        Returns (records, missing_reason). `missing_reason` is None when data is present,
        otherwise 'unavailable' (missing, unreadable, or empty).
        """
        path = self._source_path(source)
        if not path.exists():
            return [], "unavailable"

        try:
            raw_text = path.read_text(encoding="utf-8").strip()
        except PermissionError:
            return [], "permission_denied"
        except OSError:
            return [], "unavailable"

        if not raw_text:
            return [], "unavailable"

        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError:
            return [], "unavailable"

        if isinstance(data, list):
            if not data:
                return [], "unavailable"
            return [item for item in data if isinstance(item, dict)], None
        if isinstance(data, dict):
            if not data:
                return [], "unavailable"
            return [data], None
        return [], "unavailable"

    def list_sources(self) -> list[str]:
        """Return known source names available in the connector registry."""
        return sorted(SOURCE_FILES.keys())

    def query_source(self, source: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Query a source with optional time window and field filters."""
        params = params or {}
        records, missing_reason = self.load_source(source)
        if missing_reason is not None:
            return {
                "source": source,
                "records": [],
                "artifact_ids": [],
                "missing_reason": missing_reason,
            }

        start = parse_utc(params.get("window_start_utc"))
        end = parse_utc(params.get("window_end_utc"))

        matched = [
            rec
            for rec in records
            if _matches_window(rec, start, end) and _matches_filters(rec, params)
        ]
        artifact_ids = [
            str(rec["artifact_id"]) for rec in matched if rec.get("artifact_id")
        ]
        return {
            "source": source,
            "records": matched,
            "artifact_ids": artifact_ids,
            "missing_reason": None,
        }

    def get_artifact(self, source: str, artifact_id: str) -> dict[str, Any] | None:
        """Return a single record by artifact_id from `source`, or None."""
        records, _ = self.load_source(source)
        for rec in records:
            if rec.get("artifact_id") == artifact_id:
                return rec
        return None
