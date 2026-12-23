"""Strictly read-only client enforcing get/list/query/inspect operations only."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from investigate_agent.audit import log_violation
from investigate_agent.tools.mock_sources import MockSources

# Write/mutation verbs that must ALWAYS be blocked and logged.
FORBIDDEN_WRITE_VERBS: frozenset[str] = frozenset(
    {
        "write",
        "update",
        "delete",
        "restart",
        "redeploy",
        "set_iam",
        "push",
        "merge",
        "create",
        "patch",
        "post",
    }
)


class ReadOnlyClient:
    """Read-only wrapper over MockSources.

    Exposes only: get, list, query, inspect.
    Calling any forbidden write verb raises PermissionError and appends a
    record to `audit/violations.jsonl`.
    """

    def __init__(
        self,
        sources: MockSources | None = None,
        audit_path: Path | str = Path("audit/violations.jsonl"),
    ) -> None:
        self._sources = sources or MockSources()
        self._audit_path = Path(audit_path)

    def get(self, source: str, artifact_id: str) -> dict[str, Any]:
        """Fetch a single artifact by ID from a read-only source."""
        record = self._sources.get_artifact(source, artifact_id)
        if record is None:
            return {
                "source": source,
                "records": [],
                "artifact_ids": [],
                "missing_reason": "unavailable",
            }
        return {
            "source": source,
            "records": [record],
            "artifact_ids": [artifact_id],
            "missing_reason": None,
        }

    def list(self, source: str | None = None) -> dict[str, Any]:
        """List available sources, or all records in a specific source."""
        if source is None:
            return {
                "source": "registry",
                "records": [{"source": name} for name in self._sources.list_sources()],
                "artifact_ids": [],
                "missing_reason": None,
            }
        return self._sources.query_source(source, {})

    def query(self, source: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Query a read-only source using optional window and filter params."""
        return self._sources.query_source(source, params or {})

    def inspect(self, source: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Inspect source metadata/state (read-only)."""
        return self._sources.query_source(source, params or {})

    def __getattr__(self, name: str) -> Callable[..., Any]:
        lowered = name.lower()
        if lowered in FORBIDDEN_WRITE_VERBS:
            def _blocked(*args: Any, **kwargs: Any) -> Any:
                log_violation(
                    action=f"ReadOnlyClient.{name}",
                    reason=f"Write verb '{name}' is forbidden in read-only mode.",
                    audit_path=self._audit_path,
                    details={"args_count": len(args), "kwarg_keys": sorted(kwargs.keys())},
                )
                raise PermissionError(
                    f"ReadOnlyClient blocked forbidden write verb '{name}'. "
                    f"Violation logged to {self._audit_path}."
                )

            return _blocked
        raise AttributeError(f"'{type(self).__name__}' object has no attribute '{name}'")
