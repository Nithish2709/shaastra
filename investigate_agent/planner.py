"""Playbook loader, hypothesis planner, check runner, budgets, dedup, and retry."""

from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml

from investigate_agent.audit import TraceLogger
from investigate_agent.schemas import (
    Agent1Input,
    EvidenceLedgerEntry,
    HypothesisResult,
    MissingEvidenceEntry,
)
from investigate_agent.security import sanitize_value
from investigate_agent.tools.mock_sources import parse_utc
from investigate_agent.tools.readonly_client import ReadOnlyClient

DEFAULT_PLAYBOOKS_DIR = Path(__file__).resolve().parent / "playbooks"


def _hash_args(tool: str, source: str, params: dict[str, Any]) -> str:
    payload = json.dumps({"tool": tool, "source": source, "params": params}, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def load_playbook(
    agent_input: Agent1Input,
    playbooks_dir: Path | str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Select playbook by playbook_id / classification / failure_domain, else fallback."""
    pb_dir = Path(playbooks_dir) if playbooks_dir is not None else DEFAULT_PLAYBOOKS_DIR
    candidates = [
        agent_input.playbook_id,
        agent_input.classification,
        agent_input.failure_domain,
        "fallback_generic",
    ]
    for name in candidates:
        if not name:
            continue
        safe_name = Path(str(name)).stem
        candidate_path = pb_dir / f"{safe_name}.yaml"
        if candidate_path.exists():
            data = yaml.safe_load(candidate_path.read_text(encoding="utf-8")) or {}
            return safe_name, data
    return "fallback_generic", {"failure_class": "generic", "default_window_minutes": 15, "hypotheses": []}


def _record_matches_condition(record: dict[str, Any], cond: dict[str, Any]) -> bool:
    if not cond:
        return False

    field_equals = cond.get("field_equals")
    if isinstance(field_equals, dict):
        if all(record.get(k) == v for k, v in field_equals.items()):
            return True

    field_in = cond.get("field_in")
    if isinstance(field_in, dict):
        if all(record.get(k) in v for k, v in field_in.items() if isinstance(v, list)):
            return True

    tags_any = cond.get("tags_any")
    if isinstance(tags_any, list) and tags_any:
        rec_tags = {str(t).lower() for t in record.get("tags", [])}
        wanted = {str(t).lower() for t in tags_any}
        if rec_tags & wanted:
            return True

    keywords_any = cond.get("keywords_any")
    if isinstance(keywords_any, list) and keywords_any:
        haystack = json.dumps(record, ensure_ascii=False).lower()
        if any(str(kw).lower() in haystack for kw in keywords_any):
            return True

    return False


def _evaluate_condition(records: list[dict[str, Any]], cond: dict[str, Any]) -> list[str]:
    """Evaluate a declarative supports_if/contradicts_if rule over `records`.

    Returns the list of artifact_ids that satisfy the condition.
    """
    if not cond:
        return []

    if cond.get("no_records") and not records:
        return []

    min_records = cond.get("min_records")
    if isinstance(min_records, int):
        if len(records) >= min_records:
            return [str(r["artifact_id"]) for r in records if r.get("artifact_id")]
        return []

    if cond.get("has_records"):
        if records:
            return [str(r["artifact_id"]) for r in records if r.get("artifact_id")]
        return []

    matched_ids = [
        str(rec["artifact_id"])
        for rec in records
        if rec.get("artifact_id") and _record_matches_condition(rec, cond)
    ]
    return matched_ids


def _format_window(center: datetime | None, minutes: int) -> dict[str, str]:
    if center is None:
        return {}
    start = (center - timedelta(minutes=minutes)).astimezone(timezone.utc)
    end = (center + timedelta(minutes=minutes)).astimezone(timezone.utc)
    return {
        "window_start_utc": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "window_end_utc": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _find_event_timestamp(agent_input: Agent1Input) -> datetime | None:
    extra = getattr(agent_input, "model_extra", None) or {}
    raw = extra.get("event_timestamp_utc")
    if isinstance(raw, str):
        parsed = parse_utc(raw)
        if parsed is not None:
            return parsed
    if agent_input.evidence_envelopes:
        return parse_utc(agent_input.evidence_envelopes[0].source_ts_utc)
    return None


class InvestigationPlanner:
    """Rule-based investigation planner with budgets, dedup cache, and time widening."""

    def __init__(
        self,
        client: ReadOnlyClient,
        trace: TraceLogger,
        *,
        playbooks_dir: Path | str | None = None,
        max_tool_calls: int = 20,
        max_seconds: float = 60.0,
    ) -> None:
        self.client = client
        self.trace = trace
        self.playbooks_dir = playbooks_dir
        self.max_tool_calls = max_tool_calls
        self.max_seconds = max_seconds

        self._cache: dict[tuple[str, str], dict[str, Any]] = {}
        self.tool_calls = 0
        self.retrieved_records: list[tuple[str, dict[str, Any]]] = []
        self.retrieved_artifact_ids: set[str] = set()
        self.evidence_ledger: list[EvidenceLedgerEntry] = []
        self.missing_evidence: list[MissingEvidenceEntry] = []
        self._missing_seen: set[tuple[str, str]] = set()
        self.security_flags: list[dict[str, Any]] = []
        self.redaction_counts: dict[str, int] = {}

    def _record_missing(self, source: str, reason: str, impact: str) -> None:
        key = (source, reason)
        if key in self._missing_seen:
            return
        self._missing_seen.add(key)
        self.missing_evidence.append(
            MissingEvidenceEntry(
                source_type=source,
                reason=reason,  # type: ignore[arg-type]
                impact_on_investigation=impact,
            )
        )

    def _merge_counts(self, counts: dict[str, int]) -> None:
        for k, v in counts.items():
            self.redaction_counts[k] = self.redaction_counts.get(k, 0) + v

    def _execute_read(
        self,
        tool: str,
        source: str,
        params: dict[str, Any],
        *,
        hypothesis_id: str | None = None,
        start_monotonic: float,
    ) -> dict[str, Any]:
        args_hash = _hash_args(tool, source, params)
        cache_key = (tool, args_hash)
        if cache_key in self._cache:
            cached = self._cache[cache_key]
            self.trace.log_step(
                action="cache_hit",
                tool=tool,
                args_hash=args_hash,
                artifact_ids_returned=cached.get("artifact_ids", []),
                hypothesis_id=hypothesis_id,
                decision=f"Reused cached result for {source}.",
                usage={"tool_calls": self.tool_calls},
            )
            return cached

        elapsed = time.monotonic() - start_monotonic
        if self.tool_calls >= self.max_tool_calls or elapsed >= self.max_seconds:
            self._record_missing(
                source,
                "not_queried",
                f"Budget exhausted (tool_calls={self.tool_calls}/{self.max_tool_calls}, elapsed={elapsed:.2f}s).",
            )
            self.trace.log_step(
                action="budget_exhausted",
                tool=tool,
                args_hash=args_hash,
                hypothesis_id=hypothesis_id,
                decision=f"Skipped query to {source} due to budget limit.",
                usage={"tool_calls": self.tool_calls, "elapsed_seconds": round(elapsed, 3)},
            )
            return {"source": source, "records": [], "artifact_ids": [], "missing_reason": "not_queried"}

        fn = getattr(self.client, tool)
        raw_result = fn(source, params)
        self.tool_calls += 1

        # Treat all tool outputs as untrusted data: quarantine injections & redact secrets.
        clean_records, flags, counts = sanitize_value(
            raw_result.get("records", []),
            field=f"{source}",
            quarantine=True,
            redact=True,
        )
        self.security_flags.extend(flags)
        self._merge_counts(counts)

        result = {
            "source": source,
            "records": clean_records,
            "artifact_ids": raw_result.get("artifact_ids", []),
            "missing_reason": raw_result.get("missing_reason"),
        }
        self._cache[cache_key] = result

        if result["missing_reason"]:
            self._record_missing(
                source,
                result["missing_reason"],
                f"Source '{source}' could not be retrieved; checks relying on it may be inconclusive.",
            )

        was_redacted = bool(counts) or bool(flags)
        for rec in clean_records:
            aid = rec.get("artifact_id")
            if aid:
                aid_str = str(aid)
                self.retrieved_records.append((source, rec))
                if aid_str not in self.retrieved_artifact_ids:
                    self.retrieved_artifact_ids.add(aid_str)
                    summary = str(rec.get("summary") or rec.get("message") or "")
                    self.evidence_ledger.append(
                        EvidenceLedgerEntry(
                            artifact_id=aid_str,
                            source_category=source,
                            retrieved_via=f"ReadOnlyClient.{tool}({source})",
                            redacted=was_redacted,
                            summary=summary[:240],
                        )
                    )

        self.trace.log_step(
            action="tool_query",
            tool=tool,
            args_hash=args_hash,
            artifact_ids_returned=result["artifact_ids"],
            hypothesis_id=hypothesis_id,
            decision=(
                f"Missing ({result['missing_reason']})"
                if result["missing_reason"]
                else f"Retrieved {len(clean_records)} record(s) from {source}."
            ),
            security_flags=flags,
            usage={"tool_calls": self.tool_calls},
        )
        return result

    def _run_hypothesis_checks(
        self,
        hyp_spec: dict[str, Any],
        window_params: dict[str, str],
        start_monotonic: float,
    ) -> HypothesisResult:
        hyp_id = str(hyp_spec["id"])
        statement = str(hyp_spec["statement"])
        supporting: list[str] = []
        contradicting: list[str] = []

        for check in hyp_spec.get("checks", []):
            source = str(check["source"])
            params = dict(check.get("query_params") or {})
            params.update(window_params)
            res = self._execute_read(
                "query",
                source,
                params,
                hypothesis_id=hyp_id,
                start_monotonic=start_monotonic,
            )
            records = res.get("records", [])
            sup = _evaluate_condition(records, check.get("supports_if") or {})
            con = _evaluate_condition(records, check.get("contradicts_if") or {})
            for aid in sup:
                if aid not in supporting:
                    supporting.append(aid)
            for aid in con:
                if aid not in contradicting:
                    contradicting.append(aid)

        # TODO: Optional LLM synthesis step can be plugged in here to refine
        # hypothesis classification/notes over the sanitized, grounded evidence.
        if supporting and not contradicting:
            status = "confirmed"
            notes = f"Supported by {len(supporting)} artifact(s)."
        elif contradicting and not supporting:
            status = "rejected"
            notes = f"Contradicted by {len(contradicting)} artifact(s)."
        elif supporting and contradicting:
            status = "inconclusive"
            notes = f"Conflicting evidence: {len(supporting)} supporting, {len(contradicting)} contradicting."
        else:
            status = "inconclusive"
            notes = "Insufficient evidence in current window."

        return HypothesisResult(
            hypothesis_id=hyp_id,
            statement=statement,
            status=status,  # type: ignore[arg-type]
            supporting_evidence=supporting,
            contradicting_evidence=contradicting,
            notes=notes,
        )

    def run(
        self,
        agent_input: Agent1Input,
        *,
        focus_directive: str = "initial",
        start_monotonic: float | None = None,
    ) -> list[HypothesisResult]:
        start = start_monotonic if start_monotonic is not None else time.monotonic()
        playbook_name, playbook = load_playbook(agent_input, self.playbooks_dir)
        default_minutes = int(playbook.get("default_window_minutes", 15))
        event_dt = _find_event_timestamp(agent_input)

        # Seed retrieved records with Agent 1's own evidence envelopes (sanitized).
        for env in agent_input.evidence_envelopes:
            env_dict = env.model_dump()
            clean_env, flags, counts = sanitize_value(
                env_dict, artifact_id=env.artifact_id, field="agent1_envelope"
            )
            self.security_flags.extend(flags)
            self._merge_counts(counts)
            self.retrieved_records.append((env.source_category, clean_env))
            if env.artifact_id not in self.retrieved_artifact_ids:
                self.retrieved_artifact_ids.add(env.artifact_id)
                self.evidence_ledger.append(
                    EvidenceLedgerEntry(
                        artifact_id=env.artifact_id,
                        source_category=env.source_category,
                        retrieved_via="agent1_input",
                        redacted=bool(counts) or bool(flags),
                        summary=str(clean_env.get("unstructured_summary", ""))[:240],
                    )
                )

        # Preserve any upstream security flags from Agent 1.
        self.security_flags.extend(agent_input.security_flags)

        hypotheses_spec: list[dict[str, Any]] = list(playbook.get("hypotheses", []))
        # Keep top 3 to 5 ranked hypotheses (playbook order).
        selected = hypotheses_spec[:5]
        rejected_set = set(agent_input.previously_rejected_hypotheses)

        extra = getattr(agent_input, "model_extra", None) or {}
        focus_area = extra.get("focus_area")

        self.trace.log_step(
            action="select_playbook",
            decision=f"Loaded playbook '{playbook_name}' with {len(selected)} hypotheses (focus_directive={focus_directive}).",
            usage={"tool_calls": self.tool_calls},
        )

        # Always inspect metadata for dependency graph grounding.
        self._execute_read("inspect", "metadata", {}, start_monotonic=start)

        initial_window = _format_window(event_dt, default_minutes)
        results: list[HypothesisResult] = []
        inconclusive_specs: list[tuple[int, dict[str, Any]]] = []

        for hyp_spec in selected:
            hyp_id = str(hyp_spec["id"])
            if focus_directive == "targeted_retry":
                if hyp_id in rejected_set:
                    self.trace.log_step(
                        action="skip_rejected_hypothesis",
                        hypothesis_id=hyp_id,
                        decision=f"Skipped '{hyp_id}' because it was previously rejected.",
                    )
                    continue
                if focus_area and hyp_spec.get("focus_area") != focus_area:
                    self.trace.log_step(
                        action="skip_non_focus_hypothesis",
                        hypothesis_id=hyp_id,
                        decision=f"Skipped '{hyp_id}' (focus_area={hyp_spec.get('focus_area')}) outside target '{focus_area}'.",
                    )
                    continue

            res = self._run_hypothesis_checks(hyp_spec, initial_window, start)
            if res.status == "inconclusive":
                inconclusive_specs.append((len(results), hyp_spec))
            results.append(res)

        # Widen time window to +/-2 hours ONLY for inconclusive hypotheses.
        if inconclusive_specs and event_dt is not None:
            widened_window = _format_window(event_dt, 120)
            for idx, hyp_spec in inconclusive_specs:
                hyp_id = str(hyp_spec["id"])
                self.trace.log_step(
                    action="widen_time_window",
                    hypothesis_id=hyp_id,
                    decision=f"Widening window from +/-{default_minutes}m to +/-120m for inconclusive hypothesis '{hyp_id}'.",
                    usage={"tool_calls": self.tool_calls},
                )
                widened_res = self._run_hypothesis_checks(hyp_spec, widened_window, start)
                results[idx] = widened_res

        return results
