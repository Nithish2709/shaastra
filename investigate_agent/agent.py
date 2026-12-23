"""CLI entrypoint and runner for Agent 2 (Investigate Agent)."""

from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from investigate_agent.audit import TraceLogger
from investigate_agent.correlator import (
    build_dependency_graph,
    build_timeline,
    verify_citations,
)
from investigate_agent.planner import InvestigationPlanner
from investigate_agent.schemas import Agent1Input, InvestigationPackage, UsageStats
from investigate_agent.security import sanitize_value
from investigate_agent.tools.mock_sources import MockSources
from investigate_agent.tools.readonly_client import ReadOnlyClient


def load_agent1_input(input_path: Path | str) -> Agent1Input:
    """Read and validate Agent 1's normalized observation JSON."""
    path = Path(input_path)
    if not path.exists():
        raise FileNotFoundError(f"Input file not found: {path}")

    raw = json.loads(path.read_text(encoding="utf-8"))
    try:
        return Agent1Input.model_validate(raw)
    except ValidationError as exc:
        missing = [
            ".".join(str(p) for p in err["loc"])
            for err in exc.errors()
            if err.get("type") == "missing"
        ]
        if missing:
            raise ValueError(
                f"Agent 1 input missing required field(s): {', '.join(missing)}"
            ) from exc
        raise ValueError(f"Invalid Agent 1 input schema: {exc}") from exc


def run(
    input_path: Path | str,
    out_dir: Path | str = "out",
    loop_count: int = 0,
    focus_directive: str = "initial",
    *,
    fixtures_dir: Path | str | None = None,
    playbooks_dir: Path | str | None = None,
    trace_dir: Path | str = "traces",
    audit_path: Path | str = "audit/violations.jsonl",
    max_tool_calls: int = 20,
    max_seconds: float = 60.0,
) -> InvestigationPackage:
    """Execute one investigation loop and write output JSON + JSONL trace."""
    start_monotonic = time.monotonic()
    agent_input = load_agent1_input(input_path)

    effective_loop = loop_count if loop_count is not None else agent_input.loop_count
    effective_directive = focus_directive or agent_input.focus_directive

    trace_id = f"tr_{uuid.uuid4().hex[:12]}"
    trace_filename = f"{trace_id}_investigate_loop{effective_loop}.jsonl"
    trace_path = Path(trace_dir) / trace_filename
    trace_ref = f"traces/{trace_filename}"

    trace = TraceLogger(trace_path)
    sources = MockSources(fixtures_dir=fixtures_dir)
    client = ReadOnlyClient(sources=sources, audit_path=audit_path)

    planner = InvestigationPlanner(
        client=client,
        trace=trace,
        playbooks_dir=playbooks_dir,
        max_tool_calls=max_tool_calls,
        max_seconds=max_seconds,
    )

    hypotheses = planner.run(
        agent_input,
        focus_directive=effective_directive,
        start_monotonic=start_monotonic,
    )

    timeline = build_timeline(
        planner.retrieved_records,
        default_component=agent_input.first_affected_component,
    )
    dependency_graph = build_dependency_graph(
        planner.retrieved_records,
        first_affected_component=agent_input.first_affected_component,
    )

    # Grounding guardrail: drop any citation outside artifacts retrieved in this run.
    hypotheses, timeline, dependency_graph, dropped = verify_citations(
        hypotheses,
        timeline,
        dependency_graph,
        planner.retrieved_artifact_ids,
    )
    if dropped > 0:
        trace.log_step(
            action="verify_citations",
            decision=f"Dropped {dropped} ungrounded citation(s).",
        )

    wall_clock = round(time.monotonic() - start_monotonic, 4)
    usage = UsageStats(
        model="rule-based-v1",
        tokens_in=0,
        tokens_out=0,
        tool_calls=planner.tool_calls,
        wall_clock_seconds=wall_clock,
    )

    security_flags: list[dict[str, Any]] = list(planner.security_flags)
    if planner.redaction_counts:
        security_flags.append(
            {
                "type": "redaction_summary",
                "counts": dict(planner.redaction_counts),
            }
        )

    package = InvestigationPackage(
        schema_version=agent_input.schema_version,
        run_id=agent_input.run_id,
        trace_id=trace_id,
        incident_id=agent_input.incident_id,
        loop_count=effective_loop,
        hypotheses=hypotheses,
        timeline=timeline,
        dependency_graph=dependency_graph,
        evidence_ledger=planner.evidence_ledger,
        missing_evidence=planner.missing_evidence,
        security_flags=security_flags,
        trace_export_ref=trace_ref,
        usage=usage,
    )

    # Final redaction pass before writing output JSON.
    clean_payload, _, final_counts = sanitize_value(
        package.model_dump(),
        field="output",
        quarantine=False,
        redact=True,
    )
    if final_counts:
        for k, v in final_counts.items():
            planner.redaction_counts[k] = planner.redaction_counts.get(k, 0) + v

    out_path = Path(out_dir) / f"{agent_input.run_id}_investigate_loop{effective_loop}.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(clean_payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    trace.log_step(
        action="write_output",
        decision=f"Wrote investigation package to {out_path}.",
        usage=usage.model_dump(),
    )

    return InvestigationPackage.model_validate(clean_payload)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="investigate_agent.agent",
        description="SHAASTRA 2027 Agent 2 (Investigate Agent) CLI",
    )
    parser.add_argument("--input", required=True, help="Path to Agent 1 observation JSON")
    parser.add_argument("--out", default="out", help="Output directory (default: out)")
    parser.add_argument("--loop", type=int, default=0, help="Investigation loop count (default: 0)")
    parser.add_argument(
        "--focus-directive",
        default="initial",
        help="Focus directive: initial | targeted_retry (default: initial)",
    )
    parser.add_argument("--fixtures-dir", default=None, help="Optional override fixtures directory")
    parser.add_argument("--playbooks-dir", default=None, help="Optional override playbooks directory")
    parser.add_argument("--trace-dir", default="traces", help="Trace JSONL directory (default: traces)")
    parser.add_argument("--max-tool-calls", type=int, default=20, help="Tool call budget (default: 20)")
    parser.add_argument("--max-seconds", type=float, default=60.0, help="Wall-clock budget in seconds (default: 60)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        pkg = run(
            input_path=args.input,
            out_dir=args.out,
            loop_count=args.loop,
            focus_directive=args.focus_directive,
            fixtures_dir=args.fixtures_dir,
            playbooks_dir=args.playbooks_dir,
            trace_dir=args.trace_dir,
            max_tool_calls=args.max_tool_calls,
            max_seconds=args.max_seconds,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"Completed run_id={pkg.run_id} loop={pkg.loop_count} "
        f"hypotheses={len(pkg.hypotheses)} trace={pkg.trace_export_ref}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
