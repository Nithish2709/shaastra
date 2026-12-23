"""CLI entrypoint and runner for Agent 3 (Diagnose & Approval Agent)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from diagnose_agent.audit import TraceLogger, utc_now_iso
from diagnose_agent.guardrails import apply_guardrails, enforce_package_invariants
from diagnose_agent.providers.base import LLMProvider
from diagnose_agent.providers.groq_provider import GroqProvider, GroqProviderError
from diagnose_agent.providers.offline_provider import OfflineProvider
from diagnose_agent.reasoner import Reasoner
from diagnose_agent.renderer import render_approval_markdown
from diagnose_agent.schemas import (
    Agent2Output,
    ApprovalPackage,
    SecurityMetadata,
    UsageStats,
)
from diagnose_agent.security import sanitize_value


def _load_dotenv_if_present(env_path: Path = Path(".env")) -> None:
    """Populate os.environ from a local .env file without overriding existing vars."""
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = val


def load_agent2_output(input_path: Path | str) -> Agent2Output:
    """Read and validate Agent 2's investigation package JSON."""
    path = Path(input_path)
    if not path.exists():
        raise FileNotFoundError(f"Input file not found: {path}")

    raw = json.loads(path.read_text(encoding="utf-8"))
    try:
        return Agent2Output.model_validate(raw)
    except ValidationError as exc:
        missing = [
            ".".join(str(p) for p in err["loc"])
            for err in exc.errors()
            if err.get("type") == "missing"
        ]
        if missing:
            raise ValueError(
                f"Agent 2 input missing required field(s): {', '.join(missing)}"
            ) from exc
        raise ValueError(f"Invalid Agent 2 input schema: {exc}") from exc


def _resolve_provider(
    provider_name: str,
    explicit_provider: LLMProvider | None,
) -> tuple[LLMProvider, bool]:
    """Select the LLM provider; fall back to offline when Groq env vars are missing."""
    if explicit_provider is not None:
        return explicit_provider, False

    normalized = provider_name.strip().lower()
    if normalized == "offline":
        return OfflineProvider(), False
    if normalized == "groq":
        try:
            return GroqProvider(), False
        except GroqProviderError:
            return OfflineProvider(), True
    raise ValueError(f"Unsupported provider '{provider_name}'. Use 'groq' or 'offline'.")


def run(
    input_path: Path | str,
    out_dir: Path | str = "out",
    provider: str = "groq",
    *,
    trace_dir: Path | str = "traces",
    prompt_path: Path | str | None = None,
    llm_provider: LLMProvider | None = None,
    env_path: Path | str | None = None,
) -> ApprovalPackage:
    """Execute diagnosis and emit JSON approval package, Markdown view, and trace."""
    start_monotonic = time.monotonic()
    _load_dotenv_if_present(Path(env_path) if env_path is not None else Path(".env"))

    agent2 = load_agent2_output(input_path)
    trace_path = Path(trace_dir) / f"{agent2.trace_id}_diagnose.jsonl"
    trace = TraceLogger(trace_path)

    groq_key = os.environ.get("GROQ_API_KEY") or None
    extra_secrets: tuple[str | None, ...] = (groq_key,) if groq_key else ()

    # Step 2: Redact and quarantine full Agent 2 payload BEFORE building the prompt.
    redacted_dict, redaction_counts, security_flags = sanitize_value(
        agent2.model_dump(),
        field="agent2_input",
        quarantine=True,
        redact=True,
        extra_secrets=extra_secrets,
    )
    quarantined_count = sum(
        1 for flag in security_flags if flag.get("type") == "prompt_injection"
    )
    trace.log_step(
        action="redact_input",
        security_flags=security_flags,
        usage={"redaction_counts": redaction_counts, "quarantined_items": quarantined_count},
    )

    # Step 3-5: Select provider, build prompt, invoke LLM, validate (with retry + fallback).
    selected_provider, init_fallback = _resolve_provider(provider, llm_provider)
    if init_fallback:
        trace.log_step(
            action="provider_init_fallback",
            provider=selected_provider.provider_name,
            model=selected_provider.model_name,
            fallback_used=True,
            security_flags=[
                {"type": "provider_fallback", "detail": "GROQ_API_KEY/GROQ_MODEL missing; using offline provider."}
            ],
        )

    reasoner = Reasoner(selected_provider, trace, prompt_path=prompt_path)
    llm_response, meta = reasoner.reason(redacted_dict)
    fallback_used = bool(init_fallback or meta.get("fallback_used", False))

    # Step 6: Run guardrails (citations, hypotheses, forbidden actions, invariants).
    guarded_response, guardrail_actions = apply_guardrails(llm_response, agent2)
    trace.log_step(
        action="apply_guardrails",
        provider=meta["provider"],
        model=meta["model"],
        validation_ok=True,
        fallback_used=fallback_used,
        guardrail_actions=guardrail_actions,
    )

    wall_clock = round(time.monotonic() - start_monotonic, 4)
    package = ApprovalPackage(
        schema_version="1.0.0",
        package_id=f"appr_{agent2.incident_id}_{agent2.run_id}",
        incident_id=agent2.incident_id,
        run_id=agent2.run_id,
        trace_id=agent2.trace_id,
        generated_at_utc=utc_now_iso(),
        approval_status="pending_human_approval",
        severity=guarded_response.severity,
        diagnosis=guarded_response.diagnosis,
        blast_radius=guarded_response.blast_radius,
        proposed_actions=guarded_response.proposed_actions,
        missing_evidence_summary=guarded_response.missing_evidence_summary,
        open_questions=guarded_response.open_questions,
        citations=guarded_response.citations,
        security=SecurityMetadata(
            redaction_counts=redaction_counts,
            quarantined_items=quarantined_count,
            llm_provider=meta["provider"],
            llm_model=meta["model"],
        ),
        usage=UsageStats(
            tokens_in=meta["tokens_in"],
            tokens_out=meta["tokens_out"],
            llm_calls=meta["llm_calls"],
            wall_clock_seconds=wall_clock,
        ),
    )
    package = enforce_package_invariants(package)

    # Step 7: Re-redact final JSON before writing JSON + rendering Markdown.
    clean_payload, extra_counts, _ = sanitize_value(
        package.model_dump(),
        field="output",
        quarantine=False,
        redact=True,
        extra_secrets=extra_secrets,
    )
    if extra_counts:
        merged = dict(clean_payload["security"]["redaction_counts"])
        for k, v in extra_counts.items():
            merged[k] = merged.get(k, 0) + v
        clean_payload["security"]["redaction_counts"] = merged

    final_package = ApprovalPackage.model_validate(clean_payload)

    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    json_path = out_path / f"{agent2.incident_id}_approval.json"
    md_path = out_path / f"{agent2.incident_id}_approval.md"

    json_path.write_text(
        json.dumps(final_package.model_dump(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    md_path.write_text(render_approval_markdown(final_package), encoding="utf-8")

    trace.log_step(
        action="write_outputs",
        provider=meta["provider"],
        model=meta["model"],
        validation_ok=True,
        fallback_used=fallback_used,
        guardrail_actions=guardrail_actions,
        usage=final_package.usage.model_dump(),
    )

    return final_package


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="diagnose_agent.agent",
        description="SHAASTRA 2027 Agent 3 (Diagnose & Approval Agent) CLI",
    )
    parser.add_argument("--input", required=True, help="Path to Agent 2 output JSON")
    parser.add_argument("--out", default="out", help="Output directory (default: out)")
    parser.add_argument(
        "--provider",
        default="groq",
        choices=["groq", "offline"],
        help="LLM provider (default: groq; falls back to offline if key missing)",
    )
    parser.add_argument("--trace-dir", default="traces", help="Trace JSONL directory (default: traces)")
    parser.add_argument("--prompt", default=None, help="Optional override system prompt path")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        pkg = run(
            input_path=args.input,
            out_dir=args.out,
            provider=args.provider,
            trace_dir=args.trace_dir,
            prompt_path=args.prompt,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"Completed incident_id={pkg.incident_id} provider={pkg.security.llm_provider} "
        f"model={pkg.security.llm_model} status={pkg.approval_status} "
        f"actions={len(pkg.proposed_actions)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
