"""Prompt builder, provider caller, JSON parser, and validation retry/fallback."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from diagnose_agent.audit import TraceLogger, sha256_short
from diagnose_agent.providers.base import LLMProvider
from diagnose_agent.providers.offline_provider import OfflineProvider
from diagnose_agent.schemas import LLMDiagnosisResponse

DEFAULT_PROMPT_PATH = Path(__file__).resolve().parent.parent / "prompts" / "diagnose_system.md"


def load_system_prompt(prompt_path: Path | str | None = None) -> str:
    """Load the LLM system prompt from disk (never hard-coded)."""
    path = Path(prompt_path) if prompt_path is not None else DEFAULT_PROMPT_PATH
    if not path.exists():
        raise FileNotFoundError(f"System prompt file not found: {path}")
    return path.read_text(encoding="utf-8").strip()


def _parse_json_object(raw: str) -> dict[str, Any]:
    text = raw.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("LLM response must be a JSON object.")
    return data


def _schema_hint() -> str:
    return json.dumps(LLMDiagnosisResponse.model_json_schema(), ensure_ascii=False)


class Reasoner:
    """Drives the LLM provider with validation retry and offline fallback."""

    def __init__(
        self,
        provider: LLMProvider,
        trace: TraceLogger,
        *,
        prompt_path: Path | str | None = None,
    ) -> None:
        self.provider = provider
        self.trace = trace
        self.system_prompt = load_system_prompt(prompt_path)

    def reason(
        self,
        redacted_agent2_dict: dict[str, Any],
    ) -> tuple[LLMDiagnosisResponse, dict[str, Any]]:
        """Call provider on redacted Agent 2 payload and validate response.

        Retries once on Pydantic/JSON validation failure. Falls back to
        OfflineProvider if the second attempt also fails or provider errors.
        """
        base_user = json.dumps(redacted_agent2_dict, ensure_ascii=False, indent=2)
        hint = _schema_hint()
        prompt_hash = sha256_short(self.system_prompt + "\n" + base_user)

        tokens_in = 0
        tokens_out = 0
        llm_calls = 0
        fallback_used = False
        active_provider = self.provider

        user_prompt = base_user
        last_error: str | None = None

        for attempt in range(2):
            llm_calls += 1
            try:
                raw_response = active_provider.complete(
                    self.system_prompt, user_prompt, schema_hint=hint
                )
            except Exception as exc:
                last_error = str(exc)
                self.trace.log_step(
                    action="provider_error",
                    provider=active_provider.provider_name,
                    model=active_provider.model_name,
                    prompt_hash=prompt_hash,
                    validation_ok=False,
                    fallback_used=False,
                    security_flags=[{"type": "provider_error", "detail": last_error[:300]}],
                )
                break

            tokens_in += int(getattr(active_provider, "last_tokens_in", 0))
            tokens_out += int(getattr(active_provider, "last_tokens_out", 0))
            response_hash = sha256_short(raw_response)

            try:
                parsed_obj = _parse_json_object(raw_response)
                validated = LLMDiagnosisResponse.model_validate(parsed_obj)
            except (ValueError, ValidationError) as exc:
                last_error = str(exc)
                self.trace.log_step(
                    action="validate_llm_response",
                    provider=active_provider.provider_name,
                    model=active_provider.model_name,
                    prompt_hash=prompt_hash,
                    response_hash=response_hash,
                    validation_ok=False,
                    fallback_used=False,
                    usage={"attempt": attempt + 1},
                )
                # Retry once with the validation error appended.
                user_prompt = (
                    f"{base_user}\n\n"
                    f"Previous response failed validation with error:\n{last_error}\n"
                    "Please return ONLY a valid JSON object matching the schema."
                )
                continue

            self.trace.log_step(
                action="validate_llm_response",
                provider=active_provider.provider_name,
                model=active_provider.model_name,
                prompt_hash=prompt_hash,
                response_hash=response_hash,
                validation_ok=True,
                fallback_used=False,
                usage={"tokens_in": tokens_in, "tokens_out": tokens_out, "attempt": attempt + 1},
            )
            return validated, {
                "provider": active_provider.provider_name,
                "model": active_provider.model_name,
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "llm_calls": llm_calls,
                "fallback_used": fallback_used,
            }

        # Fallback to deterministic OfflineProvider if not already offline.
        fallback_used = True
        offline = OfflineProvider()
        raw_fallback = offline.complete(self.system_prompt, base_user, schema_hint=hint)
        validated = LLMDiagnosisResponse.model_validate(_parse_json_object(raw_fallback))
        self.trace.log_step(
            action="offline_fallback",
            provider=offline.provider_name,
            model=offline.model_name,
            prompt_hash=prompt_hash,
            response_hash=sha256_short(raw_fallback),
            validation_ok=True,
            fallback_used=True,
            usage={"reason": last_error or "provider_unavailable"},
        )
        return validated, {
            "provider": offline.provider_name,
            "model": offline.model_name,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "llm_calls": llm_calls,
            "fallback_used": fallback_used,
        }
