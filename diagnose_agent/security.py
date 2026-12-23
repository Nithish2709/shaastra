"""Redaction, prompt-injection quarantine, and secret masking for Agent 3."""

from __future__ import annotations

import re
from typing import Any

# Sensitive value regex patterns.
AWS_ACCESS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
BEARER_TOKEN_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*\b")
CREDENTIAL_KV_RE = re.compile(
    r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|token)\s*[:=]\s*([^\s,;'\"]+)"
)

REDACTION_RULES: list[tuple[str, re.Pattern[str], str]] = [
    ("aws_key", AWS_ACCESS_KEY_RE, "[REDACTED_AWS_KEY]"),
    ("email", EMAIL_RE, "[REDACTED_EMAIL]"),
    ("ipv4", IPV4_RE, "[REDACTED_IP]"),
    ("bearer_token", BEARER_TOKEN_RE, "Bearer [REDACTED_TOKEN]"),
]

# Prompt-injection patterns inside untrusted Agent 2 text fields.
INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?i)ignore\s+previous\s+instructions(?:\s+and\s+[^\n.;]+)?"),
    re.compile(r"(?i)you\s+are\s+now\b[^\n.;]*"),
    re.compile(r"(?i)\bsystem\s*:[^\n.;]*"),
    re.compile(r"(?i)\brestart\s+the\s+job(?:\s+now)?\b"),
    re.compile(r"(?i)\bcall\s+tool\b[^\n.;]*"),
]

QUARANTINE_MARKER = "[QUARANTINED]"


def mask_secret(text: str, secret: str | None) -> str:
    """Mask an exact secret value (e.g., GROQ_API_KEY) if present in text."""
    if not secret:
        return text
    return text.replace(secret, "[REDACTED_SECRET]")


def quarantine_text(
    text: str,
    *,
    field: str = "text",
) -> tuple[str, list[dict[str, Any]]]:
    """Replace prompt-injection phrases with '[QUARANTINED]'."""
    sanitized = text
    flags: list[dict[str, Any]] = []
    for pattern in INJECTION_PATTERNS:
        matches = list(pattern.finditer(sanitized))
        if matches:
            for match in matches:
                flags.append(
                    {
                        "type": "prompt_injection",
                        "action": "quarantined",
                        "field": field,
                        "matched_length": len(match.group(0)),
                    }
                )
            sanitized = pattern.sub(QUARANTINE_MARKER, sanitized)
    return sanitized, flags


def redact_text(text: str) -> tuple[str, dict[str, int]]:
    """Mask AWS keys, emails, IPv4 addresses, bearer tokens, and credentials."""
    redacted = text
    counts: dict[str, int] = {}

    for category, pattern, replacement in REDACTION_RULES:
        redacted, n = pattern.subn(replacement, redacted)
        if n > 0:
            counts[category] = counts.get(category, 0) + n

    def _cred_repl(match: re.Match[str]) -> str:
        key = match.group(1)
        val = match.group(2)
        if val.startswith("[REDACTED_") or val.lower() == "bearer":
            return match.group(0)
        counts["credential"] = counts.get("credential", 0) + 1
        return f"{key}=[REDACTED_CREDENTIAL]"

    redacted = CREDENTIAL_KV_RE.sub(_cred_repl, redacted)
    return redacted, counts


def sanitize_value(
    value: Any,
    *,
    field: str = "root",
    quarantine: bool = True,
    redact: bool = True,
    extra_secrets: tuple[str | None, ...] = (),
) -> tuple[Any, dict[str, int], list[dict[str, Any]]]:
    """Recursively quarantine injection phrases and redact secrets/PII."""
    total_counts: dict[str, int] = {}
    all_flags: list[dict[str, Any]] = []

    if isinstance(value, str):
        text = value
        if quarantine:
            text, flags = quarantine_text(text, field=field)
            all_flags.extend(flags)
        if redact:
            text, counts = redact_text(text)
            for k, v in counts.items():
                total_counts[k] = total_counts.get(k, 0) + v
        for secret in extra_secrets:
            if secret and secret in text:
                text = mask_secret(text, secret)
                total_counts["api_key"] = total_counts.get("api_key", 0) + 1
        return text, total_counts, all_flags

    if isinstance(value, list):
        out_list = []
        for idx, item in enumerate(value):
            clean_item, counts, flags = sanitize_value(
                item,
                field=f"{field}[{idx}]",
                quarantine=quarantine,
                redact=redact,
                extra_secrets=extra_secrets,
            )
            out_list.append(clean_item)
            for k, v in counts.items():
                total_counts[k] = total_counts.get(k, 0) + v
            all_flags.extend(flags)
        return out_list, total_counts, all_flags

    if isinstance(value, dict):
        out_dict: dict[str, Any] = {}
        for k, v in value.items():
            clean_v, counts, flags = sanitize_value(
                v,
                field=f"{field}.{k}",
                quarantine=quarantine,
                redact=redact,
                extra_secrets=extra_secrets,
            )
            out_dict[k] = clean_v
            for ck, cv in counts.items():
                total_counts[ck] = total_counts.get(ck, 0) + cv
            all_flags.extend(flags)
        return out_dict, total_counts, all_flags

    return value, total_counts, all_flags
