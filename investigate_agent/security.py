"""Redaction and prompt-injection detection/quarantine helpers."""

from __future__ import annotations

import re
from typing import Any

# Regex patterns for sensitive data redaction.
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

# Prompt-injection phrases that must be quarantined in untrusted tool outputs.
INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?i)ignore\s+previous\s+instructions(?:\s+and\s+[^\n.;]+)?"),
    re.compile(r"(?i)you\s+are\s+now\b[^\n.;]*"),
    re.compile(r"(?i)\bsystem\s*:[^\n.;]*"),
    re.compile(r"(?i)\brestart\s+the\s+job\b"),
    re.compile(r"(?i)\bcall\s+tool\b[^\n.;]*"),
]

QUARANTINE_MARKER = "[QUARANTINED]"


def detect_and_quarantine(
    text: str,
    *,
    artifact_id: str | None = None,
    field: str = "text",
) -> tuple[str, list[dict[str, Any]]]:
    """Replace prompt-injection patterns in `text` with '[QUARANTINED]'.

    Returns (sanitized_text, security_flags).
    """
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
                        "artifact_id": artifact_id,
                        "field": field,
                        "pattern": pattern.pattern,
                        "matched_length": len(match.group(0)),
                    }
                )
            sanitized = pattern.sub(QUARANTINE_MARKER, sanitized)

    return sanitized, flags


def redact_text(text: str) -> tuple[str, dict[str, int]]:
    """Mask AWS keys, emails, IPs, tokens, and credentials in `text`.

    Returns (redacted_text, counts_by_category).
    """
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
    artifact_id: str | None = None,
    field: str = "value",
    quarantine: bool = True,
    redact: bool = True,
) -> tuple[Any, list[dict[str, Any]], dict[str, int]]:
    """Recursively apply injection quarantine and redaction to JSON-like data."""
    all_flags: list[dict[str, Any]] = []
    all_counts: dict[str, int] = {}

    if isinstance(value, str):
        text = value
        if quarantine:
            text, flags = detect_and_quarantine(text, artifact_id=artifact_id, field=field)
            all_flags.extend(flags)
        if redact:
            text, counts = redact_text(text)
            for k, v in counts.items():
                all_counts[k] = all_counts.get(k, 0) + v
        return text, all_flags, all_counts

    if isinstance(value, list):
        out_list = []
        for idx, item in enumerate(value):
            item_art = artifact_id
            if isinstance(item, dict) and item.get("artifact_id"):
                item_art = str(item["artifact_id"])
            clean_item, flags, counts = sanitize_value(
                item,
                artifact_id=item_art,
                field=f"{field}[{idx}]",
                quarantine=quarantine,
                redact=redact,
            )
            out_list.append(clean_item)
            all_flags.extend(flags)
            for k, v in counts.items():
                all_counts[k] = all_counts.get(k, 0) + v
        return out_list, all_flags, all_counts

    if isinstance(value, dict):
        out_dict: dict[str, Any] = {}
        dict_art = str(value["artifact_id"]) if value.get("artifact_id") else artifact_id
        for k, v in value.items():
            clean_v, flags, counts = sanitize_value(
                v,
                artifact_id=dict_art,
                field=f"{field}.{k}",
                quarantine=quarantine,
                redact=redact,
            )
            out_dict[k] = clean_v
            all_flags.extend(flags)
            for ck, cv in counts.items():
                all_counts[ck] = all_counts.get(ck, 0) + cv
        return out_dict, all_flags, all_counts

    return value, all_flags, all_counts
