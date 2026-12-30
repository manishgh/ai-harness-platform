"""Allowlist-only structured JSON logging for AI Harness Platform (Release 1).

Security invariant:
  Only explicitly allowlisted operational metadata keys may be serialized into
  log records. Prompts, raw helpdesk notes, LLM outputs, Bearer tokens, and
  arbitrary user payloads are structurally excluded and can never appear in logs.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import sys
from typing import Any

ALLOWED_LOG_FIELDS: frozenset[str] = frozenset(
    {
        "action_id",
        "action_type",
        "batch_id",
        "cached",
        "component",
        "decision",
        "duration_ms",
        "effect_fingerprint",
        "error_code",
        "event",
        "event_count",
        "key_id",
        "kid",
        "latency_ms",
        "method",
        "model",
        "outcome",
        "path",
        "policy_version",
        "provider",
        "reason",
        "receipt_id",
        "region",
        "role",
        "route",
        "run_id",
        "status",
        "status_code",
        "tenant",
        "trace_id",
        "worker_id",
    }
)

_MAX_STR_LEN = 256


def _sanitize_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return round(value, 3)
    if isinstance(value, str):
        cleaned = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in value).strip()
        if len(cleaned) > _MAX_STR_LEN:
            return cleaned[:_MAX_STR_LEN] + "..."
        return cleaned
    return None


def configure_structured_logging(
    *,
    role: str,
    level: int = logging.INFO,
    stream: Any | None = None,
) -> logging.Logger:
    """Configure a single-line JSON logger bound to a specific platform role."""
    logger = logging.getLogger(f"harness.{role}")
    logger.setLevel(level)
    logger.propagate = False
    if not logger.handlers:
        handler = logging.StreamHandler(stream or sys.stderr)
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
    return logger


def format_log_record(
    *,
    role: str,
    level: str,
    event: str,
    fields: dict[str, Any] | None = None,
) -> str:
    """Format a strictly allowlisted single-line JSON log record."""
    record: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "level": level.upper(),
        "role": _sanitize_value(role),
        "event": _sanitize_value(event),
    }
    if fields:
        for key, raw_val in fields.items():
            if key not in ALLOWED_LOG_FIELDS:
                continue
            safe_val = _sanitize_value(raw_val)
            if safe_val is not None:
                record[key] = safe_val
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def log_event(
    logger: logging.Logger,
    *,
    role: str,
    event: str,
    level: int = logging.INFO,
    **fields: Any,
) -> str:
    """Emit a strictly allowlisted JSON log event and return the serialized line."""
    level_name = logging.getLevelName(level)
    line = format_log_record(
        role=role,
        level=level_name if isinstance(level_name, str) else "INFO",
        event=event,
        fields=fields,
    )
    logger.log(level, line)
    return line


__all__ = [
    "ALLOWED_LOG_FIELDS",
    "configure_structured_logging",
    "format_log_record",
    "log_event",
]
