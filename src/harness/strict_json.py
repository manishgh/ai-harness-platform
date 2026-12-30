"""Strict, fail-closed JSON parsing and canonical serialization.

Enforces request/response byte caps, rejects duplicate object keys at any
nesting depth, rejects RFC 8259 non-standard numeric constants (NaN, Infinity,
-Infinity), and never echoes raw payload contents in exception messages.
"""

from __future__ import annotations

import json
from typing import Any

MAX_REQUEST_BYTES: int = 32 * 1024  # 32 KiB


class StrictJSONError(ValueError):
    """Raised when a JSON payload is malformed, ambiguous, or contains banned constructs."""


class PayloadTooLargeError(ValueError):
    """Raised when a JSON payload exceeds the configured byte limit."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Construct a JSON object while rejecting duplicate keys at any nesting level."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise StrictJSONError("Duplicate JSON object key rejected")
        obj[key] = value
    return obj


def _reject_non_standard_constant(constant: str) -> Any:
    """Reject NaN, Infinity, and -Infinity per RFC 8259."""
    raise StrictJSONError(f"Non-standard JSON constant rejected: {constant}")


def loads_strict(
    raw: bytes | str,
    max_bytes: int | None = MAX_REQUEST_BYTES,
) -> Any:
    """Parse JSON strictly, enforcing byte limits and rejecting duplicate keys.

    Args:
        raw: UTF-8 JSON bytes or string.
        max_bytes: Maximum allowed UTF-8 byte length, or None to disable the size check.

    Returns:
        Parsed JSON value.

    Raises:
        PayloadTooLargeError: If UTF-8 byte length exceeds ``max_bytes``.
        StrictJSONError: If ``raw`` is not valid UTF-8 RFC 8259 JSON, contains
            duplicate keys, or contains NaN/Infinity/-Infinity.
    """
    if max_bytes is not None and (isinstance(max_bytes, bool) or max_bytes < 0):
        raise ValueError("max_bytes must be a non-negative integer or None")

    if isinstance(raw, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(raw)
        if max_bytes is not None and len(raw_bytes) > max_bytes:
            raise PayloadTooLargeError(
                f"JSON payload length ({len(raw_bytes)} bytes) exceeds limit ({max_bytes} bytes)"
            )
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise StrictJSONError("Invalid UTF-8 encoding in JSON payload") from exc
    elif isinstance(raw, str):
        try:
            encoded = raw.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise StrictJSONError("Invalid Unicode surrogate in JSON payload") from exc
        if max_bytes is not None and len(encoded) > max_bytes:
            raise PayloadTooLargeError(
                f"JSON payload length ({len(encoded)} bytes) exceeds limit ({max_bytes} bytes)"
            )
        text = raw
    else:
        raise StrictJSONError("JSON input must be bytes or str")

    # Reject UTF-8 BOM explicitly (RFC 8259 Section 8.1 forbids BOM in network JSON)
    if text.startswith("\ufeff"):
        raise StrictJSONError("UTF-8 BOM is not permitted in JSON payloads")

    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_standard_constant,
        )
    except StrictJSONError:
        raise
    except json.JSONDecodeError as exc:
        raise StrictJSONError(
            f"Malformed JSON at line {exc.lineno}, column {exc.colno}"
        ) from exc
    except RecursionError as exc:
        raise StrictJSONError("JSON nesting depth exceeded safe limit") from exc


def loads_strict_object(
    raw: bytes | str,
    max_bytes: int | None = MAX_REQUEST_BYTES,
) -> dict[str, Any]:
    """Parse JSON strictly and require a top-level JSON object."""
    parsed = loads_strict(raw, max_bytes=max_bytes)
    if not isinstance(parsed, dict):
        raise StrictJSONError("Expected top-level JSON object")
    return parsed


def canonical_json(obj: Any) -> str:
    """Serialize an object to deterministic canonical JSON for hashing and caching."""
    try:
        return json.dumps(
            obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise StrictJSONError("Object cannot be serialized to canonical RFC 8259 JSON") from exc


__all__ = [
    "MAX_REQUEST_BYTES",
    "PayloadTooLargeError",
    "StrictJSONError",
    "canonical_json",
    "loads_strict",
    "loads_strict_object",
]
