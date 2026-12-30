"""Strict, fail-closed RFC 8259 JSON decoding and bounded serialization.

Enforces:
  - Explicit UTF-8 / UTF-16 / UTF-32 byte-order mark (BOM) rejection
  - Strict UTF-8 validation (rejecting invalid byte sequences and lone surrogates)
  - Duplicate object key rejection at every nesting depth (including inside arrays)
  - Rejection of non-standard numeric constants (``NaN``, ``Infinity``, ``-Infinity``)
  - Bounded container nesting depth and trailing-token rejection
  - Top-level JSON object requirement
  - Hard 32 KiB UTF-8 byte cap on serialized outbound requests
  - Zero payload reflection in raised exception messages
"""

from __future__ import annotations

from collections.abc import Mapping
import json
import math
from typing import Any, Final

from ai_harness_sdk.errors import HarnessValidationError
from ai_harness_sdk.types import MAX_REQUEST_BYTES

MAX_JSON_NESTING_DEPTH: Final[int] = 64

_BOM_PREFIXES: Final[tuple[bytes, ...]] = (
    b"\xef\xbb\xbf",  # UTF-8 BOM
    b"\xff\xfe\x00\x00",  # UTF-32 LE BOM
    b"\x00\x00\xfe\xff",  # UTF-32 BE BOM
    b"\xfe\xff",  # UTF-16 BE BOM
    b"\xff\xfe",  # UTF-16 LE BOM
)


def _validate_max_bytes(max_bytes: int | None) -> None:
    if max_bytes is None:
        return
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise HarnessValidationError(
            "max_bytes must be a positive integer or None",
            field="max_bytes",
        )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise HarnessValidationError("Duplicate JSON object key rejected")
        obj[key] = value
    return obj


def _reject_non_standard_constant(constant: str) -> Any:
    raise HarnessValidationError(f"Non-standard JSON constant rejected: {constant}")


def _verify_nesting_depth(value: Any, *, max_depth: int = MAX_JSON_NESTING_DEPTH) -> None:
    """Iteratively verify that decoded JSON containers do not exceed ``max_depth``."""
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        if isinstance(current, dict):
            if depth > max_depth:
                raise HarnessValidationError(
                    f"JSON nesting depth exceeds maximum allowed limit ({max_depth})"
                )
            for child in current.values():
                if isinstance(child, (dict, list)):
                    stack.append((child, depth + 1))
        elif isinstance(current, list):
            if depth > max_depth:
                raise HarnessValidationError(
                    f"JSON nesting depth exceeds maximum allowed limit ({max_depth})"
                )
            for child in current:
                if isinstance(child, (dict, list)):
                    stack.append((child, depth + 1))


def loads_strict_object(
    raw: bytes | bytearray | memoryview | str,
    max_bytes: int | None = MAX_REQUEST_BYTES,
) -> dict[str, Any]:
    """Strictly parse a UTF-8 JSON object without BOM, duplicate keys, or NaN/Infinity.

    Args:
        raw: UTF-8 JSON ``bytes`` (or buffer) or ``str``.
        max_bytes: Maximum allowed UTF-8 byte length, or ``None`` to disable the
            byte-length cap.

    Returns:
        Decoded top-level ``dict[str, Any]``.

    Raises:
        HarnessValidationError: On byte cap violation, BOM, invalid UTF-8,
            duplicate keys at any depth, NaN/Infinity, excessive nesting,
            malformed syntax, or non-object top-level JSON values.
    """
    _validate_max_bytes(max_bytes)

    if isinstance(raw, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(raw)
        if max_bytes is not None and len(raw_bytes) > max_bytes:
            raise HarnessValidationError(
                f"JSON payload length ({len(raw_bytes)} bytes) exceeds {max_bytes} byte limit"
            )
        if any(raw_bytes.startswith(prefix) for prefix in _BOM_PREFIXES):
            raise HarnessValidationError(
                "Byte-order mark (BOM) is not permitted in JSON payloads"
            )
        try:
            text = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise HarnessValidationError("JSON payload is not valid UTF-8") from exc
    elif isinstance(raw, str):
        if raw.startswith("\ufeff"):
            raise HarnessValidationError(
                "Byte-order mark (BOM) is not permitted in JSON payloads"
            )
        try:
            encoded = raw.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise HarnessValidationError(
                "Invalid Unicode surrogate in JSON payload"
            ) from exc
        if max_bytes is not None and len(encoded) > max_bytes:
            raise HarnessValidationError(
                f"JSON payload length ({len(encoded)} bytes) exceeds {max_bytes} byte limit"
            )
        text = raw
    else:
        raise HarnessValidationError("JSON input must be bytes or str")

    if not text.strip():
        raise HarnessValidationError("JSON payload is empty")

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_standard_constant,
        )
    except HarnessValidationError:
        raise
    except json.JSONDecodeError as exc:
        raise HarnessValidationError(
            f"Malformed JSON syntax at line {exc.lineno}, column {exc.colno}"
        ) from None
    except RecursionError:
        raise HarnessValidationError(
            "JSON nesting depth exceeds safe recursion limit"
        ) from None

    if not isinstance(parsed, dict):
        raise HarnessValidationError("Expected top-level JSON object")

    _verify_nesting_depth(parsed)
    return parsed


def _normalize_json_value(value: Any, *, depth: int = 1) -> Any:
    """Validate and normalize values for strict RFC 8259 serialization."""
    if depth > MAX_JSON_NESTING_DEPTH:
        raise HarnessValidationError(
            f"JSON nesting depth exceeds maximum allowed limit ({MAX_JSON_NESTING_DEPTH})"
        )
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise HarnessValidationError(
                "String contains invalid Unicode surrogate"
            ) from exc
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise HarnessValidationError(
                "Non-finite float (NaN/Infinity) is not permitted in RFC 8259 JSON"
            )
        return value
    if isinstance(value, Mapping):
        normalized_obj: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise HarnessValidationError("JSON object keys must be strings")
            try:
                k.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise HarnessValidationError(
                    "JSON object key contains invalid Unicode surrogate"
                ) from exc
            normalized_obj[k] = _normalize_json_value(v, depth=depth + 1)
        return normalized_obj
    if isinstance(value, (list, tuple)):
        return [_normalize_json_value(item, depth=depth + 1) for item in value]
    raise HarnessValidationError(
        f"Unsupported value type for JSON serialization: {type(value).__name__}"
    )


def dumps_bounded_json(
    payload: Mapping[str, Any],
    max_bytes: int = MAX_REQUEST_BYTES,
) -> bytes:
    """Serialize a JSON object to compact UTF-8 bytes enforcing a hard byte cap.

    Args:
        payload: Top-level JSON object mapping with ``str`` keys.
        max_bytes: Maximum allowed UTF-8 byte length (defaults to 32 KiB).

    Returns:
        Compact UTF-8 encoded JSON bytes.

    Raises:
        HarnessValidationError: If ``payload`` is not a mapping, contains
            non-string keys, non-finite numbers, invalid surrogates, or exceeds
            ``max_bytes`` when UTF-8 encoded.
    """
    _validate_max_bytes(max_bytes)
    if not isinstance(payload, Mapping):
        raise HarnessValidationError("JSON request payload must be a mapping object")

    normalized = _normalize_json_value(payload, depth=1)

    try:
        serialized = json.dumps(
            normalized,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        encoded = serialized.encode("utf-8", errors="strict")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise HarnessValidationError(
            "Payload cannot be serialized to strict RFC 8259 UTF-8 JSON"
        ) from exc

    if len(encoded) > max_bytes:
        raise HarnessValidationError(
            f"Serialized JSON payload ({len(encoded)} bytes) exceeds {max_bytes} byte limit"
        )
    return encoded


__all__ = [
    "MAX_JSON_NESTING_DEPTH",
    "dumps_bounded_json",
    "loads_strict_object",
]
