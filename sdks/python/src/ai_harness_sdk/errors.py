"""Fail-closed exception hierarchy and secret redaction for ``ai-harness-sdk``.

Security invariant:
    Exception messages, attributes, representations, and serialized error
    dictionaries never expose or retain Bearer tokens, compact JWTs, raw
    inference prompts, helpdesk action notes, or ASCII/Unicode control
    characters.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import math
import re
from typing import Any, Final

MAX_ERROR_CODE_CHARS: Final[int] = 128
MAX_ERROR_MESSAGE_CHARS: Final[int] = 1024
MAX_SANITIZE_DEPTH: Final[int] = 8
MAX_SANITIZE_ITEMS: Final[int] = 64

_BEARER_RE: Final[re.Pattern[str]] = re.compile(
    r"\bBearer\s+[^\s\"',;)\]}]+",
    re.IGNORECASE,
)
_COMPACT_JWT_RE: Final[re.Pattern[str]] = re.compile(
    r"\beyJ[A-Za-z0-9_-]{3,}\.[A-Za-z0-9_-]{3,}\.[A-Za-z0-9_-]{3,}\b"
)

_SENSITIVE_DETAIL_KEYS: Final[frozenset[str]] = frozenset(
    {
        "prompt",
        "note",
        "input",
        "ctx",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "authorization",
        "secret",
        "client_secret",
        "password",
        "private_key",
        "key",
    }
)


def _strip_control_chars(text: str) -> str:
    """Replace CR/LF/TAB with single spaces and drop all other control chars."""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if ch in ("\r", "\n", "\t"):
            out.append(" ")
        elif code < 32 or code == 127 or (0x80 <= code <= 0x9F) or ch == "\ufffd":
            continue
        else:
            out.append(ch)
    return "".join(out)


def redact_sensitive_text(
    text: str,
    *,
    tokens: Sequence[str] = (),
    secrets: Sequence[str] = (),
    max_chars: int = MAX_ERROR_MESSAGE_CHARS,
) -> str:
    """Scrub Bearer tokens, compact JWTs, caller secrets, and control characters.

    Args:
        text: Untrusted text fragment to scrub.
        tokens: Active access tokens to redact unconditionally.
        secrets: Sensitive request payloads (prompts, notes, reasons) to scrub.
        max_chars: Maximum code-point length before truncation.

    Returns:
        Sanitized, bounded string safe for logging and exception reporting.
    """
    if not isinstance(text, str) or not text or max_chars <= 0:
        return ""

    cleaned = text

    for tok in tokens:
        if isinstance(tok, str) and tok:
            if cleaned == tok or len(tok) >= 4:
                cleaned = cleaned.replace(tok, "[REDACTED]")

    for secret in secrets:
        if isinstance(secret, str) and secret:
            if cleaned == secret:
                cleaned = "[REDACTED]"
            elif len(secret) >= 4 and secret in cleaned:
                cleaned = cleaned.replace(secret, "[REDACTED]")

    cleaned = _BEARER_RE.sub("Bearer [REDACTED]", cleaned)
    cleaned = _COMPACT_JWT_RE.sub("[REDACTED_JWT]", cleaned)
    cleaned = _strip_control_chars(cleaned).strip()

    if len(cleaned) > max_chars:
        return f"{cleaned[:max_chars]}..."
    return cleaned


def sanitize_error_detail(
    detail: Any,
    *,
    tokens: Sequence[str] = (),
    secrets: Sequence[str] = (),
    depth: int = 0,
) -> Any:
    """Recursively scrub untrusted API error ``detail`` structures.

    Drops sensitive keys (such as ``prompt``, ``note``, ``input``, ``ctx``, and
    ``token``) and scrubs all string leaves so echoed validation payloads can
    never leak sensitive caller data.
    """
    if depth > MAX_SANITIZE_DEPTH:
        return "[TRUNCATED]"
    if detail is None:
        return None
    if isinstance(detail, bool):
        return detail
    if isinstance(detail, str):
        return redact_sensitive_text(detail, tokens=tokens, secrets=secrets)
    if isinstance(detail, int):
        return detail
    if isinstance(detail, float):
        return detail if math.isfinite(detail) else None
    if isinstance(detail, (list, tuple)):
        return [
            sanitize_error_detail(
                item,
                tokens=tokens,
                secrets=secrets,
                depth=depth + 1,
            )
            for item in list(detail)[:MAX_SANITIZE_ITEMS]
        ]
    if isinstance(detail, Mapping):
        sanitized_map: dict[str, Any] = {}
        for idx, (raw_key, raw_val) in enumerate(detail.items()):
            if idx >= MAX_SANITIZE_ITEMS:
                break
            key_str = str(raw_key)
            if key_str.strip().lower() in _SENSITIVE_DETAIL_KEYS:
                continue
            safe_key = redact_sensitive_text(
                key_str,
                tokens=tokens,
                secrets=secrets,
                max_chars=MAX_ERROR_CODE_CHARS,
            )
            if not safe_key:
                continue
            sanitized_map[safe_key] = sanitize_error_detail(
                raw_val,
                tokens=tokens,
                secrets=secrets,
                depth=depth + 1,
            )
        return sanitized_map
    return "[REDACTED]"


class HarnessError(Exception):
    """Base exception for all AI Harness Python SDK errors."""

    def __init__(
        self,
        message: str,
        *,
        tokens: Sequence[str] = (),
        secrets: Sequence[str] = (),
    ) -> None:
        safe_message = redact_sensitive_text(
            message,
            tokens=tokens,
            secrets=secrets,
            max_chars=MAX_ERROR_MESSAGE_CHARS,
        )
        super().__init__(safe_message)
        self.message: str = safe_message

    def __str__(self) -> str:
        return self.message

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.message!r})"

    def to_dict(self) -> dict[str, Any]:
        """Return a redacted dictionary representation safe for structured logs."""
        return {
            "error_type": type(self).__name__,
            "message": self.message,
        }


class HarnessConfigError(HarnessError):
    """Raised on invalid URL, TLS/mTLS, timeout, size cap, or token configuration."""

    def __init__(
        self,
        message: str,
        *,
        field: str | None = None,
        tokens: Sequence[str] = (),
        secrets: Sequence[str] = (),
    ) -> None:
        safe_field = (
            redact_sensitive_text(
                field,
                tokens=tokens,
                secrets=secrets,
                max_chars=MAX_ERROR_CODE_CHARS,
            )
            if field is not None
            else None
        )
        super().__init__(message, tokens=tokens, secrets=secrets)
        self.field: str | None = safe_field or None

    def to_dict(self) -> dict[str, Any]:
        data = super().to_dict()
        data["field"] = self.field
        return data


class HarnessValidationError(HarnessError):
    """Raised on client-side schema violations, strict JSON errors, or >32 KiB payloads."""

    def __init__(
        self,
        message: str,
        *,
        field: str | None = None,
        tokens: Sequence[str] = (),
        secrets: Sequence[str] = (),
    ) -> None:
        safe_field = (
            redact_sensitive_text(
                field,
                tokens=tokens,
                secrets=secrets,
                max_chars=MAX_ERROR_CODE_CHARS,
            )
            if field is not None
            else None
        )
        super().__init__(message, tokens=tokens, secrets=secrets)
        self.field: str | None = safe_field or None

    def to_dict(self) -> dict[str, Any]:
        data = super().to_dict()
        data["field"] = self.field
        return data


class HarnessTransportError(HarnessError):
    """Raised on TLS, socket, timeout, 3xx redirect, header, size, or response schema failure."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        retryable: bool = False,
        tokens: Sequence[str] = (),
        secrets: Sequence[str] = (),
    ) -> None:
        super().__init__(message, tokens=tokens, secrets=secrets)
        self.status_code: int | None = status_code
        self.retryable: bool = bool(retryable)

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}({self.message!r}, "
            f"status_code={self.status_code!r}, retryable={self.retryable!r})"
        )

    def to_dict(self) -> dict[str, Any]:
        data = super().to_dict()
        data["status_code"] = self.status_code
        data["retryable"] = self.retryable
        return data


class HarnessAPIError(HarnessError):
    """Raised when the AI Harness HTTPS API returns a 4xx or 5xx error response."""

    def __init__(
        self,
        status_code: int,
        error_code: str,
        detail: Any = None,
        *,
        tokens: Sequence[str] = (),
        secrets: Sequence[str] = (),
    ) -> None:
        if isinstance(status_code, bool) or not isinstance(status_code, int):
            raise TypeError("status_code must be an integer")

        safe_code = redact_sensitive_text(
            error_code,
            tokens=tokens,
            secrets=secrets,
            max_chars=MAX_ERROR_CODE_CHARS,
        )
        if not safe_code:
            safe_code = f"http_{status_code}"

        safe_detail = sanitize_error_detail(
            detail,
            tokens=tokens,
            secrets=secrets,
        )

        if isinstance(safe_detail, str) and safe_detail:
            formatted = f"Harness API error ({status_code} {safe_code}): {safe_detail}"
        elif isinstance(safe_detail, list) and safe_detail:
            summary = _summarize_validation_items(safe_detail)
            formatted = f"Harness API error ({status_code} {safe_code}): {summary}"
        else:
            formatted = f"Harness API error ({status_code} {safe_code})"

        super().__init__(formatted, tokens=tokens, secrets=secrets)
        self.status_code: int = status_code
        self.error_code: str = safe_code
        self.detail: Any = safe_detail

    @property
    def code(self) -> str:
        """Alias for ``error_code``."""
        return self.error_code

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(status_code={self.status_code!r}, "
            f"error_code={self.error_code!r}, message={self.message!r})"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "error_type": type(self).__name__,
            "status_code": self.status_code,
            "error_code": self.error_code,
            "detail": self.detail,
            "message": self.message,
        }


def _summarize_validation_items(items: Sequence[Any]) -> str:
    """Summarize sanitized validation error items using location and type only."""
    parts: list[str] = []
    for item in items[:8]:
        if not isinstance(item, Mapping):
            continue
        loc_raw = item.get("loc")
        loc_parts: list[str] = []
        if isinstance(loc_raw, Sequence) and not isinstance(loc_raw, (str, bytes)):
            for seg in loc_raw[:8]:
                if isinstance(seg, str) and seg:
                    loc_parts.append(seg)
                elif isinstance(seg, int) and not isinstance(seg, bool):
                    loc_parts.append(str(seg))
        err_type = item.get("type")
        type_str = err_type if isinstance(err_type, str) else ""
        loc_str = ".".join(loc_parts)
        if loc_str and type_str:
            parts.append(f"{loc_str} ({type_str})")
        elif loc_str:
            parts.append(loc_str)
        elif type_str:
            parts.append(type_str)
    if not parts:
        return "request validation failed"
    return f"validation failed: {'; '.join(parts)}"


__all__ = [
    "HarnessAPIError",
    "HarnessConfigError",
    "HarnessError",
    "HarnessTransportError",
    "HarnessValidationError",
    "MAX_ERROR_CODE_CHARS",
    "MAX_ERROR_MESSAGE_CHARS",
    "redact_sensitive_text",
    "sanitize_error_detail",
]
