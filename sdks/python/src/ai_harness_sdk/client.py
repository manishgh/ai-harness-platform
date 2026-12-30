"""Zero-dependency, fail-closed mutual-TLS HTTPS client for AI Harness Platform (Release 1).

Implements the 4 governed HTTPS operations plus 2 health probes defined in
``docs/openapi.json`` using ONLY the Python 3.12+ standard library:
  - ``POST /v1/inference``                  -> :meth:`HarnessClient.infer`
  - ``POST /v1/actions``                    -> :meth:`HarnessClient.propose_action`
  - ``GET  /v1/actions/{action_id}``        -> :meth:`HarnessClient.inspect_action`
  - ``POST /v1/actions/{action_id}/reviews``-> :meth:`HarnessClient.review_action`
  - ``GET  /healthz``                       -> :meth:`HarnessClient.healthz`
  - ``GET  /readyz``                        -> :meth:`HarnessClient.readyz`
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import http
import http.client
import math
import os
from pathlib import Path
import socket
import ssl
from types import MappingProxyType, TracebackType
from typing import Any, Final, Never
from urllib.parse import quote, urlsplit

from ai_harness_sdk.errors import (
    HarnessAPIError,
    HarnessConfigError,
    HarnessTransportError,
    HarnessValidationError,
)
from ai_harness_sdk.strict_json import dumps_bounded_json, loads_strict_object
from ai_harness_sdk.types import (
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TIMEOUT_SECONDS,
    INTERNAL_NOTE_ACTION,
    KNOWLEDGE_ROUTE,
    MAX_IDENTIFIER_CHARS,
    MAX_NOTE_CHARS,
    MAX_OUTPUT_CHARS,
    MAX_PROMPT_CHARS,
    MAX_REASON_CHARS,
    MAX_REQUEST_BYTES,
    ActionInspectionResponse,
    ActionProposalRequest,
    ActionProposalResponse,
    ActionReviewRequest,
    ActionReviewResponse,
    ActionStatus,
    ClientConfig,
    HealthResponse,
    InferenceRequest,
    InferenceResponse,
    ReadinessResponse,
    ReviewDecision,
    TokenProvider,
)

_MAX_ERROR_BODY_BYTES: Final[int] = 64 * 1024  # 64 KiB cap for non-2xx error reads
_READ_CHUNK_BYTES: Final[int] = 16 * 1024

_PLACEHOLDER_HOSTS: Final[frozenset[str]] = frozenset(
    {
        "example.invalid",
        "invalid",
        "replace-me",
        "replace_me",
        "changeme",
        "placeholder",
        "todo",
        "tbd",
    }
)
_PLACEHOLDER_LABELS: Final[frozenset[str]] = frozenset(
    {
        "replace-me",
        "replace_me",
        "changeme",
        "placeholder",
        "todo",
    }
)

_APPROVED_TLS_VERSIONS: Final[frozenset[str]] = frozenset({"TLSv1.2", "TLSv1.3"})
_VALID_ACTION_STATUSES: Final[frozenset[str]] = frozenset(s.value for s in ActionStatus)
_VALID_REVIEW_DECISIONS: Final[frozenset[str]] = frozenset(
    d.value for d in ReviewDecision
)

_INFERENCE_REQUEST_KEYS: Final[frozenset[str]] = frozenset(
    {"run_id", "route", "prompt"}
)
_INFERENCE_RESPONSE_KEYS: Final[frozenset[str]] = frozenset(
    {
        "run_id",
        "route",
        "output",
        "policy_version",
        "provider",
        "model",
        "region",
        "data_classification",
        "cached",
    }
)
_ACTION_PROPOSAL_REQUEST_KEYS: Final[frozenset[str]] = frozenset(
    {
        "run_id",
        "idempotency_key",
        "action_type",
        "target_id",
        "ticket_revision",
        "note",
    }
)
_ACTION_PROPOSAL_RESPONSE_KEYS: Final[frozenset[str]] = frozenset(
    {
        "action_id",
        "idempotency_key",
        "status",
        "action_type",
        "target_id",
        "ticket_revision",
        "actor",
        "policy_version",
        "effect_fingerprint",
        "expires_at",
        "created_at",
    }
)
_ACTION_INSPECTION_REQUIRED_KEYS: Final[frozenset[str]] = frozenset(
    {
        "action_id",
        "idempotency_key",
        "status",
        "action_type",
        "target_id",
        "ticket_revision",
        "note",
        "actor",
        "policy_version",
        "effect_fingerprint",
        "expires_at",
        "created_at",
        "updated_at",
    }
)
_ACTION_INSPECTION_ALLOWED_KEYS: Final[frozenset[str]] = (
    _ACTION_INSPECTION_REQUIRED_KEYS | frozenset({"reviewer", "receipt_id", "reason"})
)
_ACTION_REVIEW_REQUEST_KEYS: Final[frozenset[str]] = frozenset(
    {"decision", "effect_fingerprint", "policy_version", "reason"}
)
_ACTION_REVIEW_RESPONSE_KEYS: Final[frozenset[str]] = frozenset(
    {
        "action_id",
        "status",
        "reviewer",
        "policy_version",
        "effect_fingerprint",
        "reviewed_at",
    }
)

_DEFAULT_STATUS_ERROR_CODES: Final[dict[int, str]] = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    408: "request_timeout",
    409: "conflict",
    413: "payload_too_large",
    415: "unsupported_media_type",
    422: "validation_error",
    429: "rate_limited",
    500: "internal_error",
    502: "bad_gateway",
    503: "service_unavailable",
    504: "gateway_timeout",
}


def _has_whitespace_or_control(value: str) -> bool:
    return any(ord(ch) <= 32 or ord(ch) == 127 or ch.isspace() for ch in value)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def validate_https_base_url(base_url: str) -> str:
    """Validate and normalize an ``https://`` AI Harness base URL.

    Rejects plain ``http://`` (including ``http://127.0.0.1`` and
    ``http://localhost``), non-HTTPS schemes, embedded credentials/userinfo,
    URL fragments, query strings, backslashes, whitespace or control characters,
    invalid ports, path traversal segments, and placeholder hosts. Local
    mutual-TLS origins ``https://127.0.0.1`` and ``https://localhost`` are
    permitted.

    Args:
        base_url: Candidate base URL string.

    Returns:
        Normalized ``https://`` base URL without trailing slash.

    Raises:
        HarnessConfigError: If ``base_url`` violates any transport security rule.
    """
    if not isinstance(base_url, str) or not base_url.strip():
        raise HarnessConfigError(
            "base_url must be a non-empty string",
            field="base_url",
        )
    if base_url != base_url.strip() or _has_whitespace_or_control(base_url):
        raise HarnessConfigError(
            "base_url must not contain whitespace or control characters",
            field="base_url",
        )
    if "#" in base_url:
        raise HarnessConfigError(
            "base_url must not contain a URL fragment",
            field="base_url",
        )
    if "?" in base_url:
        raise HarnessConfigError(
            "base_url must not contain query parameters",
            field="base_url",
        )
    if "\\" in base_url:
        raise HarnessConfigError(
            "base_url must not contain backslashes",
            field="base_url",
        )

    try:
        parsed = urlsplit(base_url)
    except ValueError:
        raise HarnessConfigError(
            "Invalid base_url syntax",
            field="base_url",
        ) from None

    scheme = parsed.scheme.lower()
    if scheme == "http":
        raise HarnessConfigError(
            "base_url must use https://; plain http:// is prohibited",
            field="base_url",
        )
    if scheme != "https":
        raise HarnessConfigError(
            "base_url must use https:// scheme",
            field="base_url",
        )

    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        raise HarnessConfigError(
            "base_url must not embed credentials",
            field="base_url",
        )

    if not parsed.netloc.endswith("]") and parsed.netloc.endswith(":"):
        raise HarnessConfigError(
            "base_url contains an empty TCP port",
            field="base_url",
        )

    try:
        port = parsed.port
    except ValueError:
        raise HarnessConfigError(
            "base_url contains an invalid TCP port",
            field="base_url",
        ) from None
    if port is not None and not (1 <= port <= 65535):
        raise HarnessConfigError(
            "base_url TCP port must be between 1 and 65535",
            field="base_url",
        )

    host = parsed.hostname
    if not host:
        raise HarnessConfigError(
            "base_url must include a non-empty host",
            field="base_url",
        )

    host_norm = host.lower().rstrip(".")
    if not host_norm:
        raise HarnessConfigError(
            "base_url must include a valid host",
            field="base_url",
        )

    labels = host_norm.split(".")
    if (
        host_norm in _PLACEHOLDER_HOSTS
        or host_norm.endswith(".invalid")
        or any(label in _PLACEHOLDER_LABELS for label in labels)
    ):
        raise HarnessConfigError(
            "base_url uses an unconfigured placeholder host",
            field="base_url",
        )

    if parsed.path not in ("", "/"):
        lower_path = parsed.path.lower()
        if any(seq in lower_path for seq in ("%2e", "%2f", "%5c", "%00")):
            raise HarnessConfigError(
                "base_url path must not contain percent-encoded traversal sequences",
                field="base_url",
            )
        segments = parsed.path.split("/")
        if any(seg in (".", "..") for seg in segments):
            raise HarnessConfigError(
                "base_url path must not contain '.' or '..' traversal segments",
                field="base_url",
            )
        if "//" in parsed.path:
            raise HarnessConfigError(
                "base_url path must not contain empty '//' segments",
                field="base_url",
            )

    formatted_host = f"[{host}]" if ":" in host else host
    port_suffix = f":{port}" if port is not None else ""
    clean_path = parsed.path.rstrip("/")
    return f"https://{formatted_host}{port_suffix}{clean_path}"


def _resolve_file_path(
    value: str | os.PathLike[str],
    field_name: str,
) -> str:
    if not isinstance(value, (str, os.PathLike)):
        raise HarnessConfigError(
            f"{field_name} must be a filesystem path string or PathLike",
            field=field_name,
        )
    raw_path = os.fspath(value)
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise HarnessConfigError(
            f"{field_name} must be a non-empty filesystem path",
            field=field_name,
        )
    if _has_control_chars(raw_path):
        raise HarnessConfigError(
            f"{field_name} must not contain control characters",
            field=field_name,
        )
    path_obj = Path(raw_path)
    if not path_obj.is_file():
        raise HarnessConfigError(
            f"{field_name} does not exist or is not a regular file",
            field=field_name,
        )
    return str(path_obj)


def _normalize_ca_pem(ca_pem: str | bytes) -> str:
    if isinstance(ca_pem, (bytes, bytearray)):
        try:
            pem_text = bytes(ca_pem).decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise HarnessConfigError(
                "ca_pem bytes must be valid UTF-8 PEM text",
                field="ca_pem",
            ) from None
    elif isinstance(ca_pem, str):
        pem_text = ca_pem
    else:
        raise HarnessConfigError(
            "ca_pem must be a PEM string or UTF-8 bytes",
            field="ca_pem",
        )

    if not pem_text.strip() or "\x00" in pem_text:
        raise HarnessConfigError(
            "ca_pem must be a non-empty PEM certificate bundle without NUL bytes",
            field="ca_pem",
        )
    if "-----BEGIN CERTIFICATE-----" not in pem_text:
        raise HarnessConfigError(
            "ca_pem does not contain a PEM CERTIFICATE block",
            field="ca_pem",
        )
    return pem_text


def _build_ssl_context(config: ClientConfig) -> ssl.SSLContext:
    """Create a hardened TLS 1.2+ ``ssl.SSLContext`` with optional custom CA and mTLS."""
    ca_path_str: str | None = None
    if config.ca_file is not None:
        ca_path_str = _resolve_file_path(config.ca_file, "ca_file")

    ca_pem_str: str | None = None
    if config.ca_pem is not None:
        ca_pem_str = _normalize_ca_pem(config.ca_pem)

    has_cert = config.cert_file is not None
    has_key = config.key_file is not None
    if has_cert != has_key:
        raise HarnessConfigError(
            "Mutual TLS requires both cert_file and key_file to be provided together",
            field="cert_file/key_file",
        )

    cert_path_str: str | None = None
    key_path_str: str | None = None
    if config.cert_file is not None and config.key_file is not None:
        cert_path_str = _resolve_file_path(config.cert_file, "cert_file")
        key_path_str = _resolve_file_path(config.key_file, "key_file")

    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.options |= ssl.OP_NO_COMPRESSION
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True

        if ca_path_str is not None or ca_pem_str is not None:
            if ca_path_str is not None:
                ctx.load_verify_locations(cafile=ca_path_str)
            if ca_pem_str is not None:
                ctx.load_verify_locations(cadata=ca_pem_str)
        else:
            ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)

        if cert_path_str is not None and key_path_str is not None:
            ctx.load_cert_chain(certfile=cert_path_str, keyfile=key_path_str)
    except (OSError, ssl.SSLError, ValueError, TypeError):
        raise HarnessConfigError(
            "Failed to initialize TLS context: invalid CA bundle, client certificate, or private key"
        ) from None

    return ctx


def _validate_bearer_token(token: Any) -> str:
    """Ensure the token returned by ``token_provider`` is visible ASCII without whitespace."""
    if not isinstance(token, str) or not token:
        raise HarnessConfigError(
            "token_provider must return a non-empty string token",
            field="token_provider",
        )
    if not all(0x21 <= ord(ch) <= 0x7E for ch in token):
        raise HarnessConfigError(
            "Bearer token must contain only visible ASCII characters without whitespace or control characters",
            field="token_provider",
        )
    return token


# ---------------------------------------------------------------------------
# Fail-closed Request & Response Schema Validators
# ---------------------------------------------------------------------------


def _raise_schema_error(
    is_response: bool,
    message: str,
    *,
    field: str | None = None,
    status_code: int | None = None,
) -> Never:
    if is_response:
        prefix = f"Invalid response field '{field}': " if field else "Invalid server response: "
        raise HarnessTransportError(
            f"{prefix}{message}",
            status_code=status_code,
            retryable=False,
        )
    raise HarnessValidationError(message, field=field)


def _check_exact_keys(
    obj: Mapping[str, Any],
    *,
    required_keys: frozenset[str],
    allowed_keys: frozenset[str],
    context_name: str,
    is_response: bool,
    status_code: int | None = None,
) -> None:
    present = set(obj.keys())
    unknown = sorted(present - allowed_keys)
    if unknown:
        _raise_schema_error(
            is_response,
            f"Unknown field(s) in {context_name}: {', '.join(unknown)}",
            field=unknown[0],
            status_code=status_code,
        )
    missing = sorted(required_keys - present)
    if missing:
        _raise_schema_error(
            is_response,
            f"Missing required field(s) in {context_name}: {', '.join(missing)}",
            field=missing[0],
            status_code=status_code,
        )


def _validate_identifier(
    value: Any,
    field_name: str,
    *,
    is_response: bool,
    status_code: int | None = None,
) -> str:
    if not isinstance(value, str):
        _raise_schema_error(
            is_response,
            f"{field_name} must be a string",
            field=field_name,
            status_code=status_code,
        )
    if not (1 <= len(value) <= MAX_IDENTIFIER_CHARS):
        _raise_schema_error(
            is_response,
            f"{field_name} length must be between 1 and {MAX_IDENTIFIER_CHARS} characters",
            field=field_name,
            status_code=status_code,
        )
    if not value.strip():
        _raise_schema_error(
            is_response,
            f"{field_name} must not be blank",
            field=field_name,
            status_code=status_code,
        )
    if _has_control_chars(value):
        _raise_schema_error(
            is_response,
            f"{field_name} must not contain control characters",
            field=field_name,
            status_code=status_code,
        )
    return value


def _validate_optional_identifier(
    value: Any,
    field_name: str,
    *,
    is_response: bool,
    status_code: int | None = None,
) -> str | None:
    if value is None:
        return None
    return _validate_identifier(
        value,
        field_name,
        is_response=is_response,
        status_code=status_code,
    )


def _validate_text(
    value: Any,
    field_name: str,
    *,
    max_chars: int,
    require_non_blank: bool,
    is_response: bool,
    status_code: int | None = None,
) -> str:
    if not isinstance(value, str):
        _raise_schema_error(
            is_response,
            f"{field_name} must be a string",
            field=field_name,
            status_code=status_code,
        )
    if not (1 <= len(value) <= max_chars):
        _raise_schema_error(
            is_response,
            f"{field_name} length must be between 1 and {max_chars} characters",
            field=field_name,
            status_code=status_code,
        )
    if require_non_blank and not value.strip():
        _raise_schema_error(
            is_response,
            f"{field_name} must not be blank",
            field=field_name,
            status_code=status_code,
        )
    if "\x00" in value:
        _raise_schema_error(
            is_response,
            f"{field_name} must not contain NUL bytes",
            field=field_name,
            status_code=status_code,
        )
    return value


def _validate_action_status(
    value: Any,
    *,
    status_code: int,
) -> ActionStatus:
    if not isinstance(value, str) or value not in _VALID_ACTION_STATUSES:
        raise HarnessTransportError(
            "Invalid or unsupported ActionStatus in server response",
            status_code=status_code,
            retryable=False,
        )
    return ActionStatus(value)


def _validate_action_id_param(action_id: Any) -> str:
    validated = _validate_identifier(action_id, "action_id", is_response=False)
    if validated != validated.strip():
        raise HarnessValidationError(
            "action_id must not have leading or trailing whitespace",
            field="action_id",
        )
    if validated in (".", "..") or ".." in validated:
        raise HarnessValidationError(
            "action_id must not contain path traversal segments",
            field="action_id",
        )
    if any(ch in validated for ch in ("/", "\\", "?", "#")):
        raise HarnessValidationError(
            "action_id must not contain path, query, or fragment delimiters",
            field="action_id",
        )
    lower = validated.lower()
    if any(seq in lower for seq in ("%2f", "%5c", "%2e", "%00")):
        raise HarnessValidationError(
            "action_id must not contain percent-encoded path traversal sequences",
            field="action_id",
        )
    return quote(validated, safe="")


def _prepare_inference_request(
    request: InferenceRequest | Mapping[str, Any],
) -> tuple[dict[str, Any], str]:
    if isinstance(request, InferenceRequest):
        raw = request.to_dict()
    elif isinstance(request, Mapping):
        raw = dict(request)
    else:
        raise HarnessValidationError(
            "request must be an InferenceRequest or mapping"
        )

    _check_exact_keys(
        raw,
        required_keys=_INFERENCE_REQUEST_KEYS,
        allowed_keys=_INFERENCE_REQUEST_KEYS,
        context_name="InferenceRequest",
        is_response=False,
    )
    run_id = _validate_identifier(raw["run_id"], "run_id", is_response=False)
    route = raw["route"]
    if not isinstance(route, str) or route != KNOWLEDGE_ROUTE:
        raise HarnessValidationError(
            f"route must equal {KNOWLEDGE_ROUTE!r}",
            field="route",
        )
    prompt = _validate_text(
        raw["prompt"],
        "prompt",
        max_chars=MAX_PROMPT_CHARS,
        require_non_blank=True,
        is_response=False,
    )
    return {"run_id": run_id, "route": KNOWLEDGE_ROUTE, "prompt": prompt}, prompt


def _parse_inference_response(
    obj: Mapping[str, Any],
    *,
    status_code: int,
) -> InferenceResponse:
    _check_exact_keys(
        obj,
        required_keys=_INFERENCE_RESPONSE_KEYS,
        allowed_keys=_INFERENCE_RESPONSE_KEYS,
        context_name="InferenceResponse",
        is_response=True,
        status_code=status_code,
    )
    run_id = _validate_identifier(
        obj["run_id"], "run_id", is_response=True, status_code=status_code
    )
    route = obj["route"]
    if not isinstance(route, str) or route != KNOWLEDGE_ROUTE:
        raise HarnessTransportError(
            f"Invalid response field 'route': expected {KNOWLEDGE_ROUTE!r}",
            status_code=status_code,
            retryable=False,
        )
    output = _validate_text(
        obj["output"],
        "output",
        max_chars=MAX_OUTPUT_CHARS,
        require_non_blank=False,
        is_response=True,
        status_code=status_code,
    )
    policy_version = _validate_identifier(
        obj["policy_version"],
        "policy_version",
        is_response=True,
        status_code=status_code,
    )
    provider = _validate_identifier(
        obj["provider"], "provider", is_response=True, status_code=status_code
    )
    model = _validate_identifier(
        obj["model"], "model", is_response=True, status_code=status_code
    )
    region = _validate_identifier(
        obj["region"], "region", is_response=True, status_code=status_code
    )
    data_classification = _validate_identifier(
        obj["data_classification"],
        "data_classification",
        is_response=True,
        status_code=status_code,
    )
    cached = obj["cached"]
    if not isinstance(cached, bool):
        raise HarnessTransportError(
            "Invalid response field 'cached': expected strict boolean",
            status_code=status_code,
            retryable=False,
        )
    return InferenceResponse(
        run_id=run_id,
        route=KNOWLEDGE_ROUTE,
        output=output,
        policy_version=policy_version,
        provider=provider,
        model=model,
        region=region,
        data_classification=data_classification,
        cached=cached,
    )


def _prepare_action_proposal_request(
    request: ActionProposalRequest | Mapping[str, Any],
) -> tuple[dict[str, Any], str]:
    if isinstance(request, ActionProposalRequest):
        raw = request.to_dict()
    elif isinstance(request, Mapping):
        raw = dict(request)
    else:
        raise HarnessValidationError(
            "request must be an ActionProposalRequest or mapping"
        )

    _check_exact_keys(
        raw,
        required_keys=_ACTION_PROPOSAL_REQUEST_KEYS,
        allowed_keys=_ACTION_PROPOSAL_REQUEST_KEYS,
        context_name="ActionProposalRequest",
        is_response=False,
    )
    run_id = _validate_identifier(raw["run_id"], "run_id", is_response=False)
    idempotency_key = _validate_identifier(
        raw["idempotency_key"], "idempotency_key", is_response=False
    )
    action_type = raw["action_type"]
    if not isinstance(action_type, str) or action_type != INTERNAL_NOTE_ACTION:
        raise HarnessValidationError(
            f"action_type must equal {INTERNAL_NOTE_ACTION!r}",
            field="action_type",
        )
    target_id = _validate_identifier(raw["target_id"], "target_id", is_response=False)
    ticket_revision = _validate_identifier(
        raw["ticket_revision"], "ticket_revision", is_response=False
    )
    note = _validate_text(
        raw["note"],
        "note",
        max_chars=MAX_NOTE_CHARS,
        require_non_blank=True,
        is_response=False,
    )
    payload = {
        "run_id": run_id,
        "idempotency_key": idempotency_key,
        "action_type": INTERNAL_NOTE_ACTION,
        "target_id": target_id,
        "ticket_revision": ticket_revision,
        "note": note,
    }
    return payload, note


def _parse_action_proposal_response(
    obj: Mapping[str, Any],
    *,
    status_code: int,
) -> ActionProposalResponse:
    _check_exact_keys(
        obj,
        required_keys=_ACTION_PROPOSAL_RESPONSE_KEYS,
        allowed_keys=_ACTION_PROPOSAL_RESPONSE_KEYS,
        context_name="ActionProposalResponse",
        is_response=True,
        status_code=status_code,
    )
    return ActionProposalResponse(
        action_id=_validate_identifier(
            obj["action_id"], "action_id", is_response=True, status_code=status_code
        ),
        idempotency_key=_validate_identifier(
            obj["idempotency_key"],
            "idempotency_key",
            is_response=True,
            status_code=status_code,
        ),
        status=_validate_action_status(obj["status"], status_code=status_code),
        action_type=_validate_identifier(
            obj["action_type"],
            "action_type",
            is_response=True,
            status_code=status_code,
        ),
        target_id=_validate_identifier(
            obj["target_id"], "target_id", is_response=True, status_code=status_code
        ),
        ticket_revision=_validate_identifier(
            obj["ticket_revision"],
            "ticket_revision",
            is_response=True,
            status_code=status_code,
        ),
        actor=_validate_identifier(
            obj["actor"], "actor", is_response=True, status_code=status_code
        ),
        policy_version=_validate_identifier(
            obj["policy_version"],
            "policy_version",
            is_response=True,
            status_code=status_code,
        ),
        effect_fingerprint=_validate_identifier(
            obj["effect_fingerprint"],
            "effect_fingerprint",
            is_response=True,
            status_code=status_code,
        ),
        expires_at=_validate_identifier(
            obj["expires_at"], "expires_at", is_response=True, status_code=status_code
        ),
        created_at=_validate_identifier(
            obj["created_at"], "created_at", is_response=True, status_code=status_code
        ),
        created=(status_code == 201),
    )


def _parse_action_inspection_response(
    obj: Mapping[str, Any],
    *,
    status_code: int,
) -> ActionInspectionResponse:
    _check_exact_keys(
        obj,
        required_keys=_ACTION_INSPECTION_REQUIRED_KEYS,
        allowed_keys=_ACTION_INSPECTION_ALLOWED_KEYS,
        context_name="ActionInspectionResponse",
        is_response=True,
        status_code=status_code,
    )
    raw_reason = obj.get("reason")
    reason: str | None = None
    if raw_reason is not None:
        reason = _validate_text(
            raw_reason,
            "reason",
            max_chars=MAX_REASON_CHARS,
            require_non_blank=True,
            is_response=True,
            status_code=status_code,
        )

    return ActionInspectionResponse(
        action_id=_validate_identifier(
            obj["action_id"], "action_id", is_response=True, status_code=status_code
        ),
        idempotency_key=_validate_identifier(
            obj["idempotency_key"],
            "idempotency_key",
            is_response=True,
            status_code=status_code,
        ),
        status=_validate_action_status(obj["status"], status_code=status_code),
        action_type=_validate_identifier(
            obj["action_type"],
            "action_type",
            is_response=True,
            status_code=status_code,
        ),
        target_id=_validate_identifier(
            obj["target_id"], "target_id", is_response=True, status_code=status_code
        ),
        ticket_revision=_validate_identifier(
            obj["ticket_revision"],
            "ticket_revision",
            is_response=True,
            status_code=status_code,
        ),
        note=_validate_text(
            obj["note"],
            "note",
            max_chars=MAX_NOTE_CHARS,
            require_non_blank=True,
            is_response=True,
            status_code=status_code,
        ),
        actor=_validate_identifier(
            obj["actor"], "actor", is_response=True, status_code=status_code
        ),
        policy_version=_validate_identifier(
            obj["policy_version"],
            "policy_version",
            is_response=True,
            status_code=status_code,
        ),
        effect_fingerprint=_validate_identifier(
            obj["effect_fingerprint"],
            "effect_fingerprint",
            is_response=True,
            status_code=status_code,
        ),
        expires_at=_validate_identifier(
            obj["expires_at"], "expires_at", is_response=True, status_code=status_code
        ),
        created_at=_validate_identifier(
            obj["created_at"], "created_at", is_response=True, status_code=status_code
        ),
        updated_at=_validate_identifier(
            obj["updated_at"], "updated_at", is_response=True, status_code=status_code
        ),
        reviewer=_validate_optional_identifier(
            obj.get("reviewer"), "reviewer", is_response=True, status_code=status_code
        ),
        receipt_id=_validate_optional_identifier(
            obj.get("receipt_id"),
            "receipt_id",
            is_response=True,
            status_code=status_code,
        ),
        reason=reason,
    )


def _prepare_action_review_request(
    request: ActionReviewRequest | Mapping[str, Any],
) -> tuple[dict[str, Any], tuple[str, ...]]:
    if isinstance(request, ActionReviewRequest):
        raw = request.to_dict()
    elif isinstance(request, Mapping):
        raw = dict(request)
    else:
        raise HarnessValidationError(
            "request must be an ActionReviewRequest or mapping"
        )

    _check_exact_keys(
        raw,
        required_keys=frozenset({"decision", "effect_fingerprint", "policy_version"}),
        allowed_keys=_ACTION_REVIEW_REQUEST_KEYS,
        context_name="ActionReviewRequest",
        is_response=False,
    )
    decision_raw = raw["decision"]
    if isinstance(decision_raw, ReviewDecision):
        decision_str = decision_raw.value
    elif isinstance(decision_raw, str) and decision_raw in _VALID_REVIEW_DECISIONS:
        decision_str = decision_raw
    else:
        raise HarnessValidationError(
            "decision must be 'approve' or 'reject'",
            field="decision",
        )

    effect_fingerprint = _validate_identifier(
        raw["effect_fingerprint"], "effect_fingerprint", is_response=False
    )
    policy_version = _validate_identifier(
        raw["policy_version"], "policy_version", is_response=False
    )

    payload: dict[str, Any] = {
        "decision": decision_str,
        "effect_fingerprint": effect_fingerprint,
        "policy_version": policy_version,
    }
    secrets: tuple[str, ...] = ()
    raw_reason = raw.get("reason")
    if raw_reason is not None:
        reason = _validate_text(
            raw_reason,
            "reason",
            max_chars=MAX_REASON_CHARS,
            require_non_blank=True,
            is_response=False,
        )
        payload["reason"] = reason
        secrets = (reason,)

    return payload, secrets


def _parse_action_review_response(
    obj: Mapping[str, Any],
    *,
    status_code: int,
) -> ActionReviewResponse:
    _check_exact_keys(
        obj,
        required_keys=_ACTION_REVIEW_RESPONSE_KEYS,
        allowed_keys=_ACTION_REVIEW_RESPONSE_KEYS,
        context_name="ActionReviewResponse",
        is_response=True,
        status_code=status_code,
    )
    return ActionReviewResponse(
        action_id=_validate_identifier(
            obj["action_id"], "action_id", is_response=True, status_code=status_code
        ),
        status=_validate_action_status(obj["status"], status_code=status_code),
        reviewer=_validate_identifier(
            obj["reviewer"], "reviewer", is_response=True, status_code=status_code
        ),
        policy_version=_validate_identifier(
            obj["policy_version"],
            "policy_version",
            is_response=True,
            status_code=status_code,
        ),
        effect_fingerprint=_validate_identifier(
            obj["effect_fingerprint"],
            "effect_fingerprint",
            is_response=True,
            status_code=status_code,
        ),
        reviewed_at=_validate_identifier(
            obj["reviewed_at"], "reviewed_at", is_response=True, status_code=status_code
        ),
    )


def _parse_health_response(
    obj: Mapping[str, Any],
    *,
    status_code: int,
) -> HealthResponse:
    str_map: dict[str, str] = {}
    for key, val in obj.items():
        clean_key = _validate_identifier(
            key, "healthz_key", is_response=True, status_code=status_code
        )
        if not isinstance(val, str) or _has_control_chars(val) or len(val) > MAX_IDENTIFIER_CHARS:
            raise HarnessTransportError(
                f"Invalid response field {clean_key!r} in HealthResponse: expected safe string",
                status_code=status_code,
                retryable=False,
            )
        str_map[clean_key] = val

    if "status" not in str_map:
        raise HarnessTransportError(
            "Missing required field 'status' in HealthResponse",
            status_code=status_code,
            retryable=False,
        )
    status = _validate_identifier(
        str_map["status"], "status", is_response=True, status_code=status_code
    )
    role: str | None = None
    if "role" in str_map:
        role = _validate_identifier(
            str_map["role"], "role", is_response=True, status_code=status_code
        )

    return HealthResponse(
        status=status,
        role=role,
        details=MappingProxyType(str_map),
    )


def _parse_readiness_response(
    obj: Mapping[str, Any],
    *,
    status_code: int,
) -> ReadinessResponse:
    if "status" not in obj:
        raise HarnessTransportError(
            "Missing required field 'status' in ReadinessResponse",
            status_code=status_code,
            retryable=False,
        )
    status = _validate_identifier(
        obj["status"], "status", is_response=True, status_code=status_code
    )
    return ReadinessResponse(
        status=status,
        details=MappingProxyType(dict(obj)),
    )


def _has_no_store_directive(headers: http.client.HTTPMessage) -> bool:
    values = headers.get_all("Cache-Control")
    if not values:
        return False
    for header_val in values:
        for part in header_val.split(","):
            if part.strip().lower() == "no-store":
                return True
    return False


def _is_permitted_content_encoding(headers: http.client.HTTPMessage) -> bool:
    encodings = headers.get_all("Content-Encoding")
    if not encodings:
        return True
    for raw in encodings:
        for token in raw.split(","):
            cleaned = token.strip().lower()
            if cleaned and cleaned != "identity":
                return False
    return True


def _parse_declared_content_length(
    headers: http.client.HTTPMessage,
    *,
    status_code: int,
) -> int | None:
    values = headers.get_all("Content-Length")
    if not values:
        return None
    if len(values) > 1:
        raise HarnessTransportError(
            "Ambiguous duplicate Content-Length header in server response",
            status_code=status_code,
            retryable=False,
        )
    raw = values[0].strip()
    if not raw.isdigit():
        raise HarnessTransportError(
            "Malformed Content-Length header in server response",
            status_code=status_code,
            retryable=False,
        )
    return int(raw)


def _read_bounded_stream(
    response: http.client.HTTPResponse,
    *,
    max_bytes: int,
    status_code: int,
) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        to_read = min(_READ_CHUNK_BYTES, (max_bytes + 1) - total)
        chunk = response.read(to_read)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HarnessTransportError(
                f"Response body exceeds {max_bytes} byte limit",
                status_code=status_code,
                retryable=False,
            )
        chunks.append(chunk)
    return b"".join(chunks)


class HarnessClient:
    """Thread-safe, zero-dependency HTTPS / mutual-TLS client for AI Harness (Release 1).

    Security properties:
      - Requires ``https://`` (rejects plain ``http://``, embedded credentials,
        fragments, query parameters, and placeholder hosts).
      - Uses a hardened ``ssl.SSLContext`` enforcing TLS 1.2+,
        ``OP_NO_COMPRESSION``, server certificate & hostname verification, and
        optional paired mutual-TLS ``cert_file`` + ``key_file``.
      - Sends ``Accept-Encoding: identity`` and rejects compressed responses.
      - Never follows HTTP 3xx redirects (fails closed with
        :class:`HarnessTransportError`).
      - Never performs automatic retries (single attempt per call).
      - Enforces the 32 KiB outbound request byte cap before network send and
        streams inbound responses under ``max_response_bytes``.
      - Verifies ``Cache-Control: no-store`` on protected ``/v1/*`` 2xx
        responses when ``require_no_store=True``.
      - Rejects BOM, invalid UTF-8, duplicate JSON keys at any depth,
        ``NaN``/``Infinity``, and unknown response fields.
      - Scrubs Bearer tokens, compact JWTs, prompts, notes, and control
        characters from all raised errors.
    """

    def __init__(
        self,
        config: ClientConfig | str | None = None,
        *,
        base_url: str | None = None,
        token_provider: TokenProvider | None = None,
        ca_file: str | os.PathLike[str] | None = None,
        ca_pem: str | bytes | None = None,
        cert_file: str | os.PathLike[str] | None = None,
        key_file: str | os.PathLike[str] | None = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        require_no_store: bool = True,
        user_agent: str = "ai-harness-sdk-python/1.0.0",
    ) -> None:
        if isinstance(config, ClientConfig):
            if base_url is not None:
                raise HarnessConfigError(
                    "Provide either a ClientConfig instance or keyword parameters, not both"
                )
            cfg = config
        elif isinstance(config, str):
            if base_url is not None:
                raise HarnessConfigError(
                    "Ambiguous base_url provided both positionally and via keyword",
                    field="base_url",
                )
            cfg = ClientConfig(
                base_url=config,
                token_provider=token_provider,
                ca_file=ca_file,
                ca_pem=ca_pem,
                cert_file=cert_file,
                key_file=key_file,
                timeout_seconds=timeout_seconds,
                max_response_bytes=max_response_bytes,
                require_no_store=require_no_store,
                user_agent=user_agent,
            )
        elif config is None:
            if base_url is None:
                raise HarnessConfigError(
                    "ClientConfig or base_url is required",
                    field="base_url",
                )
            cfg = ClientConfig(
                base_url=base_url,
                token_provider=token_provider,
                ca_file=ca_file,
                ca_pem=ca_pem,
                cert_file=cert_file,
                key_file=key_file,
                timeout_seconds=timeout_seconds,
                max_response_bytes=max_response_bytes,
                require_no_store=require_no_store,
                user_agent=user_agent,
            )
        else:
            raise HarnessConfigError("config must be a ClientConfig instance")

        normalized_url = validate_https_base_url(cfg.base_url)

        if (
            isinstance(cfg.timeout_seconds, bool)
            or not isinstance(cfg.timeout_seconds, (int, float))
            or not math.isfinite(float(cfg.timeout_seconds))
            or float(cfg.timeout_seconds) <= 0.0
        ):
            raise HarnessConfigError(
                "timeout_seconds must be a finite positive number",
                field="timeout_seconds",
            )

        if (
            isinstance(cfg.max_response_bytes, bool)
            or not isinstance(cfg.max_response_bytes, int)
            or cfg.max_response_bytes <= 0
        ):
            raise HarnessConfigError(
                "max_response_bytes must be a positive integer",
                field="max_response_bytes",
            )

        if not isinstance(cfg.require_no_store, bool):
            raise HarnessConfigError(
                "require_no_store must be a boolean",
                field="require_no_store",
            )

        if cfg.token_provider is not None and not callable(cfg.token_provider):
            raise HarnessConfigError(
                "token_provider must be callable or None",
                field="token_provider",
            )

        if (
            not isinstance(cfg.user_agent, str)
            or not cfg.user_agent.strip()
            or len(cfg.user_agent) > MAX_IDENTIFIER_CHARS
            or _has_control_chars(cfg.user_agent)
        ):
            raise HarnessConfigError(
                "user_agent must be a non-empty string without control characters",
                field="user_agent",
            )

        parsed = urlsplit(normalized_url)
        assert parsed.hostname is not None
        self._base_url: str = normalized_url
        self._host: str = parsed.hostname
        self._port: int = parsed.port if parsed.port is not None else 443
        self._base_path: str = parsed.path.rstrip("/")
        self._token_provider: TokenProvider | None = cfg.token_provider
        self._timeout_seconds: float = float(cfg.timeout_seconds)
        self._max_response_bytes: int = cfg.max_response_bytes
        self._require_no_store: bool = cfg.require_no_store
        self._user_agent: str = cfg.user_agent
        self._ssl_context: ssl.SSLContext = _build_ssl_context(cfg)
        self._closed: bool = False

    @property
    def base_url(self) -> str:
        """Normalized ``https://`` base URL configured on this client."""
        return self._base_url

    @property
    def ssl_context(self) -> ssl.SSLContext:
        """Hardened ``ssl.SSLContext`` used for outbound HTTPS connections."""
        return self._ssl_context

    def close(self) -> None:
        """Mark the client as closed (idempotent)."""
        self._closed = True

    def __enter__(self) -> HarnessClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def infer(
        self,
        request: InferenceRequest | Mapping[str, Any],
    ) -> InferenceResponse:
        """Execute ``POST /v1/inference`` for governed ``knowledge.v1`` inference."""
        payload_dict, prompt_secret = _prepare_inference_request(request)
        body_bytes = dumps_bounded_json(payload_dict, max_bytes=MAX_REQUEST_BYTES)
        parsed, status_code = self._execute_json(
            method="POST",
            rel_path="/v1/inference",
            body=body_bytes,
            protected=True,
            expected_statuses=(200,),
            secrets=(prompt_secret,),
        )
        return _parse_inference_response(parsed, status_code=status_code)

    def propose_action(
        self,
        request: ActionProposalRequest | Mapping[str, Any],
    ) -> ActionProposalResponse:
        """Execute ``POST /v1/actions`` to propose a ``helpdesk.internal_note.v1`` write action.

        Returns an :class:`ActionProposalResponse` with ``created=True`` on
        HTTP 201 Created and ``created=False`` on HTTP 200 OK idempotent replay.
        """
        payload_dict, note_secret = _prepare_action_proposal_request(request)
        body_bytes = dumps_bounded_json(payload_dict, max_bytes=MAX_REQUEST_BYTES)
        parsed, status_code = self._execute_json(
            method="POST",
            rel_path="/v1/actions",
            body=body_bytes,
            protected=True,
            expected_statuses=(201, 200),
            secrets=(note_secret,),
        )
        return _parse_action_proposal_response(parsed, status_code=status_code)

    def inspect_action(self, action_id: str) -> ActionInspectionResponse:
        """Execute ``GET /v1/actions/{action_id}`` to inspect action state and binding metadata."""
        encoded_id = _validate_action_id_param(action_id)
        parsed, status_code = self._execute_json(
            method="GET",
            rel_path=f"/v1/actions/{encoded_id}",
            body=None,
            protected=True,
            expected_statuses=(200,),
            secrets=(),
        )
        return _parse_action_inspection_response(parsed, status_code=status_code)

    def review_action(
        self,
        action_id: str,
        request: ActionReviewRequest | Mapping[str, Any],
    ) -> ActionReviewResponse:
        """Execute ``POST /v1/actions/{action_id}/reviews`` for independent review."""
        encoded_id = _validate_action_id_param(action_id)
        payload_dict, review_secrets = _prepare_action_review_request(request)
        body_bytes = dumps_bounded_json(payload_dict, max_bytes=MAX_REQUEST_BYTES)
        parsed, status_code = self._execute_json(
            method="POST",
            rel_path=f"/v1/actions/{encoded_id}/reviews",
            body=body_bytes,
            protected=True,
            expected_statuses=(200,),
            secrets=review_secrets,
        )
        return _parse_action_review_response(parsed, status_code=status_code)

    def healthz(self) -> HealthResponse:
        """Execute ``GET /healthz`` liveness probe (independent of database readiness)."""
        parsed, status_code = self._execute_json(
            method="GET",
            rel_path="/healthz",
            body=None,
            protected=False,
            expected_statuses=(200,),
            secrets=(),
        )
        return _parse_health_response(parsed, status_code=status_code)

    def readyz(self) -> ReadinessResponse:
        """Execute ``GET /readyz`` readiness probe (verifies database connectivity)."""
        parsed, status_code = self._execute_json(
            method="GET",
            rel_path="/readyz",
            body=None,
            protected=False,
            expected_statuses=(200,),
            secrets=(),
        )
        return _parse_readiness_response(parsed, status_code=status_code)

    def _resolve_bearer_token(self) -> str:
        if self._token_provider is None:
            raise HarnessConfigError(
                "token_provider is required for protected /v1/ operations",
                field="token_provider",
            )
        try:
            raw_token = self._token_provider()
        except HarnessConfigError:
            raise
        except Exception:
            raise HarnessConfigError(
                "token_provider failed to supply an access token",
                field="token_provider",
            ) from None
        return _validate_bearer_token(raw_token)

    def _execute_json(
        self,
        *,
        method: str,
        rel_path: str,
        body: bytes | None,
        protected: bool,
        expected_statuses: tuple[int, ...],
        secrets: Sequence[str],
    ) -> tuple[dict[str, Any], int]:
        if self._closed:
            raise HarnessTransportError(
                "HarnessClient is closed",
                retryable=False,
            )
        if not rel_path.startswith("/") or rel_path.startswith("//"):
            raise HarnessValidationError(
                "Request path must begin with a single '/'",
                field="path",
            )

        tokens: tuple[str, ...] = ()
        headers: dict[str, str] = {
            "Accept": "application/json",
            "Accept-Encoding": "identity",
            "Connection": "close",
            "User-Agent": self._user_agent,
        }

        if protected:
            bearer_token = self._resolve_bearer_token()
            tokens = (bearer_token,)
            headers["Authorization"] = f"Bearer {bearer_token}"

        if body is not None:
            if len(body) > MAX_REQUEST_BYTES:
                raise HarnessValidationError(
                    f"Request body ({len(body)} bytes) exceeds {MAX_REQUEST_BYTES} byte limit"
                )
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body))

        request_target = f"{self._base_path}{rel_path}" if self._base_path else rel_path

        # Single attempt only — zero automatic retries.
        conn = http.client.HTTPSConnection(
            host=self._host,
            port=self._port,
            timeout=self._timeout_seconds,
            context=self._ssl_context,
        )
        try:
            try:
                conn.connect()
                tls_sock = conn.sock
                if not isinstance(tls_sock, ssl.SSLSocket):
                    raise HarnessTransportError(
                        "Plain HTTP socket rejected; TLS session missing",
                        retryable=False,
                    )
                negotiated_version = tls_sock.version()
                if negotiated_version not in _APPROVED_TLS_VERSIONS:
                    raise HarnessTransportError(
                        "Negotiated TLS protocol version is below TLS 1.2",
                        retryable=False,
                    )

                conn.request(method, request_target, body=body, headers=headers)
                response = conn.getresponse()
            except HarnessTransportError:
                raise
            except (TimeoutError, socket.timeout):
                raise HarnessTransportError(
                    "HTTPS request timed out",
                    retryable=True,
                    tokens=tokens,
                    secrets=secrets,
                ) from None
            except ssl.SSLError:
                raise HarnessTransportError(
                    "TLS handshake or certificate verification failed",
                    retryable=False,
                    tokens=tokens,
                    secrets=secrets,
                ) from None
            except (http.client.HTTPException, OSError):
                raise HarnessTransportError(
                    "HTTPS transport communication failed",
                    retryable=False,
                    tokens=tokens,
                    secrets=secrets,
                ) from None

            status_code = int(response.status)

            if 300 <= status_code < 400:
                raise HarnessTransportError(
                    f"HTTP redirect status {status_code} rejected",
                    status_code=status_code,
                    retryable=False,
                    tokens=tokens,
                    secrets=secrets,
                )

            if not _is_permitted_content_encoding(response.msg):
                raise HarnessTransportError(
                    "Compressed Content-Encoding rejected; expected identity",
                    status_code=status_code,
                    retryable=False,
                    tokens=tokens,
                    secrets=secrets,
                )

            if status_code < 200 or status_code >= 300:
                raise self._read_api_error(
                    response,
                    status_code=status_code,
                    tokens=tokens,
                    secrets=secrets,
                )

            if status_code not in expected_statuses:
                raise HarnessTransportError(
                    f"Unexpected 2xx HTTP status {status_code}",
                    status_code=status_code,
                    retryable=False,
                    tokens=tokens,
                    secrets=secrets,
                )

            if protected and self._require_no_store and not _has_no_store_directive(response.msg):
                raise HarnessTransportError(
                    "Protected /v1/ response missing required Cache-Control: no-store directive",
                    status_code=status_code,
                    retryable=False,
                    tokens=tokens,
                    secrets=secrets,
                )

            declared_length = _parse_declared_content_length(
                response.msg,
                status_code=status_code,
            )
            if declared_length is not None and declared_length > self._max_response_bytes:
                raise HarnessTransportError(
                    f"Response Content-Length ({declared_length} bytes) exceeds "
                    f"{self._max_response_bytes} byte limit",
                    status_code=status_code,
                    retryable=False,
                    tokens=tokens,
                    secrets=secrets,
                )

            try:
                raw_body = _read_bounded_stream(
                    response,
                    max_bytes=self._max_response_bytes,
                    status_code=status_code,
                )
            except HarnessTransportError:
                raise
            except (TimeoutError, socket.timeout):
                raise HarnessTransportError(
                    "HTTPS response read timed out",
                    status_code=status_code,
                    retryable=True,
                    tokens=tokens,
                    secrets=secrets,
                ) from None
            except (ssl.SSLError, http.client.HTTPException, OSError):
                raise HarnessTransportError(
                    "HTTPS response stream interrupted",
                    status_code=status_code,
                    retryable=False,
                    tokens=tokens,
                    secrets=secrets,
                ) from None

            try:
                parsed_obj = loads_strict_object(
                    raw_body,
                    max_bytes=self._max_response_bytes,
                )
            except HarnessValidationError as exc:
                raise HarnessTransportError(
                    f"Server response failed strict JSON validation: {exc.message}",
                    status_code=status_code,
                    retryable=False,
                    tokens=tokens,
                    secrets=secrets,
                ) from None

            return parsed_obj, status_code
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _read_api_error(
        self,
        response: http.client.HTTPResponse,
        *,
        status_code: int,
        tokens: Sequence[str],
        secrets: Sequence[str],
    ) -> HarnessAPIError:
        default_code = _DEFAULT_STATUS_ERROR_CODES.get(
            status_code,
            f"http_{status_code}",
        )
        try:
            default_detail: Any = http.HTTPStatus(status_code).phrase
        except ValueError:
            default_detail = f"HTTP {status_code}"

        error_cap = min(self._max_response_bytes, _MAX_ERROR_BODY_BYTES)
        try:
            raw_body = _read_bounded_stream(
                response,
                max_bytes=error_cap,
                status_code=status_code,
            )
        except Exception:
            return HarnessAPIError(
                status_code=status_code,
                error_code=default_code,
                detail=default_detail,
                tokens=tokens,
                secrets=secrets,
            )

        if not raw_body:
            return HarnessAPIError(
                status_code=status_code,
                error_code=default_code,
                detail=default_detail,
                tokens=tokens,
                secrets=secrets,
            )

        try:
            parsed = loads_strict_object(raw_body, max_bytes=error_cap)
        except HarnessValidationError:
            # Never reflect unparsed or non-JSON raw error payloads.
            return HarnessAPIError(
                status_code=status_code,
                error_code=default_code,
                detail=default_detail,
                tokens=tokens,
                secrets=secrets,
            )

        error_code = default_code
        for code_field in ("error", "code", "status"):
            candidate = parsed.get(code_field)
            if isinstance(candidate, str) and candidate.strip():
                error_code = candidate
                break

        if "detail" in parsed and parsed["detail"] is not None:
            detail: Any = parsed["detail"]
        elif isinstance(parsed.get("message"), str) and parsed["message"].strip():
            detail = parsed["message"]
        else:
            detail = default_detail

        return HarnessAPIError(
            status_code=status_code,
            error_code=error_code,
            detail=detail,
            tokens=tokens,
            secrets=secrets,
        )


__all__ = [
    "HarnessClient",
    "validate_https_base_url",
]
