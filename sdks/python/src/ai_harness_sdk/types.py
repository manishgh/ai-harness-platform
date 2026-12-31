"""Typed contract definitions matching ``docs/openapi.json`` (Release 1).

All request, response, and configuration models are immutable frozen
dataclasses using zero external runtime dependencies. Raw prompts, notes,
reasons, and inline PEM material are suppressed from ``repr()`` output to
prevent accidental leakage into application logs or tracebacks.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
import os
from types import MappingProxyType
from typing import Any, Final, Literal, TypeAlias

KNOWLEDGE_ROUTE: Final[Literal["knowledge.v1"]] = "knowledge.v1"
INTERNAL_NOTE_ACTION: Final[Literal["helpdesk.internal_note.v1"]] = (
    "helpdesk.internal_note.v1"
)

MAX_REQUEST_BYTES: Final[int] = 32 * 1024  # 32 KiB
DEFAULT_MAX_RESPONSE_BYTES: Final[int] = 128 * 1024  # 128 KiB
DEFAULT_TIMEOUT_SECONDS: Final[float] = 10.0

MAX_IDENTIFIER_CHARS: Final[int] = 256
MAX_PROMPT_CHARS: Final[int] = 32_768
MAX_NOTE_CHARS: Final[int] = 32_768
MAX_REASON_CHARS: Final[int] = 2_048
MAX_OUTPUT_CHARS: Final[int] = 262_144

TokenProvider: TypeAlias = Callable[[], str]

_MISSING: Final[Any] = object()
_EMPTY_STR_MAP: Final[Mapping[str, str]] = MappingProxyType({})
_EMPTY_ANY_MAP: Final[Mapping[str, Any]] = MappingProxyType({})


class ActionStatus(StrEnum):
    """Lifecycle states of a governed write action proposal."""

    PENDING = "pending"
    REJECTED = "rejected"
    EXPIRED = "expired"
    QUEUED = "queued"
    SENDING = "sending"
    DONE = "done"
    BLOCKED = "blocked"
    UNKNOWN = "unknown"
    MANUAL = "manual"
    RESOLVED_NOT_APPLIED = "resolved_not_applied"


class ReviewDecision(StrEnum):
    """Independent reviewer decision values for ``POST /v1/actions/{action_id}/reviews``."""

    APPROVE = "approve"
    REJECT = "reject"


class ManualResolutionOutcome(StrEnum):
    """Dual-control resolution outcomes for ``POST /v1/actions/{action_id}/resolve``."""

    CONFIRMED_APPLIED = "confirmed_applied"
    CONFIRMED_NOT_APPLIED = "confirmed_not_applied"


@dataclass(frozen=True, slots=True, init=False)
class InferenceRequest:
    """Request payload for ``POST /v1/inference`` (``knowledge.v1``)."""

    run_id: str
    route: str
    prompt: str = field(repr=False)

    def __init__(
        self,
        run_id: str,
        route: str = KNOWLEDGE_ROUTE,
        prompt: str = _MISSING,
    ) -> None:
        if prompt is _MISSING:
            raise TypeError(
                "InferenceRequest.__init__() missing 1 required argument: 'prompt'"
            )
        object.__setattr__(self, "run_id", run_id)
        object.__setattr__(self, "route", route)
        object.__setattr__(self, "prompt", prompt)

    def to_dict(self) -> dict[str, Any]:
        """Convert to a wire-ready JSON dictionary."""
        return {
            "run_id": self.run_id,
            "route": self.route,
            "prompt": self.prompt,
        }


@dataclass(frozen=True, slots=True)
class InferenceResponse:
    """Response payload returned by ``POST /v1/inference``."""

    run_id: str
    route: str
    output: str = field(repr=False)
    policy_version: str
    provider: str
    model: str
    region: str
    data_classification: str
    cached: bool

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-compatible dictionary matching OpenAPI schema."""
        return {
            "run_id": self.run_id,
            "route": self.route,
            "output": self.output,
            "policy_version": self.policy_version,
            "provider": self.provider,
            "model": self.model,
            "region": self.region,
            "data_classification": self.data_classification,
            "cached": self.cached,
        }


@dataclass(frozen=True, slots=True, init=False)
class ActionProposalRequest:
    """Request payload for ``POST /v1/actions`` (``helpdesk.internal_note.v1``)."""

    run_id: str
    idempotency_key: str
    action_type: str
    target_id: str
    ticket_revision: str
    note: str = field(repr=False)

    def __init__(
        self,
        run_id: str,
        idempotency_key: str,
        action_type: str = INTERNAL_NOTE_ACTION,
        target_id: str = _MISSING,
        ticket_revision: str = _MISSING,
        note: str = _MISSING,
    ) -> None:
        missing: list[str] = []
        if target_id is _MISSING:
            missing.append("'target_id'")
        if ticket_revision is _MISSING:
            missing.append("'ticket_revision'")
        if note is _MISSING:
            missing.append("'note'")
        if missing:
            joined = ", ".join(missing)
            raise TypeError(
                f"ActionProposalRequest.__init__() missing required argument(s): {joined}"
            )
        object.__setattr__(self, "run_id", run_id)
        object.__setattr__(self, "idempotency_key", idempotency_key)
        object.__setattr__(self, "action_type", action_type)
        object.__setattr__(self, "target_id", target_id)
        object.__setattr__(self, "ticket_revision", ticket_revision)
        object.__setattr__(self, "note", note)

    def to_dict(self) -> dict[str, Any]:
        """Convert to a wire-ready JSON dictionary."""
        return {
            "run_id": self.run_id,
            "idempotency_key": self.idempotency_key,
            "action_type": self.action_type,
            "target_id": self.target_id,
            "ticket_revision": self.ticket_revision,
            "note": self.note,
        }


@dataclass(frozen=True, slots=True)
class ActionProposalResponse:
    """Response payload returned by ``POST /v1/actions``.

    ``created`` is ``True`` on HTTP 201 Created and ``False`` on HTTP 200 OK
    idempotent replay.
    """

    action_id: str
    idempotency_key: str
    status: ActionStatus
    action_type: str
    target_id: str
    ticket_revision: str
    actor: str
    policy_version: str
    effect_fingerprint: str
    expires_at: str
    created_at: str
    created: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-compatible dictionary matching OpenAPI schema."""
        return {
            "action_id": self.action_id,
            "idempotency_key": self.idempotency_key,
            "status": str(self.status),
            "action_type": self.action_type,
            "target_id": self.target_id,
            "ticket_revision": self.ticket_revision,
            "actor": self.actor,
            "policy_version": self.policy_version,
            "effect_fingerprint": self.effect_fingerprint,
            "expires_at": self.expires_at,
            "created_at": self.created_at,
        }


@dataclass(frozen=True, slots=True)
class ActionInspectionResponse:
    """Response payload returned by ``GET /v1/actions/{action_id}``."""

    action_id: str
    idempotency_key: str
    status: ActionStatus
    action_type: str
    target_id: str
    ticket_revision: str
    note: str = field(repr=False)
    actor: str
    policy_version: str
    effect_fingerprint: str
    expires_at: str
    created_at: str
    updated_at: str
    reviewer: str | None = None
    receipt_id: str | None = None
    reason: str | None = field(default=None, repr=False)

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-compatible dictionary matching OpenAPI schema."""
        return {
            "action_id": self.action_id,
            "idempotency_key": self.idempotency_key,
            "status": str(self.status),
            "action_type": self.action_type,
            "target_id": self.target_id,
            "ticket_revision": self.ticket_revision,
            "note": self.note,
            "actor": self.actor,
            "reviewer": self.reviewer,
            "policy_version": self.policy_version,
            "effect_fingerprint": self.effect_fingerprint,
            "receipt_id": self.receipt_id,
            "reason": self.reason,
            "expires_at": self.expires_at,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True, slots=True)
class ActionReviewRequest:
    """Request payload for ``POST /v1/actions/{action_id}/reviews``."""

    decision: ReviewDecision | Literal["approve", "reject"]
    effect_fingerprint: str
    policy_version: str
    reason: str | None = field(default=None, repr=False)

    def to_dict(self) -> dict[str, Any]:
        """Convert to a wire-ready JSON dictionary."""
        payload: dict[str, Any] = {
            "decision": (
                self.decision.value
                if isinstance(self.decision, ReviewDecision)
                else self.decision
            ),
            "effect_fingerprint": self.effect_fingerprint,
            "policy_version": self.policy_version,
        }
        if self.reason is not None:
            payload["reason"] = self.reason
        return payload


@dataclass(frozen=True, slots=True)
class ActionReviewResponse:
    """Response payload returned by ``POST /v1/actions/{action_id}/reviews``."""

    action_id: str
    status: ActionStatus
    reviewer: str
    policy_version: str
    effect_fingerprint: str
    reviewed_at: str

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-compatible dictionary matching OpenAPI schema."""
        return {
            "action_id": self.action_id,
            "status": str(self.status),
            "reviewer": self.reviewer,
            "policy_version": self.policy_version,
            "effect_fingerprint": self.effect_fingerprint,
            "reviewed_at": self.reviewed_at,
        }


@dataclass(frozen=True, slots=True)
class ActionSummaryItem:
    """Sanitized inbox item returned by ``GET /v1/actions`` (never includes note text)."""

    action_id: str
    idempotency_key: str
    status: ActionStatus
    action_type: str
    target_id: str
    ticket_revision: str
    actor: str
    policy_version: str
    effect_fingerprint: str
    expires_at: str
    created_at: str
    updated_at: str
    reviewer: str | None = None
    receipt_id: str | None = None
    reason: str | None = field(default=None, repr=False)
    reconcile_attempts: int = 0
    manual_resolver_1: str | None = None
    manual_resolver_2: str | None = None
    dispatch_expires_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-compatible dictionary matching OpenAPI schema."""
        return {
            "action_id": self.action_id,
            "idempotency_key": self.idempotency_key,
            "status": str(self.status),
            "action_type": self.action_type,
            "target_id": self.target_id,
            "ticket_revision": self.ticket_revision,
            "actor": self.actor,
            "reviewer": self.reviewer,
            "policy_version": self.policy_version,
            "effect_fingerprint": self.effect_fingerprint,
            "receipt_id": self.receipt_id,
            "reason": self.reason,
            "reconcile_attempts": self.reconcile_attempts,
            "manual_resolver_1": self.manual_resolver_1,
            "manual_resolver_2": self.manual_resolver_2,
            "expires_at": self.expires_at,
            "dispatch_expires_at": self.dispatch_expires_at,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True, slots=True)
class ActionListResponse:
    """Paginated response returned by ``GET /v1/actions``."""

    items: tuple[ActionSummaryItem, ...]
    next_cursor: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "items": [item.to_dict() for item in self.items],
            "next_cursor": self.next_cursor,
        }


@dataclass(frozen=True, slots=True)
class ActionResolveRequest:
    """Dual-control case resolution request for ``POST /v1/actions/{action_id}/resolve``."""

    outcome: ManualResolutionOutcome | Literal["confirmed_applied", "confirmed_not_applied"]
    effect_fingerprint: str
    resolution_note: str = field(repr=False)
    receipt_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "outcome": (
                self.outcome.value
                if isinstance(self.outcome, ManualResolutionOutcome)
                else self.outcome
            ),
            "effect_fingerprint": self.effect_fingerprint,
            "resolution_note": self.resolution_note,
        }
        if self.receipt_id is not None:
            payload["receipt_id"] = self.receipt_id
        return payload


@dataclass(frozen=True, slots=True)
class ActionResolveResponse:
    """Response payload returned by ``POST /v1/actions/{action_id}/resolve``."""

    action_id: str
    status: ActionStatus
    manual_resolver_1: str
    awaiting_second_operator: bool
    updated_at: str
    manual_resolver_2: str | None = None
    receipt_id: str | None = None
    resolution_note: str | None = field(default=None, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "status": str(self.status),
            "manual_resolver_1": self.manual_resolver_1,
            "manual_resolver_2": self.manual_resolver_2,
            "receipt_id": self.receipt_id,
            "resolution_note": self.resolution_note,
            "awaiting_second_operator": self.awaiting_second_operator,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True, slots=True)
class AuditEventItem:
    """Sanitized append-only audit event returned by ``GET /v1/audit-events``."""

    event_id: int
    event_uuid: str
    occurred_at: str
    tenant: str
    actor_role: str
    event_type: str
    outcome: str
    run_id: str | None = None
    action_id: str | None = None
    subject: str | None = None
    policy_version: str | None = None
    effect_fingerprint: str | None = None
    metadata: Mapping[str, Any] = _EMPTY_ANY_MAP

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_uuid": self.event_uuid,
            "occurred_at": self.occurred_at,
            "tenant": self.tenant,
            "actor_role": self.actor_role,
            "event_type": self.event_type,
            "run_id": self.run_id,
            "action_id": self.action_id,
            "subject": self.subject,
            "policy_version": self.policy_version,
            "effect_fingerprint": self.effect_fingerprint,
            "outcome": self.outcome,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True, slots=True)
class AuditEventListResponse:
    """Paginated response returned by ``GET /v1/audit-events``."""

    items: tuple[AuditEventItem, ...]
    next_since_event_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "items": [item.to_dict() for item in self.items],
            "next_since_event_id": self.next_since_event_id,
        }


@dataclass(frozen=True, slots=True)
class HealthResponse:
    """Response payload returned by ``GET /healthz``."""

    status: str
    role: str | None = None
    details: Mapping[str, str] = _EMPTY_STR_MAP

    def to_dict(self) -> dict[str, str]:
        """Return a detached dictionary of liveness attributes."""
        if self.details:
            return dict(self.details)
        out: dict[str, str] = {"status": self.status}
        if self.role is not None:
            out["role"] = self.role
        return out


@dataclass(frozen=True, slots=True)
class ReadinessResponse:
    """Response payload returned by ``GET /readyz``."""

    status: str
    details: Mapping[str, Any] = _EMPTY_ANY_MAP

    def to_dict(self) -> dict[str, Any]:
        """Return a detached dictionary of readiness attributes."""
        if self.details:
            return dict(self.details)
        return {"status": self.status}


@dataclass(frozen=True, slots=True)
class ClientConfig:
    """Immutable configuration for :class:`ai_harness_sdk.HarnessClient`.

    Attributes:
        base_url: ``https://`` origin of the AI Harness API. Plain ``http://``,
            embedded credentials, query parameters, fragments, and placeholder
            hosts are rejected.
        token_provider: Callable returning a fresh RFC 8725 RS256 Bearer JWT
            (<= 5 minute lifetime) for protected ``/v1/*`` calls.
        ca_file: Optional path to a PEM CA bundle used to verify the server TLS
            certificate.
        ca_pem: Optional inline PEM CA certificate bundle (``str`` or UTF-8
            PEM ``bytes``).
        cert_file: Optional path to a PEM client certificate for mutual TLS.
            Must be paired with ``key_file``.
        key_file: Optional path to a PEM client private key for mutual TLS.
            Must be paired with ``cert_file``.
        timeout_seconds: Socket connect, TLS handshake, and read timeout in
            seconds (defaults to ``10.0``).
        max_response_bytes: Maximum UTF-8 byte length read from API responses
            (defaults to ``131072`` / 128 KiB).
        require_no_store: Enforces that ``/v1/*`` 2xx responses include
            ``Cache-Control: no-store`` (defaults to ``True``).
        user_agent: ``User-Agent`` header sent with requests.
    """

    base_url: str
    token_provider: TokenProvider | None = field(default=None, repr=False)
    ca_file: str | os.PathLike[str] | None = None
    ca_pem: str | bytes | None = field(default=None, repr=False)
    cert_file: str | os.PathLike[str] | None = None
    key_file: str | os.PathLike[str] | None = field(default=None, repr=False)
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    require_no_store: bool = True
    user_agent: str = "ai-harness-sdk-python/1.0.0"


__all__ = [
    "ActionInspectionResponse",
    "ActionListResponse",
    "ActionProposalRequest",
    "ActionProposalResponse",
    "ActionResolveRequest",
    "ActionResolveResponse",
    "ActionReviewRequest",
    "ActionReviewResponse",
    "ActionStatus",
    "ActionSummaryItem",
    "AuditEventItem",
    "AuditEventListResponse",
    "ClientConfig",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_TIMEOUT_SECONDS",
    "HealthResponse",
    "INTERNAL_NOTE_ACTION",
    "InferenceRequest",
    "InferenceResponse",
    "KNOWLEDGE_ROUTE",
    "MAX_IDENTIFIER_CHARS",
    "MAX_NOTE_CHARS",
    "MAX_OUTPUT_CHARS",
    "MAX_PROMPT_CHARS",
    "MAX_REASON_CHARS",
    "MAX_REQUEST_BYTES",
    "ManualResolutionOutcome",
    "ReadinessResponse",
    "ReviewDecision",
    "TokenProvider",
]
