"""Strict Pydantic v2 schemas for API operations and external service contracts.

All models enforce ``extra="forbid"`` to reject unknown or ambiguous fields,
strict string/boolean types to prevent silent coercion, and NUL-byte / blank
string rejection.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr

KNOWLEDGE_ROUTE: Literal["knowledge.v1"] = "knowledge.v1"
INTERNAL_NOTE_ACTION: Literal["helpdesk.internal_note.v1"] = "helpdesk.internal_note.v1"

MAX_IDENTIFIER_CHARS: int = 256
MAX_PROMPT_CHARS: int = 32_768
MAX_NOTE_CHARS: int = 32_768
MAX_REASON_CHARS: int = 2_048
MAX_OUTPUT_CHARS: int = 262_144


def _validate_identifier(value: str) -> str:
    if not value.strip():
        raise ValueError("Identifier must not be blank")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("Identifier must not contain control characters")
    return value


def _validate_non_blank_text(value: str) -> str:
    if not value.strip():
        raise ValueError("Text field must not be blank")
    if "\x00" in value:
        raise ValueError("Text field must not contain NUL bytes")
    return value


def _validate_no_nul(value: str) -> str:
    if "\x00" in value:
        raise ValueError("String must not contain NUL bytes")
    return value


IdentifierStr = Annotated[
    StrictStr,
    Field(min_length=1, max_length=MAX_IDENTIFIER_CHARS),
    AfterValidator(_validate_identifier),
]

PromptStr = Annotated[
    StrictStr,
    Field(min_length=1, max_length=MAX_PROMPT_CHARS),
    AfterValidator(_validate_non_blank_text),
]

NoteStr = Annotated[
    StrictStr,
    Field(min_length=1, max_length=MAX_NOTE_CHARS),
    AfterValidator(_validate_non_blank_text),
]

OutputStr = Annotated[
    StrictStr,
    Field(min_length=1, max_length=MAX_OUTPUT_CHARS),
    AfterValidator(_validate_no_nul),
]

ReasonStr = Annotated[
    StrictStr,
    Field(min_length=1, max_length=MAX_REASON_CHARS),
    AfterValidator(_validate_non_blank_text),
]

SafeStr = Annotated[
    StrictStr,
    Field(max_length=MAX_IDENTIFIER_CHARS),
    AfterValidator(_validate_no_nul),
]


class ActionStatus(StrEnum):
    """Lifecycle states of a governed action proposal."""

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

    # Lowercase aliases for ergonomics
    pending = "pending"
    rejected = "rejected"
    expired = "expired"
    queued = "queued"
    sending = "sending"
    done = "done"
    blocked = "blocked"
    unknown = "unknown"
    manual = "manual"
    resolved_not_applied = "resolved_not_applied"


class StrictSchema(BaseModel):
    """Base model forbidding unknown fields and preserving exact string content."""

    model_config = ConfigDict(
        extra="forbid",
        strict=False,
        str_strip_whitespace=False,
        validate_default=True,
    )


# ---------------------------------------------------------------------------
# Public Harness API Request / Response Schemas (v1 wire-compatible + v2 additive)
# ---------------------------------------------------------------------------


class InferenceRequest(StrictSchema):
    run_id: IdentifierStr
    route: Literal["knowledge.v1"]
    prompt: PromptStr


class InferenceResponse(StrictSchema):
    run_id: IdentifierStr
    route: Literal["knowledge.v1"]
    output: OutputStr
    policy_version: IdentifierStr
    provider: IdentifierStr
    model: IdentifierStr
    region: IdentifierStr
    data_classification: IdentifierStr
    cached: StrictBool


class ActionProposalRequest(StrictSchema):
    run_id: IdentifierStr
    idempotency_key: IdentifierStr
    action_type: Literal["helpdesk.internal_note.v1"]
    target_id: IdentifierStr
    ticket_revision: IdentifierStr
    note: NoteStr


class ActionProposalResponse(StrictSchema):
    action_id: IdentifierStr
    idempotency_key: IdentifierStr
    status: ActionStatus
    action_type: IdentifierStr
    target_id: IdentifierStr
    ticket_revision: IdentifierStr
    actor: IdentifierStr
    policy_version: IdentifierStr
    effect_fingerprint: IdentifierStr
    expires_at: IdentifierStr
    created_at: IdentifierStr


class ActionInspectionResponse(StrictSchema):
    action_id: IdentifierStr
    idempotency_key: IdentifierStr
    status: ActionStatus
    action_type: IdentifierStr
    target_id: IdentifierStr
    ticket_revision: IdentifierStr
    note: NoteStr
    actor: IdentifierStr
    reviewer: IdentifierStr | None = None
    policy_version: IdentifierStr
    effect_fingerprint: IdentifierStr
    receipt_id: IdentifierStr | None = None
    reason: ReasonStr | None = None
    expires_at: IdentifierStr
    created_at: IdentifierStr
    updated_at: IdentifierStr


class ActionReviewRequest(StrictSchema):
    decision: Literal["approve", "reject"]
    effect_fingerprint: IdentifierStr
    policy_version: IdentifierStr
    reason: ReasonStr | None = None


class ActionReviewResponse(StrictSchema):
    action_id: IdentifierStr
    status: ActionStatus
    reviewer: IdentifierStr
    policy_version: IdentifierStr
    effect_fingerprint: IdentifierStr
    reviewed_at: IdentifierStr


class ActionSummaryItem(StrictSchema):
    """Sanitized inbox listing item — NEVER includes decrypted internal note text."""

    action_id: IdentifierStr
    idempotency_key: IdentifierStr
    status: ActionStatus
    action_type: IdentifierStr
    target_id: IdentifierStr
    ticket_revision: IdentifierStr
    actor: IdentifierStr
    reviewer: IdentifierStr | None = None
    policy_version: IdentifierStr
    effect_fingerprint: IdentifierStr
    receipt_id: IdentifierStr | None = None
    reason: ReasonStr | None = None
    reconcile_attempts: StrictInt = 0
    manual_resolver_1: IdentifierStr | None = None
    manual_resolver_2: IdentifierStr | None = None
    expires_at: IdentifierStr
    dispatch_expires_at: IdentifierStr | None = None
    created_at: IdentifierStr
    updated_at: IdentifierStr


class ActionListResponse(StrictSchema):
    items: list[ActionSummaryItem]
    next_cursor: IdentifierStr | None = None


class ActionResolveRequest(StrictSchema):
    """Dual-control case resolution request for actions in ``manual`` status."""

    outcome: Literal["confirmed_applied", "confirmed_not_applied"]
    effect_fingerprint: IdentifierStr
    receipt_id: IdentifierStr | None = None
    resolution_note: ReasonStr


class ActionResolveResponse(StrictSchema):
    action_id: IdentifierStr
    status: ActionStatus
    manual_resolver_1: IdentifierStr
    manual_resolver_2: IdentifierStr | None = None
    receipt_id: IdentifierStr | None = None
    resolution_note: ReasonStr | None = None
    awaiting_second_operator: StrictBool
    updated_at: IdentifierStr


class AuditEventItem(StrictSchema):
    event_id: StrictInt
    event_uuid: IdentifierStr
    occurred_at: IdentifierStr
    tenant: IdentifierStr
    actor_role: IdentifierStr
    event_type: IdentifierStr
    run_id: IdentifierStr | None = None
    action_id: IdentifierStr | None = None
    subject: IdentifierStr | None = None
    policy_version: IdentifierStr | None = None
    effect_fingerprint: IdentifierStr | None = None
    outcome: IdentifierStr
    metadata: dict[str, Any] = Field(default_factory=dict)


class AuditEventListResponse(StrictSchema):
    items: list[AuditEventItem]
    next_since_event_id: StrictInt | None = None


# ---------------------------------------------------------------------------
# External Customer Service Contract Schemas
# ---------------------------------------------------------------------------


class CacheScope(StrictSchema):
    entitlements: list[SafeStr]
    model_revision: SafeStr
    data_revisions: dict[SafeStr, SafeStr]


class PolicyAuthorizeResponse(StrictSchema):
    allowed: StrictBool
    policy_version: IdentifierStr
    policy_generation: SafeStr
    provider: IdentifierStr | None = None
    model: IdentifierStr | None = None
    region: IdentifierStr | None = None
    data_classification: IdentifierStr | None = None
    cache_scope: CacheScope | None = None
    reason: ReasonStr | None = None


class InferenceGenerateResponse(StrictSchema):
    output: OutputStr
    provider: IdentifierStr
    model: IdentifierStr
    region: IdentifierStr


class PolicyReleaseResponse(StrictSchema):
    allowed: StrictBool
    policy_version: IdentifierStr
    reason: ReasonStr | None = None


class ConnectorExecuteResponse(StrictSchema):
    status: Literal["committed", "denied"]
    action_id: IdentifierStr | None = None
    idempotency_key: IdentifierStr | None = None
    effect_fingerprint: IdentifierStr | None = None
    receipt_id: IdentifierStr | None = None
    reason: ReasonStr | None = None


class ConnectorStatusResponse(StrictSchema):
    status: Literal["committed", "not_found", "pending", "denied"]
    action_id: IdentifierStr | None = None
    idempotency_key: IdentifierStr | None = None
    effect_fingerprint: IdentifierStr | None = None
    receipt_id: IdentifierStr | None = None
    reason: ReasonStr | None = None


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
    "CacheScope",
    "ConnectorExecuteResponse",
    "ConnectorStatusResponse",
    "INTERNAL_NOTE_ACTION",
    "InferenceGenerateResponse",
    "InferenceRequest",
    "InferenceResponse",
    "KNOWLEDGE_ROUTE",
    "PolicyAuthorizeResponse",
    "PolicyReleaseResponse",
    "StrictSchema",
]
