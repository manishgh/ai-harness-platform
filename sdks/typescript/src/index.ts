/**
 * Public API surface for `@ai-harness/sdk` (Release 1).
 */

export {
  DEFAULT_TIMEOUT_MS,
  HarnessClient,
  validateHttpsBaseUrl,
} from "./client.ts";

export {
  HarnessAPIError,
  HarnessConfigError,
  HarnessError,
  HarnessTransportError,
  HarnessValidationError,
} from "./errors.ts";

export {
  DEFAULT_MAX_RESPONSE_BYTES,
  MAX_JSON_DEPTH,
  MAX_REQUEST_BYTES,
  parseStrictJsonObject,
  serializeBoundedJson,
} from "./strict_json.ts";

export {
  ACTION_STATUSES,
  INTERNAL_NOTE_ACTION,
  KNOWLEDGE_ROUTE,
  type ActionInspectionResponse,
  type ActionListOptions,
  type ActionListResponse,
  type ActionProposalRequest,
  type ActionProposalResponse,
  type ActionProposalResult,
  type ActionResolveRequest,
  type ActionResolveResponse,
  type ActionReviewRequest,
  type ActionReviewResponse,
  type ActionStatus,
  type ActionSummaryItem,
  type AuditEventItem,
  type AuditEventListOptions,
  type AuditEventListResponse,
  type HarnessClientOptions,
  type HealthResponse,
  type InferenceRequest,
  type InferenceResponse,
  type InternalNoteAction,
  type KnowledgeRoute,
  type ManualResolutionOutcome,
  type ReadinessResponse,
  type ReviewDecision,
  type TokenProvider,
} from "./types.ts";
