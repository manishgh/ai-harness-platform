/**
 * TypeScript contract definitions matching `docs/openapi.json` (Release 1).
 */

export const KNOWLEDGE_ROUTE = "knowledge.v1" as const;
export type KnowledgeRoute = typeof KNOWLEDGE_ROUTE;

export const INTERNAL_NOTE_ACTION = "helpdesk.internal_note.v1" as const;
export type InternalNoteAction = typeof INTERNAL_NOTE_ACTION;

export const ACTION_STATUSES = [
  "pending",
  "rejected",
  "expired",
  "queued",
  "sending",
  "done",
  "blocked",
  "unknown",
  "manual",
  "resolved_not_applied",
] as const;

export type ActionStatus =
  | "pending"
  | "rejected"
  | "expired"
  | "queued"
  | "sending"
  | "done"
  | "blocked"
  | "unknown"
  | "manual"
  | "resolved_not_applied";

export type ReviewDecision = "approve" | "reject";

export type ManualResolutionOutcome = "confirmed_applied" | "confirmed_not_applied";

export interface InferenceRequest {
  readonly run_id: string;
  readonly route: typeof KNOWLEDGE_ROUTE;
  readonly prompt: string;
}

export interface InferenceResponse {
  readonly run_id: string;
  readonly route: typeof KNOWLEDGE_ROUTE;
  readonly output: string;
  readonly policy_version: string;
  readonly provider: string;
  readonly model: string;
  readonly region: string;
  readonly data_classification: string;
  readonly cached: boolean;
}

export interface ActionProposalRequest {
  readonly run_id: string;
  readonly idempotency_key: string;
  readonly action_type: typeof INTERNAL_NOTE_ACTION;
  readonly target_id: string;
  readonly ticket_revision: string;
  readonly note: string;
}

export interface ActionProposalResponse {
  readonly action_id: string;
  readonly idempotency_key: string;
  readonly status: ActionStatus;
  readonly action_type: string;
  readonly target_id: string;
  readonly ticket_revision: string;
  readonly actor: string;
  readonly policy_version: string;
  readonly effect_fingerprint: string;
  readonly expires_at: string;
  readonly created_at: string;
}

export type ActionProposalResult = ActionProposalResponse & {
  readonly created: boolean;
};

export interface ActionInspectionResponse {
  readonly action_id: string;
  readonly idempotency_key: string;
  readonly status: ActionStatus;
  readonly action_type: string;
  readonly target_id: string;
  readonly ticket_revision: string;
  readonly note: string;
  readonly actor: string;
  readonly reviewer: string | null;
  readonly policy_version: string;
  readonly effect_fingerprint: string;
  readonly receipt_id: string | null;
  readonly reason: string | null;
  readonly expires_at: string;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface ActionReviewRequest {
  readonly decision: ReviewDecision;
  readonly effect_fingerprint: string;
  readonly policy_version: string;
  readonly reason?: string | null | undefined;
}

export interface ActionReviewResponse {
  readonly action_id: string;
  readonly status: ActionStatus;
  readonly reviewer: string;
  readonly policy_version: string;
  readonly effect_fingerprint: string;
  readonly reviewed_at: string;
}

export interface ActionSummaryItem {
  readonly action_id: string;
  readonly idempotency_key: string;
  readonly status: ActionStatus;
  readonly action_type: string;
  readonly target_id: string;
  readonly ticket_revision: string;
  readonly actor: string;
  readonly reviewer: string | null;
  readonly policy_version: string;
  readonly effect_fingerprint: string;
  readonly receipt_id: string | null;
  readonly reason: string | null;
  readonly reconcile_attempts: number;
  readonly manual_resolver_1: string | null;
  readonly manual_resolver_2: string | null;
  readonly expires_at: string;
  readonly dispatch_expires_at: string | null;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface ActionListOptions {
  readonly status?: ActionStatus | undefined;
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
}

export interface ActionListResponse {
  readonly items: readonly ActionSummaryItem[];
  readonly next_cursor: string | null;
}

export interface ActionResolveRequest {
  readonly outcome: ManualResolutionOutcome;
  readonly effect_fingerprint: string;
  readonly receipt_id?: string | null | undefined;
  readonly resolution_note: string;
}

export interface ActionResolveResponse {
  readonly action_id: string;
  readonly status: ActionStatus;
  readonly manual_resolver_1: string;
  readonly manual_resolver_2: string | null;
  readonly receipt_id: string | null;
  readonly resolution_note: string | null;
  readonly awaiting_second_operator: boolean;
  readonly updated_at: string;
}

export interface AuditEventItem {
  readonly event_id: number;
  readonly event_uuid: string;
  readonly occurred_at: string;
  readonly tenant: string;
  readonly actor_role: string;
  readonly event_type: string;
  readonly run_id: string | null;
  readonly action_id: string | null;
  readonly subject: string | null;
  readonly policy_version: string | null;
  readonly effect_fingerprint: string | null;
  readonly outcome: string;
  readonly metadata: Readonly<Record<string, unknown>>;
}

export interface AuditEventListOptions {
  readonly since_event_id?: number | undefined;
  readonly limit?: number | undefined;
  readonly action_id?: string | undefined;
}

export interface AuditEventListResponse {
  readonly items: readonly AuditEventItem[];
  readonly next_since_event_id: number | null;
}

export interface HealthResponse {
  readonly status: string;
  readonly [key: string]: string;
}

export interface ReadinessResponse {
  readonly status: string;
  readonly [key: string]: unknown;
}

export type TokenProvider = () => string | Promise<string>;

export interface HarnessClientOptions {
  readonly baseUrl: string;
  readonly getToken: TokenProvider;
  readonly ca?: string | Buffer | undefined;
  readonly cert?: string | Buffer | undefined;
  readonly key?: string | Buffer | undefined;
  readonly timeoutMs?: number | undefined;
  readonly maxResponseBytes?: number | undefined;
  readonly requireNoStore?: boolean | undefined;
}
