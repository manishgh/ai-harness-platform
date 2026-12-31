package io.aiharness.sdk;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Strongly typed immutable request and response records for the AI Harness Platform (Release 1 &amp; 2).
 */
public final class HarnessModels {

    private HarnessModels() {
    }

    /**
     * Request payload for {@code POST /v1/inference}.
     */
    public record InferenceRequest(
            String runId,
            String route,
            String prompt) {

        public InferenceRequest(String runId, String prompt) {
            this(runId, HarnessConstants.KNOWLEDGE_ROUTE, prompt);
        }
    }

    /**
     * Response payload returned by {@code POST /v1/inference}.
     */
    public record InferenceResponse(
            String runId,
            String route,
            String output,
            String policyVersion,
            String provider,
            String model,
            String region,
            String dataClassification,
            boolean cached) {
    }

    /**
     * Request payload for {@code POST /v1/actions}.
     */
    public record ActionProposalRequest(
            String runId,
            String idempotencyKey,
            String actionType,
            String targetId,
            String ticketRevision,
            String note) {

        public ActionProposalRequest(
                String runId,
                String idempotencyKey,
                String targetId,
                String ticketRevision,
                String note) {
            this(runId, idempotencyKey, HarnessConstants.INTERNAL_NOTE_ACTION, targetId, ticketRevision, note);
        }
    }

    /**
     * Response payload returned by {@code POST /v1/actions}.
     * {@code created} is {@code true} on HTTP 201 Created and {@code false} on HTTP 200 OK idempotent replay.
     */
    public record ActionProposalResponse(
            String actionId,
            String idempotencyKey,
            ActionStatus status,
            String actionType,
            String targetId,
            String ticketRevision,
            String actor,
            String policyVersion,
            String effectFingerprint,
            String expiresAt,
            String createdAt,
            boolean created) {
    }

    /**
     * Response payload returned by {@code GET /v1/actions/{action_id}}.
     */
    public record ActionInspectionResponse(
            String actionId,
            String idempotencyKey,
            ActionStatus status,
            String actionType,
            String targetId,
            String ticketRevision,
            String note,
            String actor,
            String reviewer,
            String policyVersion,
            String effectFingerprint,
            String receiptId,
            String reason,
            String expiresAt,
            String createdAt,
            String updatedAt) {
    }

    /**
     * Request payload for {@code POST /v1/actions/{action_id}/reviews}.
     */
    public record ActionReviewRequest(
            ReviewDecision decision,
            String effectFingerprint,
            String policyVersion,
            String reason) {

        public ActionReviewRequest(
                ReviewDecision decision,
                String effectFingerprint,
                String policyVersion) {
            this(decision, effectFingerprint, policyVersion, null);
        }
    }

    /**
     * Response payload returned by {@code POST /v1/actions/{action_id}/reviews}.
     */
    public record ActionReviewResponse(
            String actionId,
            ActionStatus status,
            String reviewer,
            String policyVersion,
            String effectFingerprint,
            String reviewedAt) {
    }

    /**
     * Sanitized Reviewer Inbox entry returned by {@code GET /v1/actions} (never includes note text).
     */
    public record ActionSummaryItem(
            String actionId,
            String idempotencyKey,
            ActionStatus status,
            String actionType,
            String targetId,
            String ticketRevision,
            String actor,
            String reviewer,
            String policyVersion,
            String effectFingerprint,
            String receiptId,
            String reason,
            int reconcileAttempts,
            String manualResolver1,
            String manualResolver2,
            String expiresAt,
            String dispatchExpiresAt,
            String createdAt,
            String updatedAt) {
    }

    /**
     * Query options for {@code GET /v1/actions}.
     */
    public record ListActionsOptions(
            ActionStatus status,
            Integer limit,
            String cursor) {
    }

    /**
     * Paginated response payload returned by {@code GET /v1/actions}.
     */
    public record ActionListResponse(
            List<ActionSummaryItem> items,
            String nextCursor) {

        public ActionListResponse {
            items = items == null ? List.of() : List.copyOf(items);
        }
    }

    /**
     * Dual-control case resolution request for {@code POST /v1/actions/{action_id}/resolve}.
     */
    public record ActionResolveRequest(
            ManualResolutionOutcome outcome,
            String effectFingerprint,
            String receiptId,
            String resolutionNote) {

        public ActionResolveRequest(
                ManualResolutionOutcome outcome,
                String effectFingerprint,
                String resolutionNote) {
            this(outcome, effectFingerprint, null, resolutionNote);
        }
    }

    /**
     * Response payload returned by {@code POST /v1/actions/{action_id}/resolve}.
     */
    public record ActionResolveResponse(
            String actionId,
            ActionStatus status,
            String manualResolver1,
            String manualResolver2,
            String receiptId,
            String resolutionNote,
            boolean awaitingSecondOperator,
            String updatedAt) {
    }

    /**
     * Sanitized append-only audit event returned by {@code GET /v1/audit-events}.
     */
    public record AuditEventItem(
            long eventId,
            String eventUuid,
            String occurredAt,
            String tenant,
            String actorRole,
            String eventType,
            String runId,
            String actionId,
            String subject,
            String policyVersion,
            String effectFingerprint,
            String outcome,
            Map<String, Object> metadata) {

        public AuditEventItem {
            metadata = metadata == null
                    ? Map.of()
                    : Collections.unmodifiableMap(new LinkedHashMap<>(metadata));
        }
    }

    /**
     * Query options for {@code GET /v1/audit-events}.
     */
    public record ListAuditEventsOptions(
            Long sinceEventId,
            Integer limit,
            String actionId) {
    }

    /**
     * Paginated response payload returned by {@code GET /v1/audit-events}.
     */
    public record AuditEventListResponse(
            List<AuditEventItem> items,
            Long nextSinceEventId) {

        public AuditEventListResponse {
            items = items == null ? List.of() : List.copyOf(items);
        }
    }

    /**
     * Response payload returned by {@code GET /healthz}.
     */
    public record HealthResponse(
            String status,
            String role) {
    }

    /**
     * Response payload returned by {@code GET /readyz}.
     */
    public record ReadinessResponse(
            String status) {
    }
}
