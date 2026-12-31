package io.aiharness.sdk;

/**
 * Strongly typed immutable request and response records for the AI Harness Platform (Release 1).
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
