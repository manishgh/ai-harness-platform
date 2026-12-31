using System.Diagnostics.CodeAnalysis;

namespace AiHarness.Sdk;

/// <summary>
/// Governed Release 1 protocol constants and payload bounds matching <c>docs/openapi.json</c>.
/// </summary>
public static class HarnessConstants
{
    public const string KnowledgeRoute = "knowledge.v1";
    public const string InternalNoteAction = "helpdesk.internal_note.v1";

    public const int MaxRequestBytes = 32 * 1024;
    public const int DefaultMaxResponseBytes = 128 * 1024;

    public const int MaxIdentifierChars = 256;
    public const int MaxPromptChars = 32768;
    public const int MaxNoteChars = 32768;
    public const int MaxReasonChars = 2048;
    public const int MaxOutputChars = 262144;

    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan DefaultConnectTimeout = TimeSpan.FromSeconds(3);
}

/// <summary>
/// Lifecycle states of a governed Release 1 write action proposal.
/// </summary>
public static class ActionStatus
{
    public const string Pending = "pending";
    public const string Rejected = "rejected";
    public const string Expired = "expired";
    public const string Queued = "queued";
    public const string Sending = "sending";
    public const string Done = "done";
    public const string Blocked = "blocked";
    public const string Unknown = "unknown";
    public const string Manual = "manual";
    public const string ResolvedNotApplied = "resolved_not_applied";

    public static IReadOnlyList<string> All { get; } =
    [
        Pending,
        Rejected,
        Expired,
        Queued,
        Sending,
        Done,
        Blocked,
        Unknown,
        Manual,
        ResolvedNotApplied,
    ];

    public static bool IsValid([NotNullWhen(true)] string? status) =>
        status is Pending
            or Rejected
            or Expired
            or Queued
            or Sending
            or Done
            or Blocked
            or Unknown
            or Manual
            or ResolvedNotApplied;
}

/// <summary>
/// Approved reviewer decisions for <c>POST /v1/actions/{action_id}/reviews</c>.
/// </summary>
public static class ReviewDecision
{
    public const string Approve = "approve";
    public const string Reject = "reject";

    public static IReadOnlyList<string> All { get; } = [Approve, Reject];

    public static bool IsValid([NotNullWhen(true)] string? decision) =>
        decision is Approve or Reject;
}

/// <summary>
/// Dual-control outcomes for <c>POST /v1/actions/{action_id}/resolve</c>.
/// </summary>
public static class ManualResolutionOutcome
{
    public const string ConfirmedApplied = "confirmed_applied";
    public const string ConfirmedNotApplied = "confirmed_not_applied";

    public static IReadOnlyList<string> All { get; } = [ConfirmedApplied, ConfirmedNotApplied];

    public static bool IsValid([NotNullWhen(true)] string? outcome) =>
        outcome is ConfirmedApplied or ConfirmedNotApplied;
}

/// <summary>
/// Request payload for <c>POST /v1/inference</c>.
/// </summary>
public sealed record InferenceRequest(
    string RunId,
    string Route,
    string Prompt)
{
    public InferenceRequest(string runId, string prompt)
        : this(runId, HarnessConstants.KnowledgeRoute, prompt)
    {
    }
}

/// <summary>
/// Response payload returned by <c>POST /v1/inference</c>.
/// </summary>
public sealed record InferenceResponse(
    string RunId,
    string Route,
    string Output,
    string PolicyVersion,
    string Provider,
    string Model,
    string Region,
    string DataClassification,
    bool Cached);

/// <summary>
/// Request payload for <c>POST /v1/actions</c>.
/// </summary>
public sealed record ActionProposalRequest(
    string RunId,
    string IdempotencyKey,
    string ActionType,
    string TargetId,
    string TicketRevision,
    string Note)
{
    public ActionProposalRequest(
        string runId,
        string idempotencyKey,
        string targetId,
        string ticketRevision,
        string note)
        : this(runId, idempotencyKey, HarnessConstants.InternalNoteAction, targetId, ticketRevision, note)
    {
    }
}

/// <summary>
/// Response payload returned by <c>POST /v1/actions</c>.
/// <see cref="Created"/> is <see langword="true"/> on HTTP 201 Created and
/// <see langword="false"/> on HTTP 200 OK idempotent replay.
/// </summary>
public sealed record ActionProposalResponse(
    string ActionId,
    string IdempotencyKey,
    string Status,
    string ActionType,
    string TargetId,
    string TicketRevision,
    string Actor,
    string PolicyVersion,
    string EffectFingerprint,
    string ExpiresAt,
    string CreatedAt,
    bool Created);

/// <summary>
/// Response payload returned by <c>GET /v1/actions/{action_id}</c>.
/// </summary>
public sealed record ActionInspectionResponse(
    string ActionId,
    string IdempotencyKey,
    string Status,
    string ActionType,
    string TargetId,
    string TicketRevision,
    string Note,
    string Actor,
    string? Reviewer,
    string PolicyVersion,
    string EffectFingerprint,
    string? ReceiptId,
    string? Reason,
    string ExpiresAt,
    string CreatedAt,
    string UpdatedAt);

/// <summary>
/// Request payload for <c>POST /v1/actions/{action_id}/reviews</c>.
/// </summary>
public sealed record ActionReviewRequest(
    string Decision,
    string EffectFingerprint,
    string PolicyVersion,
    string? Reason = null);

/// <summary>
/// Response payload returned by <c>POST /v1/actions/{action_id}/reviews</c>.
/// </summary>
public sealed record ActionReviewResponse(
    string ActionId,
    string Status,
    string Reviewer,
    string PolicyVersion,
    string EffectFingerprint,
    string ReviewedAt);

/// <summary>
/// Sanitized Reviewer Inbox entry returned by <c>GET /v1/actions</c> (never includes note text).
/// </summary>
public sealed record ActionSummaryItem(
    string ActionId,
    string IdempotencyKey,
    string Status,
    string ActionType,
    string TargetId,
    string TicketRevision,
    string Actor,
    string? Reviewer,
    string PolicyVersion,
    string EffectFingerprint,
    string? ReceiptId,
    string? Reason,
    int ReconcileAttempts,
    string? ManualResolver1,
    string? ManualResolver2,
    string ExpiresAt,
    string? DispatchExpiresAt,
    string CreatedAt,
    string UpdatedAt);

/// <summary>
/// Query options for <c>GET /v1/actions</c>.
/// </summary>
public sealed record ListActionsOptions(
    string? Status = null,
    int? Limit = null,
    string? Cursor = null);

/// <summary>
/// Paginated response payload returned by <c>GET /v1/actions</c>.
/// </summary>
public sealed record ActionListResponse(
    IReadOnlyList<ActionSummaryItem> Items,
    string? NextCursor);

/// <summary>
/// Dual-control case resolution request for <c>POST /v1/actions/{action_id}/resolve</c>.
/// </summary>
public sealed record ActionResolveRequest(
    string Outcome,
    string EffectFingerprint,
    string ResolutionNote,
    string? ReceiptId = null);

/// <summary>
/// Response payload returned by <c>POST /v1/actions/{action_id}/resolve</c>.
/// </summary>
public sealed record ActionResolveResponse(
    string ActionId,
    string Status,
    string ManualResolver1,
    string? ManualResolver2,
    string? ReceiptId,
    string? ResolutionNote,
    bool AwaitingSecondOperator,
    string UpdatedAt);

/// <summary>
/// Sanitized append-only audit event returned by <c>GET /v1/audit-events</c>.
/// </summary>
public sealed record AuditEventItem(
    long EventId,
    string EventUuid,
    string OccurredAt,
    string Tenant,
    string ActorRole,
    string EventType,
    string? RunId,
    string? ActionId,
    string? Subject,
    string? PolicyVersion,
    string? EffectFingerprint,
    string Outcome,
    IReadOnlyDictionary<string, object?> Metadata);

/// <summary>
/// Query options for <c>GET /v1/audit-events</c>.
/// </summary>
public sealed record ListAuditEventsOptions(
    long? SinceEventId = null,
    int? Limit = null,
    string? ActionId = null);

/// <summary>
/// Paginated response payload returned by <c>GET /v1/audit-events</c>.
/// </summary>
public sealed record AuditEventListResponse(
    IReadOnlyList<AuditEventItem> Items,
    long? NextSinceEventId);

/// <summary>
/// Response payload returned by <c>GET /healthz</c>.
/// </summary>
public sealed record HealthResponse(
    string Status,
    string? Role = null);

/// <summary>
/// Response payload returned by <c>GET /readyz</c>.
/// </summary>
public sealed record ReadinessResponse(
    string Status);

/// <summary>
/// Transport, TLS/mTLS, timeout, and authentication configuration for <see cref="HarnessClient"/>.
/// </summary>
public sealed record HarnessClientOptions
{
    public HarnessClientOptions()
    {
    }

    public HarnessClientOptions(
        string baseUrl,
        Func<CancellationToken, ValueTask<string>>? getToken = null)
    {
        BaseUrl = baseUrl;
        GetToken = getToken;
    }

    public string BaseUrl { get; init; } = string.Empty;

    public Func<CancellationToken, ValueTask<string>>? GetToken { get; init; }

    public string? CaPem { get; init; }

    public string? ClientCertPem { get; init; }

    public string? ClientKeyPem { get; init; }

    public TimeSpan Timeout { get; init; } = HarnessConstants.DefaultTimeout;

    public TimeSpan ConnectTimeout { get; init; } = HarnessConstants.DefaultConnectTimeout;

    public int MaxResponseBytes { get; init; } = HarnessConstants.DefaultMaxResponseBytes;

    public bool RequireNoStore { get; init; } = true;
}
