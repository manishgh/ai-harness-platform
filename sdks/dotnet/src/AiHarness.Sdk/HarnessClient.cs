using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace AiHarness.Sdk;

/// <summary>
/// Hardened, zero-dependency HTTPS / mutual-TLS client for the AI Harness Platform (Release 1).
/// </summary>
public sealed class HarnessClient : IDisposable
{
    private const int MaxErrorBodyBytes = 64 * 1024;
    private const int MaxBearerTokenChars = 16 * 1024;

    private static readonly HashSet<string> PlaceholderHosts = new(StringComparer.Ordinal)
    {
        "example.invalid",
        "invalid",
        "replace-me",
        "replace_me",
        "placeholder",
        "todo",
        "changeme",
        "tbd",
    };

    private static readonly HashSet<string> PlaceholderLabels = new(StringComparer.Ordinal)
    {
        "replace-me",
        "replace_me",
        "placeholder",
        "todo",
        "changeme",
    };

    private static readonly HashSet<string> InferenceResponseKeys = new(StringComparer.Ordinal)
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
    };

    private static readonly HashSet<string> ActionProposalResponseKeys = new(StringComparer.Ordinal)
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
    };

    private static readonly HashSet<string> ActionInspectionResponseKeys = new(StringComparer.Ordinal)
    {
        "action_id",
        "idempotency_key",
        "status",
        "action_type",
        "target_id",
        "ticket_revision",
        "note",
        "actor",
        "reviewer",
        "policy_version",
        "effect_fingerprint",
        "receipt_id",
        "reason",
        "expires_at",
        "created_at",
        "updated_at",
    };

    private static readonly HashSet<string> ActionReviewResponseKeys = new(StringComparer.Ordinal)
    {
        "action_id",
        "status",
        "reviewer",
        "policy_version",
        "effect_fingerprint",
        "reviewed_at",
    };

    private static readonly HashSet<string> ActionSummaryItemKeys = new(StringComparer.Ordinal)
    {
        "action_id",
        "idempotency_key",
        "status",
        "action_type",
        "target_id",
        "ticket_revision",
        "actor",
        "reviewer",
        "policy_version",
        "effect_fingerprint",
        "receipt_id",
        "reason",
        "reconcile_attempts",
        "manual_resolver_1",
        "manual_resolver_2",
        "expires_at",
        "dispatch_expires_at",
        "created_at",
        "updated_at",
    };

    private static readonly HashSet<string> ActionListResponseKeys = new(StringComparer.Ordinal)
    {
        "items",
        "next_cursor",
    };

    private static readonly HashSet<string> ActionResolveResponseKeys = new(StringComparer.Ordinal)
    {
        "action_id",
        "status",
        "manual_resolver_1",
        "manual_resolver_2",
        "receipt_id",
        "resolution_note",
        "awaiting_second_operator",
        "updated_at",
    };

    private static readonly HashSet<string> AuditEventItemKeys = new(StringComparer.Ordinal)
    {
        "event_id",
        "event_uuid",
        "occurred_at",
        "tenant",
        "actor_role",
        "event_type",
        "run_id",
        "action_id",
        "subject",
        "policy_version",
        "effect_fingerprint",
        "outcome",
        "metadata",
    };

    private static readonly HashSet<string> AuditEventListResponseKeys = new(StringComparer.Ordinal)
    {
        "items",
        "next_since_event_id",
    };

    private static readonly HashSet<string> HealthResponseKeys = new(StringComparer.Ordinal)
    {
        "status",
        "role",
    };

    private static readonly HashSet<string> ReadinessResponseKeys = new(StringComparer.Ordinal)
    {
        "status",
    };

    private readonly string _baseUrl;
    private readonly string _targetHost;
    private readonly Func<CancellationToken, ValueTask<string>>? _getToken;
    private readonly TimeSpan _timeout;
    private readonly int _maxResponseBytes;
    private readonly bool _requireNoStore;
    private readonly X509Certificate2Collection? _customCaCerts;
    private readonly X509Certificate2? _clientCertificate;
    private readonly HttpClient _httpClient;
    private int _disposed;

    /// <summary>
    /// Validated and normalized <c>https://</c> base URL (without trailing slash).
    /// </summary>
    public string BaseUrl => _baseUrl;

    /// <summary>
    /// Constructs a new <see cref="HarnessClient"/> enforcing TLS 1.2+, optional custom CA pinning
    /// and mutual TLS client authentication, disabled proxies, disabled redirects, disabled automatic
    /// decompression, and zero automatic retries.
    /// </summary>
    public HarnessClient(HarnessClientOptions options)
    {
        if (options is null)
        {
            throw new HarnessConfigException("HarnessClientOptions must not be null.", nameof(options));
        }

        _baseUrl = ValidateHttpsBaseUrl(options.BaseUrl);
        _targetHost = new Uri(_baseUrl, UriKind.Absolute).DnsSafeHost;
        _getToken = options.GetToken;

        if (options.Timeout <= TimeSpan.Zero || options.Timeout == Timeout.InfiniteTimeSpan)
        {
            throw new HarnessConfigException(
                "Timeout must be a positive finite duration.",
                nameof(HarnessClientOptions.Timeout));
        }
        _timeout = options.Timeout;

        if (options.ConnectTimeout <= TimeSpan.Zero || options.ConnectTimeout == Timeout.InfiniteTimeSpan)
        {
            throw new HarnessConfigException(
                "ConnectTimeout must be a positive finite duration.",
                nameof(HarnessClientOptions.ConnectTimeout));
        }

        if (options.MaxResponseBytes <= 0)
        {
            throw new HarnessConfigException(
                "MaxResponseBytes must be a positive integer.",
                nameof(HarnessClientOptions.MaxResponseBytes));
        }
        _maxResponseBytes = options.MaxResponseBytes;
        _requireNoStore = options.RequireNoStore;

        X509Certificate2Collection? customCaCerts = null;
        X509Certificate2? clientCert = null;

        try
        {
            if (options.CaPem is not null)
            {
                customCaCerts = LoadCustomCaBundle(options.CaPem);
            }

            bool hasClientCert = options.ClientCertPem is not null;
            bool hasClientKey = options.ClientKeyPem is not null;
            if (hasClientCert != hasClientKey)
            {
                throw new HarnessConfigException(
                    "Both ClientCertPem and ClientKeyPem must be provided together for mutual TLS.",
                    "ClientCertPem/ClientKeyPem");
            }

            if (hasClientCert && hasClientKey)
            {
                clientCert = LoadMtlsClientCertificate(options.ClientCertPem!, options.ClientKeyPem!);
            }

            _customCaCerts = customCaCerts;
            _clientCertificate = clientCert;

            var handler = new SocketsHttpHandler
            {
                UseProxy = false,
                AllowAutoRedirect = false,
                AutomaticDecompression = DecompressionMethods.None,
                UseCookies = false,
                ConnectTimeout = options.ConnectTimeout,
            };

            handler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;

            if (_clientCertificate is not null)
            {
                handler.SslOptions.ClientCertificates = new X509CertificateCollection { _clientCertificate };
                handler.SslOptions.LocalCertificateSelectionCallback = (_, _, _, _, _) => _clientCertificate;
            }

            if (_customCaCerts is not null)
            {
                handler.SslOptions.CertificateRevocationCheckMode = X509RevocationMode.NoCheck;
                handler.SslOptions.RemoteCertificateValidationCallback = ValidateCustomCaServerCertificate;
            }

            _httpClient = new HttpClient(handler, disposeHandler: true)
            {
                Timeout = Timeout.InfiniteTimeSpan,
            };
        }
        catch
        {
            clientCert?.Dispose();
            if (customCaCerts is not null)
            {
                DisposeCertificates(customCaCerts);
            }
            throw;
        }
    }

    /// <summary>
    /// Validates and normalizes an AI Harness <c>https://</c> base URL.
    /// Rejects plain <c>http://</c> (including loopback), embedded credentials (<c>@</c>),
    /// fragments (<c>#</c>), query strings (<c>?</c>), whitespace/control characters,
    /// invalid TCP ports, dot segments, and placeholder hosts. Permits <c>https://127.0.0.1</c>
    /// and <c>https://localhost</c>.
    /// </summary>
    public static string ValidateHttpsBaseUrl(string rawUrl)
    {
        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            throw new HarnessConfigException("BaseUrl must be a non-empty HTTPS URL string.", nameof(HarnessClientOptions.BaseUrl));
        }

        if (!TryCountRunes(rawUrl, out _))
        {
            throw new HarnessConfigException("BaseUrl contains invalid UTF-16 surrogate characters.", nameof(HarnessClientOptions.BaseUrl));
        }

        for (int i = 0; i < rawUrl.Length; i++)
        {
            char ch = rawUrl[i];
            if (ch <= 0x20 || ch == 0x7F || char.IsControl(ch) || char.IsWhiteSpace(ch))
            {
                throw new HarnessConfigException(
                    "BaseUrl must not contain whitespace or control characters.",
                    nameof(HarnessClientOptions.BaseUrl));
            }
        }

        if (rawUrl.Contains('\\', StringComparison.Ordinal))
        {
            throw new HarnessConfigException(
                "BaseUrl must not contain backslash characters.",
                nameof(HarnessClientOptions.BaseUrl));
        }

        if (rawUrl.Contains('#', StringComparison.Ordinal))
        {
            throw new HarnessConfigException(
                "BaseUrl must not contain a URL fragment.",
                nameof(HarnessClientOptions.BaseUrl));
        }

        if (rawUrl.Contains('?', StringComparison.Ordinal))
        {
            throw new HarnessConfigException(
                "BaseUrl must not contain query parameters.",
                nameof(HarnessClientOptions.BaseUrl));
        }

        int schemeSep = rawUrl.IndexOf("://", StringComparison.Ordinal);
        if (schemeSep <= 0)
        {
            throw new HarnessConfigException(
                "BaseUrl must use https:// scheme.",
                nameof(HarnessClientOptions.BaseUrl));
        }

        string rawScheme = rawUrl[..schemeSep].ToLowerInvariant();
        if (rawScheme == "http")
        {
            throw new HarnessConfigException(
                "BaseUrl must use https://; plain http:// is prohibited.",
                nameof(HarnessClientOptions.BaseUrl));
        }

        if (rawScheme != "https")
        {
            throw new HarnessConfigException(
                "BaseUrl must use https:// scheme.",
                nameof(HarnessClientOptions.BaseUrl));
        }

        string afterScheme = rawUrl[(schemeSep + 3)..];
        int slashIdx = afterScheme.IndexOf('/');
        string authority = slashIdx >= 0 ? afterScheme[..slashIdx] : afterScheme;

        if (authority.Length == 0)
        {
            throw new HarnessConfigException(
                "BaseUrl must include a non-empty host.",
                nameof(HarnessClientOptions.BaseUrl));
        }

        if (authority.Contains('@', StringComparison.Ordinal))
        {
            throw new HarnessConfigException(
                "BaseUrl must not embed credentials.",
                nameof(HarnessClientOptions.BaseUrl));
        }

        ValidateRawAuthorityPort(authority);

        if (slashIdx >= 0)
        {
            string rawPath = afterScheme[slashIdx..];
            ValidateRawBasePath(rawPath);
        }

        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out Uri? uri) || uri is null)
        {
            throw new HarnessConfigException(
                "BaseUrl is not a valid absolute HTTPS URL.",
                nameof(HarnessClientOptions.BaseUrl));
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new HarnessConfigException(
                "BaseUrl must use https:// scheme.",
                nameof(HarnessClientOptions.BaseUrl));
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new HarnessConfigException(
                "BaseUrl must not embed credentials.",
                nameof(HarnessClientOptions.BaseUrl));
        }

        if (!string.IsNullOrEmpty(uri.Query))
        {
            throw new HarnessConfigException(
                "BaseUrl must not contain query parameters.",
                nameof(HarnessClientOptions.BaseUrl));
        }

        if (!string.IsNullOrEmpty(uri.Fragment))
        {
            throw new HarnessConfigException(
                "BaseUrl must not contain a URL fragment.",
                nameof(HarnessClientOptions.BaseUrl));
        }

        if (string.IsNullOrEmpty(uri.Host))
        {
            throw new HarnessConfigException(
                "BaseUrl must include a non-empty host.",
                nameof(HarnessClientOptions.BaseUrl));
        }

        string bareHost = uri.DnsSafeHost;
        string hostNorm = bareHost.ToLowerInvariant().TrimEnd('.');
        if (hostNorm.Length == 0)
        {
            throw new HarnessConfigException(
                "BaseUrl must include a valid host.",
                nameof(HarnessClientOptions.BaseUrl));
        }

        if (IsPlaceholderHost(hostNorm))
        {
            throw new HarnessConfigException(
                "BaseUrl uses an unconfigured placeholder host.",
                nameof(HarnessClientOptions.BaseUrl));
        }

        string origin = uri.GetLeftPart(UriPartial.Authority);
        string cleanPath = uri.AbsolutePath == "/" ? string.Empty : uri.AbsolutePath.TrimEnd('/');
        return string.Concat(origin, cleanPath);
    }

    /// <summary>
    /// Executes <c>POST /v1/inference</c> for synchronous governed <c>knowledge.v1</c> inference.
    /// </summary>
    public async Task<InferenceResponse> InferAsync(
        InferenceRequest request,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();

        if (request is null)
        {
            throw new HarnessValidationException("InferenceRequest must not be null.", nameof(request));
        }

        ValidateRequestIdentifier(request.RunId, "run_id");
        if (!string.Equals(request.Route, HarnessConstants.KnowledgeRoute, StringComparison.Ordinal))
        {
            throw new HarnessValidationException(
                $"route must equal '{HarnessConstants.KnowledgeRoute}'.",
                "route");
        }
        ValidateRequestText(request.Prompt, "prompt", HarnessConstants.MaxPromptChars, requireNonBlank: true);

        byte[] payloadBytes = StrictJson.SerializeBounded(
            writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("run_id", request.RunId);
                writer.WriteString("route", request.Route);
                writer.WriteString("prompt", request.Prompt);
                writer.WriteEndObject();
            },
            HarnessConstants.MaxRequestBytes);

        (byte[] rawBody, int statusCode, string?[] sensitiveValues) = await SendJsonAsync(
            HttpMethod.Post,
            "/v1/inference",
            payloadBytes,
            isProtected: true,
            payloadSecret: request.Prompt,
            expectedStatuses: [200],
            cancellationToken).ConfigureAwait(false);

        using JsonDocument doc = ParseServerJsonObject(rawBody, statusCode, sensitiveValues);
        return ParseInferenceResponse(doc.RootElement, statusCode, sensitiveValues);
    }

    /// <summary>
    /// Executes <c>POST /v1/actions</c> to propose a governed <c>helpdesk.internal_note.v1</c> write action.
    /// Sets <see cref="ActionProposalResponse.Created"/> to <see langword="true"/> on HTTP 201 Created and
    /// <see langword="false"/> on HTTP 200 OK idempotent replay.
    /// </summary>
    public async Task<ActionProposalResponse> ProposeActionAsync(
        ActionProposalRequest request,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();

        if (request is null)
        {
            throw new HarnessValidationException("ActionProposalRequest must not be null.", nameof(request));
        }

        ValidateRequestIdentifier(request.RunId, "run_id");
        ValidateRequestIdentifier(request.IdempotencyKey, "idempotency_key");
        if (!string.Equals(request.ActionType, HarnessConstants.InternalNoteAction, StringComparison.Ordinal))
        {
            throw new HarnessValidationException(
                $"action_type must equal '{HarnessConstants.InternalNoteAction}'.",
                "action_type");
        }
        ValidateRequestIdentifier(request.TargetId, "target_id");
        ValidateRequestIdentifier(request.TicketRevision, "ticket_revision");
        ValidateRequestText(request.Note, "note", HarnessConstants.MaxNoteChars, requireNonBlank: true);

        byte[] payloadBytes = StrictJson.SerializeBounded(
            writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("run_id", request.RunId);
                writer.WriteString("idempotency_key", request.IdempotencyKey);
                writer.WriteString("action_type", request.ActionType);
                writer.WriteString("target_id", request.TargetId);
                writer.WriteString("ticket_revision", request.TicketRevision);
                writer.WriteString("note", request.Note);
                writer.WriteEndObject();
            },
            HarnessConstants.MaxRequestBytes);

        (byte[] rawBody, int statusCode, string?[] sensitiveValues) = await SendJsonAsync(
            HttpMethod.Post,
            "/v1/actions",
            payloadBytes,
            isProtected: true,
            payloadSecret: request.Note,
            expectedStatuses: [201, 200],
            cancellationToken).ConfigureAwait(false);

        using JsonDocument doc = ParseServerJsonObject(rawBody, statusCode, sensitiveValues);
        return ParseActionProposalResponse(doc.RootElement, statusCode, sensitiveValues);
    }

    /// <summary>
    /// Executes <c>GET /v1/actions/{action_id}</c> to inspect a governed action proposal,
    /// decrypted note, and cryptographic binding metadata.
    /// </summary>
    public async Task<ActionInspectionResponse> InspectActionAsync(
        string actionId,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();

        string encodedId = ValidateAndEncodeActionId(actionId);
        string path = string.Concat("/v1/actions/", encodedId);

        (byte[] rawBody, int statusCode, string?[] sensitiveValues) = await SendJsonAsync(
            HttpMethod.Get,
            path,
            bodyBytes: null,
            isProtected: true,
            payloadSecret: null,
            expectedStatuses: [200],
            cancellationToken).ConfigureAwait(false);

        using JsonDocument doc = ParseServerJsonObject(rawBody, statusCode, sensitiveValues);
        return ParseActionInspectionResponse(doc.RootElement, statusCode, sensitiveValues);
    }

    /// <summary>
    /// Executes <c>POST /v1/actions/{action_id}/reviews</c> to submit an independent
    /// approval or rejection bound to <c>effect_fingerprint</c> and <c>policy_version</c>.
    /// </summary>
    public async Task<ActionReviewResponse> ReviewActionAsync(
        string actionId,
        ActionReviewRequest request,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();

        string encodedId = ValidateAndEncodeActionId(actionId);
        if (request is null)
        {
            throw new HarnessValidationException("ActionReviewRequest must not be null.", nameof(request));
        }

        if (!ReviewDecision.IsValid(request.Decision))
        {
            throw new HarnessValidationException(
                "decision must be 'approve' or 'reject'.",
                "decision");
        }
        ValidateRequestIdentifier(request.EffectFingerprint, "effect_fingerprint");
        ValidateRequestIdentifier(request.PolicyVersion, "policy_version");
        if (request.Reason is not null)
        {
            ValidateRequestText(request.Reason, "reason", HarnessConstants.MaxReasonChars, requireNonBlank: true);
        }

        byte[] payloadBytes = StrictJson.SerializeBounded(
            writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("decision", request.Decision);
                writer.WriteString("effect_fingerprint", request.EffectFingerprint);
                writer.WriteString("policy_version", request.PolicyVersion);
                if (request.Reason is not null)
                {
                    writer.WriteString("reason", request.Reason);
                }
                writer.WriteEndObject();
            },
            HarnessConstants.MaxRequestBytes);

        string path = string.Concat("/v1/actions/", encodedId, "/reviews");
        (byte[] rawBody, int statusCode, string?[] sensitiveValues) = await SendJsonAsync(
            HttpMethod.Post,
            path,
            payloadBytes,
            isProtected: true,
            payloadSecret: request.Reason,
            expectedStatuses: [200],
            cancellationToken).ConfigureAwait(false);

        using JsonDocument doc = ParseServerJsonObject(rawBody, statusCode, sensitiveValues);
        return ParseActionReviewResponse(doc.RootElement, statusCode, sensitiveValues);
    }

    /// <summary>
    /// Executes <c>GET /v1/actions</c> (Reviewer Inbox; never returns decrypted notes).
    /// </summary>
    public async Task<ActionListResponse> ListActionsAsync(
        ListActionsOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();

        var queryParts = new List<string>(3);
        if (options is not null)
        {
            if (options.Status is not null)
            {
                if (!ActionStatus.IsValid(options.Status))
                {
                    throw new HarnessValidationException("Invalid action status filter.", "status");
                }
                queryParts.Add("status=" + Uri.EscapeDataString(options.Status));
            }
            if (options.Limit is int limit)
            {
                if (limit < 1 || limit > 200)
                {
                    throw new HarnessValidationException("limit must be between 1 and 200.", "limit");
                }
                queryParts.Add("limit=" + limit.ToString(CultureInfo.InvariantCulture));
            }
            if (options.Cursor is not null)
            {
                ValidateRequestIdentifier(options.Cursor, "cursor");
                queryParts.Add("cursor=" + Uri.EscapeDataString(options.Cursor));
            }
        }

        string path = queryParts.Count > 0 ? "/v1/actions?" + string.Join('&', queryParts) : "/v1/actions";
        (byte[] rawBody, int statusCode, string?[] sensitiveValues) = await SendJsonAsync(
            HttpMethod.Get,
            path,
            bodyBytes: null,
            isProtected: true,
            payloadSecret: null,
            expectedStatuses: [200],
            cancellationToken).ConfigureAwait(false);

        using JsonDocument doc = ParseServerJsonObject(rawBody, statusCode, sensitiveValues);
        return ParseActionListResponse(doc.RootElement, statusCode, sensitiveValues);
    }

    /// <summary>
    /// Executes <c>POST /v1/actions/{action_id}/resolve</c> for dual-control manual resolution.
    /// </summary>
    public async Task<ActionResolveResponse> ResolveManualActionAsync(
        string actionId,
        ActionResolveRequest request,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();

        string encodedId = ValidateAndEncodeActionId(actionId);
        if (request is null)
        {
            throw new HarnessValidationException("ActionResolveRequest must not be null.", nameof(request));
        }
        if (!ManualResolutionOutcome.IsValid(request.Outcome))
        {
            throw new HarnessValidationException(
                "outcome must be 'confirmed_applied' or 'confirmed_not_applied'.",
                "outcome");
        }
        ValidateRequestIdentifier(request.EffectFingerprint, "effect_fingerprint");
        if (request.ReceiptId is not null)
        {
            ValidateRequestIdentifier(request.ReceiptId, "receipt_id");
        }
        ValidateRequestText(
            request.ResolutionNote,
            "resolution_note",
            HarnessConstants.MaxReasonChars,
            requireNonBlank: true);

        byte[] payloadBytes = StrictJson.SerializeBounded(
            writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("outcome", request.Outcome);
                writer.WriteString("effect_fingerprint", request.EffectFingerprint);
                if (request.ReceiptId is not null)
                {
                    writer.WriteString("receipt_id", request.ReceiptId);
                }
                writer.WriteString("resolution_note", request.ResolutionNote);
                writer.WriteEndObject();
            },
            HarnessConstants.MaxRequestBytes);

        string path = string.Concat("/v1/actions/", encodedId, "/resolve");
        (byte[] rawBody, int statusCode, string?[] sensitiveValues) = await SendJsonAsync(
            HttpMethod.Post,
            path,
            payloadBytes,
            isProtected: true,
            payloadSecret: request.ResolutionNote,
            expectedStatuses: [200],
            cancellationToken).ConfigureAwait(false);

        using JsonDocument doc = ParseServerJsonObject(rawBody, statusCode, sensitiveValues);
        return ParseActionResolveResponse(doc.RootElement, statusCode, sensitiveValues);
    }

    /// <summary>
    /// Executes <c>GET /v1/audit-events</c> for tenant-scoped paged append-only audit events.
    /// </summary>
    public async Task<AuditEventListResponse> ListAuditEventsAsync(
        ListAuditEventsOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();

        var queryParts = new List<string>(3);
        if (options is not null)
        {
            if (options.SinceEventId is long sinceId)
            {
                if (sinceId < 0)
                {
                    throw new HarnessValidationException("since_event_id must be non-negative.", "since_event_id");
                }
                queryParts.Add("since_event_id=" + sinceId.ToString(CultureInfo.InvariantCulture));
            }
            if (options.Limit is int limit)
            {
                if (limit < 1 || limit > 500)
                {
                    throw new HarnessValidationException("limit must be between 1 and 500.", "limit");
                }
                queryParts.Add("limit=" + limit.ToString(CultureInfo.InvariantCulture));
            }
            if (options.ActionId is not null)
            {
                ValidateRequestIdentifier(options.ActionId, "action_id");
                queryParts.Add("action_id=" + Uri.EscapeDataString(options.ActionId));
            }
        }

        string path = queryParts.Count > 0 ? "/v1/audit-events?" + string.Join('&', queryParts) : "/v1/audit-events";
        (byte[] rawBody, int statusCode, string?[] sensitiveValues) = await SendJsonAsync(
            HttpMethod.Get,
            path,
            bodyBytes: null,
            isProtected: true,
            payloadSecret: null,
            expectedStatuses: [200],
            cancellationToken).ConfigureAwait(false);

        using JsonDocument doc = ParseServerJsonObject(rawBody, statusCode, sensitiveValues);
        return ParseAuditEventListResponse(doc.RootElement, statusCode, sensitiveValues);
    }

    /// <summary>
    /// Executes <c>GET /healthz</c> liveness probe (independent of database readiness).
    /// </summary>
    public async Task<HealthResponse> HealthzAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();

        (byte[] rawBody, int statusCode, string?[] sensitiveValues) = await SendJsonAsync(
            HttpMethod.Get,
            "/healthz",
            bodyBytes: null,
            isProtected: false,
            payloadSecret: null,
            expectedStatuses: [200],
            cancellationToken).ConfigureAwait(false);

        using JsonDocument doc = ParseServerJsonObject(rawBody, statusCode, sensitiveValues);
        return ParseHealthResponse(doc.RootElement, statusCode, sensitiveValues);
    }

    /// <summary>
    /// Executes <c>GET /readyz</c> database readiness probe.
    /// </summary>
    public async Task<ReadinessResponse> ReadyzAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();

        (byte[] rawBody, int statusCode, string?[] sensitiveValues) = await SendJsonAsync(
            HttpMethod.Get,
            "/readyz",
            bodyBytes: null,
            isProtected: false,
            payloadSecret: null,
            expectedStatuses: [200],
            cancellationToken).ConfigureAwait(false);

        using JsonDocument doc = ParseServerJsonObject(rawBody, statusCode, sensitiveValues);
        return ParseReadinessResponse(doc.RootElement, statusCode, sensitiveValues);
    }

    /// <summary>
    /// Releases the underlying <see cref="SocketsHttpHandler"/>, TLS connections, and loaded X.509 certificates.
    /// </summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _httpClient.Dispose();
        _clientCertificate?.Dispose();
        if (_customCaCerts is not null)
        {
            DisposeCertificates(_customCaCerts);
        }
    }

    private void ThrowIfDisposed() =>
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

    private bool ValidateCustomCaServerCertificate(
        object sender,
        X509Certificate? certificate,
        X509Chain? chain,
        SslPolicyErrors sslPolicyErrors)
    {
        if (certificate is null || _customCaCerts is null || _customCaCerts.Count == 0)
        {
            return false;
        }

        // Reject missing remote certificate or hostname/IP mismatch flagged by SslStream.
        if ((sslPolicyErrors & ~SslPolicyErrors.RemoteCertificateChainErrors) != SslPolicyErrors.None)
        {
            return false;
        }

        X509Certificate2? ownedCopy = null;
        try
        {
            X509Certificate2 serverCert;
            if (certificate is X509Certificate2 cert2)
            {
                serverCert = cert2;
            }
            else
            {
                ownedCopy = X509CertificateLoader.LoadCertificate(certificate.Export(X509ContentType.Cert));
                serverCert = ownedCopy;
            }

            // Explicitly verify SAN / CN hostname or IP match against the configured base URL host.
            if (!serverCert.MatchesHostname(_targetHost, allowWildcards: true, allowCommonName: true))
            {
                return false;
            }

            using var customChain = new X509Chain();
            customChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            customChain.ChainPolicy.CustomTrustStore.AddRange(_customCaCerts);
            customChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            customChain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;

            if (chain is not null)
            {
                for (int i = 1; i < chain.ChainElements.Count; i++)
                {
                    customChain.ChainPolicy.ExtraStore.Add(chain.ChainElements[i].Certificate);
                }
            }

            if (!customChain.Build(serverCert) || customChain.ChainElements.Count == 0)
            {
                return false;
            }

            X509Certificate2 rootAnchor = customChain.ChainElements[^1].Certificate;
            ReadOnlySpan<byte> rootRaw = rootAnchor.RawDataMemory.Span;
            foreach (X509Certificate2 trustedCa in _customCaCerts)
            {
                if (rootRaw.SequenceEqual(trustedCa.RawDataMemory.Span))
                {
                    return true;
                }
            }

            return false;
        }
        finally
        {
            ownedCopy?.Dispose();
        }
    }

    private async Task<(byte[] RawBody, int StatusCode, string?[] SensitiveValues)> SendJsonAsync(
        HttpMethod method,
        string relativePath,
        byte[]? bodyBytes,
        bool isProtected,
        string? payloadSecret,
        int[] expectedStatuses,
        CancellationToken cancellationToken)
    {
        if (!relativePath.StartsWith('/') || relativePath.StartsWith("//", StringComparison.Ordinal))
        {
            throw new HarnessValidationException("Request path must start with a single '/'.", "path");
        }

        string?[] initialSecrets = payloadSecret is not null ? [payloadSecret] : [];
        if (cancellationToken.IsCancellationRequested)
        {
            throw new HarnessTransportException(
                "HTTPS request canceled before transmission.",
                retryable: true,
                innerException: new OperationCanceledException(cancellationToken),
                sensitiveValues: initialSecrets);
        }

        using var timeoutCts = new CancellationTokenSource(_timeout);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

        string? bearerToken = null;
        if (isProtected)
        {
            if (_getToken is null)
            {
                throw new HarnessConfigException(
                    "GetToken is required for protected /v1/ operations.",
                    nameof(HarnessClientOptions.GetToken));
            }

            string acquiredToken;
            try
            {
                acquiredToken = await _getToken(linkedCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException oce)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    throw new HarnessTransportException(
                        "Token acquisition canceled.",
                        retryable: true,
                        innerException: new OperationCanceledException("Token acquisition canceled.", cancellationToken),
                        sensitiveValues: initialSecrets);
                }

                if (timeoutCts.IsCancellationRequested)
                {
                    throw new HarnessTransportException(
                        "Token acquisition timed out.",
                        retryable: true,
                        innerException: new TimeoutException("Token acquisition exceeded configured Timeout."),
                        sensitiveValues: initialSecrets);
                }

                throw new HarnessTransportException(
                    "Token acquisition canceled.",
                    retryable: true,
                    innerException: oce,
                    sensitiveValues: initialSecrets);
            }
            catch (HarnessConfigException)
            {
                throw;
            }
            catch
            {
                throw new HarnessConfigException(
                    "GetToken failed to supply a valid Bearer token.",
                    nameof(HarnessClientOptions.GetToken));
            }

            ValidateBearerToken(acquiredToken);
            bearerToken = acquiredToken;
        }

        string?[] sensitiveValues = BuildSensitiveValues(bearerToken, payloadSecret);

        string fullUrl = string.Concat(_baseUrl, relativePath);
        using var httpRequest = new HttpRequestMessage(method, new Uri(fullUrl, UriKind.Absolute));
        httpRequest.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        httpRequest.Headers.AcceptEncoding.Add(new StringWithQualityHeaderValue("identity"));

        if (isProtected && bearerToken is not null)
        {
            httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
        }

        if (bodyBytes is not null)
        {
            var content = new ByteArrayContent(bodyBytes);
            content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            content.Headers.ContentLength = bodyBytes.Length;
            httpRequest.Content = content;
        }

        // Single execution only — zero automatic retries.
        HttpResponseMessage response;
        try
        {
            response = await _httpClient
                .SendAsync(httpRequest, HttpCompletionOption.ResponseHeadersRead, linkedCts.Token)
                .ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            throw ClassifyTransportException(ex, statusCode: null, cancellationToken, timeoutCts.Token, sensitiveValues);
        }

        using (response)
        {
            int statusCode = (int)response.StatusCode;

            if (statusCode is >= 300 and < 400)
            {
                throw new HarnessTransportException(
                    $"HTTP redirect status {statusCode} rejected.",
                    statusCode: statusCode,
                    retryable: false,
                    sensitiveValues: sensitiveValues);
            }

            if (statusCode is < 200 or >= 300)
            {
                throw await ReadAndParseApiErrorAsync(
                    response,
                    statusCode,
                    sensitiveValues,
                    linkedCts.Token).ConfigureAwait(false);
            }

            if (!Array.Exists(expectedStatuses, expected => expected == statusCode))
            {
                throw new HarnessTransportException(
                    $"Unexpected 2xx HTTP status {statusCode}.",
                    statusCode: statusCode,
                    retryable: false,
                    sensitiveValues: sensitiveValues);
            }

            if (isProtected && _requireNoStore && !HasNoStoreCacheControl(response))
            {
                throw new HarnessTransportException(
                    "Protected /v1/ response missing required Cache-Control: no-store directive.",
                    statusCode: statusCode,
                    retryable: false,
                    sensitiveValues: sensitiveValues);
            }

            long? declaredLength = response.Content.Headers.ContentLength;
            if (declaredLength is long len && len > _maxResponseBytes)
            {
                throw new HarnessTransportException(
                    $"Response Content-Length ({len} bytes) exceeds {_maxResponseBytes} byte limit.",
                    statusCode: statusCode,
                    retryable: false,
                    sensitiveValues: sensitiveValues);
            }

            byte[] rawBody = await ReadBoundedResponseBodyAsync(
                response,
                statusCode,
                _maxResponseBytes,
                cancellationToken,
                timeoutCts.Token,
                linkedCts.Token,
                sensitiveValues).ConfigureAwait(false);

            return (rawBody, statusCode, sensitiveValues);
        }
    }

    private static async Task<byte[]> ReadBoundedResponseBodyAsync(
        HttpResponseMessage response,
        int statusCode,
        int maxBytes,
        CancellationToken callerToken,
        CancellationToken timeoutToken,
        CancellationToken linkedToken,
        string?[] sensitiveValues)
    {
        try
        {
            Stream stream = await response.Content.ReadAsStreamAsync(linkedToken).ConfigureAwait(false);
            await using (stream.ConfigureAwait(false))
            {
                byte[] chunk = new byte[8192];
                using var ms = new MemoryStream();
                int totalRead = 0;

                while (true)
                {
                    int n = await stream.ReadAsync(chunk.AsMemory(), linkedToken).ConfigureAwait(false);
                    if (n == 0)
                    {
                        break;
                    }

                    totalRead += n;
                    if (totalRead > maxBytes)
                    {
                        throw new HarnessTransportException(
                            $"Response body exceeds {maxBytes} byte limit.",
                            statusCode: statusCode,
                            retryable: false,
                            sensitiveValues: sensitiveValues);
                    }

                    ms.Write(chunk, 0, n);
                }

                return ms.ToArray();
            }
        }
        catch (HarnessException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw ClassifyTransportException(ex, statusCode, callerToken, timeoutToken, sensitiveValues);
        }
    }

    private async Task<HarnessApiException> ReadAndParseApiErrorAsync(
        HttpResponseMessage response,
        int statusCode,
        string?[] sensitiveValues,
        CancellationToken cancellationToken)
    {
        int capBytes = Math.Min(_maxResponseBytes, MaxErrorBodyBytes);
        string defaultCode = DefaultErrorCodeForStatus(statusCode);
        string defaultDetail = DefaultErrorDetailForStatus(statusCode);

        byte[] rawError;
        try
        {
            Stream stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            await using (stream.ConfigureAwait(false))
            {
                byte[] chunk = new byte[4096];
                using var ms = new MemoryStream();
                int total = 0;
                bool tooLarge = false;

                while (true)
                {
                    int n = await stream.ReadAsync(chunk.AsMemory(), cancellationToken).ConfigureAwait(false);
                    if (n == 0)
                    {
                        break;
                    }

                    total += n;
                    if (total > capBytes)
                    {
                        tooLarge = true;
                        break;
                    }

                    ms.Write(chunk, 0, n);
                }

                if (tooLarge || total == 0)
                {
                    return new HarnessApiException(statusCode, defaultCode, defaultDetail, sensitiveValues);
                }

                rawError = ms.ToArray();
            }
        }
        catch
        {
            return new HarnessApiException(statusCode, defaultCode, defaultDetail, sensitiveValues);
        }

        JsonDocument doc;
        try
        {
            doc = StrictJson.ParseStrictObject(rawError, capBytes);
        }
        catch
        {
            // Never dump unparsed raw bodies into HarnessApiException to prevent reflection leaks.
            return new HarnessApiException(statusCode, defaultCode, defaultDetail, sensitiveValues);
        }

        using (doc)
        {
            JsonElement root = doc.RootElement;
            string errorCode = defaultCode;
            string detail = defaultDetail;

            if (TryGetNonBlankStringProperty(root, "error", out string? errProp))
            {
                errorCode = errProp;
            }
            else if (TryGetNonBlankStringProperty(root, "code", out string? codeProp))
            {
                errorCode = codeProp;
            }
            else if (TryGetNonBlankStringProperty(root, "status", out string? statusProp))
            {
                errorCode = statusProp;
            }

            if (root.TryGetProperty("detail", out JsonElement detailEl))
            {
                if (detailEl.ValueKind == JsonValueKind.String)
                {
                    string? detailStr = detailEl.GetString();
                    if (!string.IsNullOrWhiteSpace(detailStr))
                    {
                        detail = detailStr;
                    }
                }
                else if (detailEl.ValueKind == JsonValueKind.Array)
                {
                    string summary = SummarizeValidationItems(detailEl);
                    if (!string.IsNullOrEmpty(summary))
                    {
                        detail = summary;
                    }
                }
            }

            return new HarnessApiException(statusCode, errorCode, detail, sensitiveValues);
        }
    }

    private static string SummarizeValidationItems(JsonElement arrayElement)
    {
        var parts = new List<string>(8);
        foreach (JsonElement item in arrayElement.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            // Use ONLY field location and error type — deliberately ignoring "input", "msg",
            // and "ctx" so raw prompts or notes echoed by validation errors are never exposed.
            var locSegments = new List<string>(4);
            if (item.TryGetProperty("loc", out JsonElement locEl) && locEl.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement seg in locEl.EnumerateArray())
                {
                    if (seg.ValueKind == JsonValueKind.String)
                    {
                        string clean = HarnessRedactor.Sanitize(seg.GetString(), maxChars: 64);
                        if (!string.IsNullOrEmpty(clean))
                        {
                            locSegments.Add(clean);
                        }
                    }
                    else if (seg.ValueKind == JsonValueKind.Number && seg.TryGetInt64(out long idx))
                    {
                        locSegments.Add(idx.ToString(CultureInfo.InvariantCulture));
                    }
                }
            }

            string errType = string.Empty;
            if (item.TryGetProperty("type", out JsonElement typeEl) && typeEl.ValueKind == JsonValueKind.String)
            {
                errType = HarnessRedactor.Sanitize(typeEl.GetString(), maxChars: 64);
            }

            string locStr = string.Join('.', locSegments);
            if (!string.IsNullOrEmpty(locStr) && !string.IsNullOrEmpty(errType))
            {
                parts.Add($"{locStr} ({errType})");
            }
            else if (!string.IsNullOrEmpty(locStr))
            {
                parts.Add(locStr);
            }
            else if (!string.IsNullOrEmpty(errType))
            {
                parts.Add(errType);
            }

            if (parts.Count >= 8)
            {
                break;
            }
        }

        return parts.Count == 0
            ? "request validation failed"
            : $"validation failed: {string.Join("; ", parts)}";
    }

    private JsonDocument ParseServerJsonObject(
        ReadOnlySpan<byte> rawBody,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        try
        {
            return StrictJson.ParseStrictObject(rawBody, _maxResponseBytes);
        }
        catch (HarnessValidationException ex)
        {
            throw new HarnessTransportException(
                "Server response failed strict JSON validation.",
                statusCode: statusCode,
                retryable: false,
                innerException: ex,
                sensitiveValues: sensitiveValues);
        }
    }

    private static InferenceResponse ParseInferenceResponse(
        JsonElement root,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        AssertExactObjectKeys(root, InferenceResponseKeys, "InferenceResponse", statusCode, sensitiveValues);

        string runId = ReadRequiredServerIdentifier(root, "run_id", statusCode, sensitiveValues);
        string route = ReadRequiredServerIdentifier(root, "route", statusCode, sensitiveValues);
        if (!string.Equals(route, HarnessConstants.KnowledgeRoute, StringComparison.Ordinal))
        {
            throw new HarnessTransportException(
                $"InferenceResponse route did not match '{HarnessConstants.KnowledgeRoute}'.",
                statusCode: statusCode,
                retryable: false,
                sensitiveValues: sensitiveValues);
        }

        string output = ReadRequiredServerText(
            root,
            "output",
            HarnessConstants.MaxOutputChars,
            requireNonBlank: false,
            statusCode,
            sensitiveValues);
        string policyVersion = ReadRequiredServerIdentifier(root, "policy_version", statusCode, sensitiveValues);
        string provider = ReadRequiredServerIdentifier(root, "provider", statusCode, sensitiveValues);
        string model = ReadRequiredServerIdentifier(root, "model", statusCode, sensitiveValues);
        string region = ReadRequiredServerIdentifier(root, "region", statusCode, sensitiveValues);
        string dataClassification = ReadRequiredServerIdentifier(root, "data_classification", statusCode, sensitiveValues);
        bool cached = ReadRequiredServerBoolean(root, "cached", statusCode, sensitiveValues);

        return new InferenceResponse(
            RunId: runId,
            Route: route,
            Output: output,
            PolicyVersion: policyVersion,
            Provider: provider,
            Model: model,
            Region: region,
            DataClassification: dataClassification,
            Cached: cached);
    }

    private static ActionProposalResponse ParseActionProposalResponse(
        JsonElement root,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        AssertExactObjectKeys(root, ActionProposalResponseKeys, "ActionProposalResponse", statusCode, sensitiveValues);

        string actionId = ReadRequiredServerIdentifier(root, "action_id", statusCode, sensitiveValues);
        string idempotencyKey = ReadRequiredServerIdentifier(root, "idempotency_key", statusCode, sensitiveValues);
        string status = ReadRequiredServerActionStatus(root, "status", statusCode, sensitiveValues);
        string actionType = ReadRequiredServerIdentifier(root, "action_type", statusCode, sensitiveValues);
        string targetId = ReadRequiredServerIdentifier(root, "target_id", statusCode, sensitiveValues);
        string ticketRevision = ReadRequiredServerIdentifier(root, "ticket_revision", statusCode, sensitiveValues);
        string actor = ReadRequiredServerIdentifier(root, "actor", statusCode, sensitiveValues);
        string policyVersion = ReadRequiredServerIdentifier(root, "policy_version", statusCode, sensitiveValues);
        string effectFingerprint = ReadRequiredServerIdentifier(root, "effect_fingerprint", statusCode, sensitiveValues);
        string expiresAt = ReadRequiredServerIdentifier(root, "expires_at", statusCode, sensitiveValues);
        string createdAt = ReadRequiredServerIdentifier(root, "created_at", statusCode, sensitiveValues);

        return new ActionProposalResponse(
            ActionId: actionId,
            IdempotencyKey: idempotencyKey,
            Status: status,
            ActionType: actionType,
            TargetId: targetId,
            TicketRevision: ticketRevision,
            Actor: actor,
            PolicyVersion: policyVersion,
            EffectFingerprint: effectFingerprint,
            ExpiresAt: expiresAt,
            CreatedAt: createdAt,
            Created: statusCode == 201);
    }

    private static ActionInspectionResponse ParseActionInspectionResponse(
        JsonElement root,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        AssertExactObjectKeys(root, ActionInspectionResponseKeys, "ActionInspectionResponse", statusCode, sensitiveValues);

        string actionId = ReadRequiredServerIdentifier(root, "action_id", statusCode, sensitiveValues);
        string idempotencyKey = ReadRequiredServerIdentifier(root, "idempotency_key", statusCode, sensitiveValues);
        string status = ReadRequiredServerActionStatus(root, "status", statusCode, sensitiveValues);
        string actionType = ReadRequiredServerIdentifier(root, "action_type", statusCode, sensitiveValues);
        string targetId = ReadRequiredServerIdentifier(root, "target_id", statusCode, sensitiveValues);
        string ticketRevision = ReadRequiredServerIdentifier(root, "ticket_revision", statusCode, sensitiveValues);
        string note = ReadRequiredServerText(
            root,
            "note",
            HarnessConstants.MaxNoteChars,
            requireNonBlank: true,
            statusCode,
            sensitiveValues);
        string actor = ReadRequiredServerIdentifier(root, "actor", statusCode, sensitiveValues);
        string? reviewer = ReadOptionalServerIdentifier(root, "reviewer", statusCode, sensitiveValues);
        string policyVersion = ReadRequiredServerIdentifier(root, "policy_version", statusCode, sensitiveValues);
        string effectFingerprint = ReadRequiredServerIdentifier(root, "effect_fingerprint", statusCode, sensitiveValues);
        string? receiptId = ReadOptionalServerIdentifier(root, "receipt_id", statusCode, sensitiveValues);
        string? reason = ReadOptionalServerText(
            root,
            "reason",
            HarnessConstants.MaxReasonChars,
            requireNonBlank: true,
            statusCode,
            sensitiveValues);
        string expiresAt = ReadRequiredServerIdentifier(root, "expires_at", statusCode, sensitiveValues);
        string createdAt = ReadRequiredServerIdentifier(root, "created_at", statusCode, sensitiveValues);
        string updatedAt = ReadRequiredServerIdentifier(root, "updated_at", statusCode, sensitiveValues);

        return new ActionInspectionResponse(
            ActionId: actionId,
            IdempotencyKey: idempotencyKey,
            Status: status,
            ActionType: actionType,
            TargetId: targetId,
            TicketRevision: ticketRevision,
            Note: note,
            Actor: actor,
            Reviewer: reviewer,
            PolicyVersion: policyVersion,
            EffectFingerprint: effectFingerprint,
            ReceiptId: receiptId,
            Reason: reason,
            ExpiresAt: expiresAt,
            CreatedAt: createdAt,
            UpdatedAt: updatedAt);
    }

    private static ActionReviewResponse ParseActionReviewResponse(
        JsonElement root,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        AssertExactObjectKeys(root, ActionReviewResponseKeys, "ActionReviewResponse", statusCode, sensitiveValues);

        string actionId = ReadRequiredServerIdentifier(root, "action_id", statusCode, sensitiveValues);
        string status = ReadRequiredServerActionStatus(root, "status", statusCode, sensitiveValues);
        string reviewer = ReadRequiredServerIdentifier(root, "reviewer", statusCode, sensitiveValues);
        string policyVersion = ReadRequiredServerIdentifier(root, "policy_version", statusCode, sensitiveValues);
        string effectFingerprint = ReadRequiredServerIdentifier(root, "effect_fingerprint", statusCode, sensitiveValues);
        string reviewedAt = ReadRequiredServerIdentifier(root, "reviewed_at", statusCode, sensitiveValues);

        return new ActionReviewResponse(
            ActionId: actionId,
            Status: status,
            Reviewer: reviewer,
            PolicyVersion: policyVersion,
            EffectFingerprint: effectFingerprint,
            ReviewedAt: reviewedAt);
    }

    private static ActionSummaryItem ParseActionSummaryItem(
        JsonElement item,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        if (item.ValueKind != JsonValueKind.Object)
        {
            throw new HarnessTransportException(
                "ActionSummaryItem must be a JSON object.",
                statusCode: statusCode,
                retryable: false,
                sensitiveValues: sensitiveValues);
        }
        AssertExactObjectKeys(item, ActionSummaryItemKeys, "ActionSummaryItem", statusCode, sensitiveValues);

        int attempts = 0;
        if (item.TryGetProperty("reconcile_attempts", out JsonElement attProp) && attProp.ValueKind != JsonValueKind.Null)
        {
            if (attProp.ValueKind != JsonValueKind.Number || !attProp.TryGetInt32(out attempts) || attempts < 0)
            {
                throw new HarnessTransportException(
                    "Server response field 'reconcile_attempts' must be a non-negative integer.",
                    statusCode: statusCode,
                    retryable: false,
                    sensitiveValues: sensitiveValues);
            }
        }

        return new ActionSummaryItem(
            ActionId: ReadRequiredServerIdentifier(item, "action_id", statusCode, sensitiveValues),
            IdempotencyKey: ReadRequiredServerIdentifier(item, "idempotency_key", statusCode, sensitiveValues),
            Status: ReadRequiredServerActionStatus(item, "status", statusCode, sensitiveValues),
            ActionType: ReadRequiredServerIdentifier(item, "action_type", statusCode, sensitiveValues),
            TargetId: ReadRequiredServerIdentifier(item, "target_id", statusCode, sensitiveValues),
            TicketRevision: ReadRequiredServerIdentifier(item, "ticket_revision", statusCode, sensitiveValues),
            Actor: ReadRequiredServerIdentifier(item, "actor", statusCode, sensitiveValues),
            Reviewer: ReadOptionalServerIdentifier(item, "reviewer", statusCode, sensitiveValues),
            PolicyVersion: ReadRequiredServerIdentifier(item, "policy_version", statusCode, sensitiveValues),
            EffectFingerprint: ReadRequiredServerIdentifier(item, "effect_fingerprint", statusCode, sensitiveValues),
            ReceiptId: ReadOptionalServerIdentifier(item, "receipt_id", statusCode, sensitiveValues),
            Reason: ReadOptionalServerText(item, "reason", HarnessConstants.MaxReasonChars, requireNonBlank: true, statusCode, sensitiveValues),
            ReconcileAttempts: attempts,
            ManualResolver1: ReadOptionalServerIdentifier(item, "manual_resolver_1", statusCode, sensitiveValues),
            ManualResolver2: ReadOptionalServerIdentifier(item, "manual_resolver_2", statusCode, sensitiveValues),
            ExpiresAt: ReadRequiredServerIdentifier(item, "expires_at", statusCode, sensitiveValues),
            DispatchExpiresAt: ReadOptionalServerIdentifier(item, "dispatch_expires_at", statusCode, sensitiveValues),
            CreatedAt: ReadRequiredServerIdentifier(item, "created_at", statusCode, sensitiveValues),
            UpdatedAt: ReadRequiredServerIdentifier(item, "updated_at", statusCode, sensitiveValues));
    }

    private static ActionListResponse ParseActionListResponse(
        JsonElement root,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        AssertExactObjectKeys(root, ActionListResponseKeys, "ActionListResponse", statusCode, sensitiveValues);
        if (!root.TryGetProperty("items", out JsonElement itemsProp) || itemsProp.ValueKind != JsonValueKind.Array)
        {
            throw new HarnessTransportException(
                "ActionListResponse missing required array field 'items'.",
                statusCode: statusCode,
                retryable: false,
                sensitiveValues: sensitiveValues);
        }

        var items = new List<ActionSummaryItem>();
        foreach (JsonElement el in itemsProp.EnumerateArray())
        {
            items.Add(ParseActionSummaryItem(el, statusCode, sensitiveValues));
        }

        string? nextCursor = ReadOptionalServerIdentifier(root, "next_cursor", statusCode, sensitiveValues);
        return new ActionListResponse(items, nextCursor);
    }

    private static ActionResolveResponse ParseActionResolveResponse(
        JsonElement root,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        AssertExactObjectKeys(root, ActionResolveResponseKeys, "ActionResolveResponse", statusCode, sensitiveValues);

        return new ActionResolveResponse(
            ActionId: ReadRequiredServerIdentifier(root, "action_id", statusCode, sensitiveValues),
            Status: ReadRequiredServerActionStatus(root, "status", statusCode, sensitiveValues),
            ManualResolver1: ReadRequiredServerIdentifier(root, "manual_resolver_1", statusCode, sensitiveValues),
            ManualResolver2: ReadOptionalServerIdentifier(root, "manual_resolver_2", statusCode, sensitiveValues),
            ReceiptId: ReadOptionalServerIdentifier(root, "receipt_id", statusCode, sensitiveValues),
            ResolutionNote: ReadOptionalServerText(root, "resolution_note", HarnessConstants.MaxReasonChars, requireNonBlank: true, statusCode, sensitiveValues),
            AwaitingSecondOperator: ReadRequiredServerBoolean(root, "awaiting_second_operator", statusCode, sensitiveValues),
            UpdatedAt: ReadRequiredServerIdentifier(root, "updated_at", statusCode, sensitiveValues));
    }

    private static object? ConvertJsonMetadataValue(JsonElement el) =>
        el.ValueKind switch
        {
            JsonValueKind.String => el.GetString(),
            JsonValueKind.Number => el.TryGetInt64(out long l) ? l : el.GetDouble(),
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.Null => null,
            JsonValueKind.Array => el.EnumerateArray().Select(ConvertJsonMetadataValue).ToArray(),
            JsonValueKind.Object => el.EnumerateObject().ToDictionary(p => p.Name, p => ConvertJsonMetadataValue(p.Value), StringComparer.Ordinal),
            _ => null,
        };

    private static AuditEventItem ParseAuditEventItem(
        JsonElement item,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        if (item.ValueKind != JsonValueKind.Object)
        {
            throw new HarnessTransportException(
                "AuditEventItem must be a JSON object.",
                statusCode: statusCode,
                retryable: false,
                sensitiveValues: sensitiveValues);
        }
        AssertExactObjectKeys(item, AuditEventItemKeys, "AuditEventItem", statusCode, sensitiveValues);

        if (!item.TryGetProperty("event_id", out JsonElement idProp) ||
            idProp.ValueKind != JsonValueKind.Number ||
            !idProp.TryGetInt64(out long eventId) ||
            eventId < 0)
        {
            throw new HarnessTransportException(
                "AuditEventItem missing valid non-negative integer 'event_id'.",
                statusCode: statusCode,
                retryable: false,
                sensitiveValues: sensitiveValues);
        }

        var metadata = new Dictionary<string, object?>(StringComparer.Ordinal);
        if (item.TryGetProperty("metadata", out JsonElement metaProp) && metaProp.ValueKind != JsonValueKind.Null)
        {
            if (metaProp.ValueKind != JsonValueKind.Object)
            {
                throw new HarnessTransportException(
                    "AuditEventItem field 'metadata' must be a JSON object.",
                    statusCode: statusCode,
                    retryable: false,
                    sensitiveValues: sensitiveValues);
            }
            foreach (JsonProperty prop in metaProp.EnumerateObject())
            {
                metadata[prop.Name] = ConvertJsonMetadataValue(prop.Value);
            }
        }

        return new AuditEventItem(
            EventId: eventId,
            EventUuid: ReadRequiredServerIdentifier(item, "event_uuid", statusCode, sensitiveValues),
            OccurredAt: ReadRequiredServerIdentifier(item, "occurred_at", statusCode, sensitiveValues),
            Tenant: ReadRequiredServerIdentifier(item, "tenant", statusCode, sensitiveValues),
            ActorRole: ReadRequiredServerIdentifier(item, "actor_role", statusCode, sensitiveValues),
            EventType: ReadRequiredServerIdentifier(item, "event_type", statusCode, sensitiveValues),
            RunId: ReadOptionalServerIdentifier(item, "run_id", statusCode, sensitiveValues),
            ActionId: ReadOptionalServerIdentifier(item, "action_id", statusCode, sensitiveValues),
            Subject: ReadOptionalServerIdentifier(item, "subject", statusCode, sensitiveValues),
            PolicyVersion: ReadOptionalServerIdentifier(item, "policy_version", statusCode, sensitiveValues),
            EffectFingerprint: ReadOptionalServerIdentifier(item, "effect_fingerprint", statusCode, sensitiveValues),
            Outcome: ReadRequiredServerIdentifier(item, "outcome", statusCode, sensitiveValues),
            Metadata: metadata);
    }

    private static AuditEventListResponse ParseAuditEventListResponse(
        JsonElement root,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        AssertExactObjectKeys(root, AuditEventListResponseKeys, "AuditEventListResponse", statusCode, sensitiveValues);
        if (!root.TryGetProperty("items", out JsonElement itemsProp) || itemsProp.ValueKind != JsonValueKind.Array)
        {
            throw new HarnessTransportException(
                "AuditEventListResponse missing required array field 'items'.",
                statusCode: statusCode,
                retryable: false,
                sensitiveValues: sensitiveValues);
        }

        var items = new List<AuditEventItem>();
        foreach (JsonElement el in itemsProp.EnumerateArray())
        {
            items.Add(ParseAuditEventItem(el, statusCode, sensitiveValues));
        }

        long? nextSince = null;
        if (root.TryGetProperty("next_since_event_id", out JsonElement nextProp) && nextProp.ValueKind != JsonValueKind.Null)
        {
            if (nextProp.ValueKind != JsonValueKind.Number || !nextProp.TryGetInt64(out long val) || val < 0)
            {
                throw new HarnessTransportException(
                    "AuditEventListResponse field 'next_since_event_id' must be a non-negative integer or null.",
                    statusCode: statusCode,
                    retryable: false,
                    sensitiveValues: sensitiveValues);
            }
            nextSince = val;
        }

        return new AuditEventListResponse(items, nextSince);
    }

    private static HealthResponse ParseHealthResponse(
        JsonElement root,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        AssertExactObjectKeys(root, HealthResponseKeys, "HealthResponse", statusCode, sensitiveValues);

        string status = ReadRequiredServerIdentifier(root, "status", statusCode, sensitiveValues);
        string? role = ReadOptionalServerIdentifier(root, "role", statusCode, sensitiveValues);
        return new HealthResponse(Status: status, Role: role);
    }

    private static ReadinessResponse ParseReadinessResponse(
        JsonElement root,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        AssertExactObjectKeys(root, ReadinessResponseKeys, "ReadinessResponse", statusCode, sensitiveValues);

        string status = ReadRequiredServerIdentifier(root, "status", statusCode, sensitiveValues);
        return new ReadinessResponse(Status: status);
    }

    private static void AssertExactObjectKeys(
        JsonElement root,
        HashSet<string> allowedKeys,
        string schemaName,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        foreach (JsonProperty prop in root.EnumerateObject())
        {
            if (!allowedKeys.Contains(prop.Name))
            {
                throw new HarnessTransportException(
                    $"Unexpected field '{prop.Name}' in {schemaName}.",
                    statusCode: statusCode,
                    retryable: false,
                    sensitiveValues: sensitiveValues);
            }
        }
    }

    private static string ReadRequiredServerIdentifier(
        JsonElement root,
        string propertyName,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        if (!root.TryGetProperty(propertyName, out JsonElement prop) || prop.ValueKind != JsonValueKind.String)
        {
            throw new HarnessTransportException(
                $"Server response missing required string field '{propertyName}'.",
                statusCode: statusCode,
                retryable: false,
                sensitiveValues: sensitiveValues);
        }

        string? value = prop.GetString();
        if (!IsValidIdentifier(value))
        {
            throw new HarnessTransportException(
                $"Server response field '{propertyName}' failed identifier validation.",
                statusCode: statusCode,
                retryable: false,
                sensitiveValues: sensitiveValues);
        }

        return value!;
    }

    private static string? ReadOptionalServerIdentifier(
        JsonElement root,
        string propertyName,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        if (!root.TryGetProperty(propertyName, out JsonElement prop) || prop.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (prop.ValueKind != JsonValueKind.String)
        {
            throw new HarnessTransportException(
                $"Server response field '{propertyName}' must be a string or null.",
                statusCode: statusCode,
                retryable: false,
                sensitiveValues: sensitiveValues);
        }

        string? value = prop.GetString();
        if (!IsValidIdentifier(value))
        {
            throw new HarnessTransportException(
                $"Server response field '{propertyName}' failed identifier validation.",
                statusCode: statusCode,
                retryable: false,
                sensitiveValues: sensitiveValues);
        }

        return value;
    }

    private static string ReadRequiredServerActionStatus(
        JsonElement root,
        string propertyName,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        string status = ReadRequiredServerIdentifier(root, propertyName, statusCode, sensitiveValues);
        if (!ActionStatus.IsValid(status))
        {
            throw new HarnessTransportException(
                $"Server response contained unrecognized action status '{status}'.",
                statusCode: statusCode,
                retryable: false,
                sensitiveValues: sensitiveValues);
        }

        return status;
    }

    private static string ReadRequiredServerText(
        JsonElement root,
        string propertyName,
        int maxRunes,
        bool requireNonBlank,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        if (!root.TryGetProperty(propertyName, out JsonElement prop) || prop.ValueKind != JsonValueKind.String)
        {
            throw new HarnessTransportException(
                $"Server response missing required string field '{propertyName}'.",
                statusCode: statusCode,
                retryable: false,
                sensitiveValues: sensitiveValues);
        }

        string? value = prop.GetString();
        if (!IsValidText(value, maxRunes, requireNonBlank))
        {
            throw new HarnessTransportException(
                $"Server response field '{propertyName}' failed text bounds validation.",
                statusCode: statusCode,
                retryable: false,
                sensitiveValues: sensitiveValues);
        }

        return value!;
    }

    private static string? ReadOptionalServerText(
        JsonElement root,
        string propertyName,
        int maxRunes,
        bool requireNonBlank,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        if (!root.TryGetProperty(propertyName, out JsonElement prop) || prop.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (prop.ValueKind != JsonValueKind.String)
        {
            throw new HarnessTransportException(
                $"Server response field '{propertyName}' must be a string or null.",
                statusCode: statusCode,
                retryable: false,
                sensitiveValues: sensitiveValues);
        }

        string? value = prop.GetString();
        if (!IsValidText(value, maxRunes, requireNonBlank))
        {
            throw new HarnessTransportException(
                $"Server response field '{propertyName}' failed text bounds validation.",
                statusCode: statusCode,
                retryable: false,
                sensitiveValues: sensitiveValues);
        }

        return value;
    }

    private static bool ReadRequiredServerBoolean(
        JsonElement root,
        string propertyName,
        int statusCode,
        ReadOnlySpan<string?> sensitiveValues)
    {
        if (!root.TryGetProperty(propertyName, out JsonElement prop))
        {
            throw new HarnessTransportException(
                $"Server response missing required boolean field '{propertyName}'.",
                statusCode: statusCode,
                retryable: false,
                sensitiveValues: sensitiveValues);
        }

        return prop.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => throw new HarnessTransportException(
                $"Server response field '{propertyName}' must be a boolean.",
                statusCode: statusCode,
                retryable: false,
                sensitiveValues: sensitiveValues),
        };
    }

    private static HarnessTransportException ClassifyTransportException(
        Exception ex,
        int? statusCode,
        CancellationToken callerToken,
        CancellationToken timeoutToken,
        ReadOnlySpan<string?> sensitiveValues)
    {
        if (ex is OperationCanceledException)
        {
            if (callerToken.IsCancellationRequested)
            {
                return new HarnessTransportException(
                    "HTTPS request canceled.",
                    statusCode: statusCode,
                    retryable: true,
                    innerException: new OperationCanceledException("HTTPS request canceled.", callerToken),
                    sensitiveValues: sensitiveValues);
            }

            if (timeoutToken.IsCancellationRequested || ex.InnerException is TimeoutException)
            {
                return new HarnessTransportException(
                    "HTTPS request timed out.",
                    statusCode: statusCode,
                    retryable: true,
                    innerException: new TimeoutException("HTTPS request timed out."),
                    sensitiveValues: sensitiveValues);
            }

            return new HarnessTransportException(
                "HTTPS request canceled or timed out.",
                statusCode: statusCode,
                retryable: true,
                sensitiveValues: sensitiveValues);
        }

        if (ContainsAuthenticationException(ex))
        {
            return new HarnessTransportException(
                "TLS/mTLS handshake or certificate validation failed.",
                statusCode: statusCode,
                retryable: false,
                sensitiveValues: sensitiveValues);
        }

        if (ContainsTimeoutException(ex))
        {
            return new HarnessTransportException(
                "HTTPS connection timed out.",
                statusCode: statusCode,
                retryable: true,
                innerException: new TimeoutException("HTTPS connection timed out."),
                sensitiveValues: sensitiveValues);
        }

        int? resolvedStatus = statusCode;
        if (resolvedStatus is null && ex is HttpRequestException { StatusCode: HttpStatusCode httpStatus })
        {
            resolvedStatus = (int)httpStatus;
        }

        return new HarnessTransportException(
            "HTTPS transport communication failed.",
            statusCode: resolvedStatus,
            retryable: false,
            sensitiveValues: sensitiveValues);
    }

    private static bool ContainsAuthenticationException(Exception? ex)
    {
        for (Exception? current = ex; current is not null; current = current.InnerException)
        {
            if (current is AuthenticationException)
            {
                return true;
            }
        }
        return false;
    }

    private static bool ContainsTimeoutException(Exception? ex)
    {
        for (Exception? current = ex; current is not null; current = current.InnerException)
        {
            if (current is TimeoutException or SocketException { SocketErrorCode: SocketError.TimedOut })
            {
                return true;
            }
        }
        return false;
    }

    private static bool HasNoStoreCacheControl(HttpResponseMessage response)
    {
        if (response.Headers.CacheControl?.NoStore == true)
        {
            return true;
        }

        if (!response.Headers.TryGetValues("Cache-Control", out IEnumerable<string>? values))
        {
            return false;
        }

        foreach (string headerVal in values)
        {
            foreach (string directive in headerVal.Split(','))
            {
                ReadOnlySpan<char> trimmed = directive.AsSpan().Trim();
                int eqIdx = trimmed.IndexOf('=');
                ReadOnlySpan<char> token = eqIdx >= 0 ? trimmed[..eqIdx].Trim() : trimmed;
                if (token.Equals("no-store", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool TryGetNonBlankStringProperty(
        JsonElement obj,
        string propertyName,
        out string value)
    {
        if (obj.TryGetProperty(propertyName, out JsonElement el) && el.ValueKind == JsonValueKind.String)
        {
            string? str = el.GetString();
            if (!string.IsNullOrWhiteSpace(str))
            {
                value = str;
                return true;
            }
        }

        value = string.Empty;
        return false;
    }

    private static string DefaultErrorCodeForStatus(int statusCode) =>
        statusCode switch
        {
            400 => "bad_request",
            401 => "unauthorized",
            403 => "forbidden",
            404 => "not_found",
            409 => "conflict",
            413 => "payload_too_large",
            422 => "validation_error",
            429 => "rate_limited",
            502 => "bad_gateway",
            503 => "service_unavailable",
            504 => "gateway_timeout",
            _ => $"http_{statusCode}",
        };

    private static string DefaultErrorDetailForStatus(int statusCode) =>
        statusCode switch
        {
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            409 => "Conflict",
            413 => "Payload Too Large",
            422 => "Unprocessable Entity",
            429 => "Too Many Requests",
            500 => "Internal Server Error",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            _ => $"HTTP {statusCode}",
        };

    private static string?[] BuildSensitiveValues(string? bearerToken, string? payloadSecret)
    {
        if (!string.IsNullOrEmpty(bearerToken) && !string.IsNullOrEmpty(payloadSecret))
        {
            return [bearerToken, payloadSecret];
        }

        if (!string.IsNullOrEmpty(bearerToken))
        {
            return [bearerToken];
        }

        if (!string.IsNullOrEmpty(payloadSecret))
        {
            return [payloadSecret];
        }

        return [];
    }

    private static void ValidateBearerToken(string? token)
    {
        if (string.IsNullOrEmpty(token))
        {
            throw new HarnessConfigException(
                "Token returned by GetToken must be a non-empty ASCII string.",
                nameof(HarnessClientOptions.GetToken));
        }

        if (token.Length > MaxBearerTokenChars)
        {
            throw new HarnessConfigException(
                $"Token returned by GetToken exceeds {MaxBearerTokenChars} character limit.",
                nameof(HarnessClientOptions.GetToken));
        }

        for (int i = 0; i < token.Length; i++)
        {
            char c = token[i];
            if (c < 0x21 || c > 0x7E)
            {
                throw new HarnessConfigException(
                    "Token returned by GetToken must contain only visible ASCII characters without whitespace or control characters.",
                    nameof(HarnessClientOptions.GetToken));
            }
        }
    }

    private static void ValidateRequestIdentifier(string? value, string fieldName)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new HarnessValidationException($"{fieldName} must be a non-empty, non-blank string.", fieldName);
        }

        if (!TryCountRunes(value, out int runeCount))
        {
            throw new HarnessValidationException($"{fieldName} must be valid UTF-8 without unpaired surrogates.", fieldName);
        }

        if (runeCount > HarnessConstants.MaxIdentifierChars)
        {
            throw new HarnessValidationException(
                $"{fieldName} exceeds maximum length of {HarnessConstants.MaxIdentifierChars} characters.",
                fieldName);
        }

        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (c < 0x20 || c == 0x7F)
            {
                throw new HarnessValidationException($"{fieldName} must not contain control characters.", fieldName);
            }
        }
    }

    private static void ValidateRequestText(
        string? value,
        string fieldName,
        int maxRunes,
        bool requireNonBlank)
    {
        if (string.IsNullOrEmpty(value))
        {
            throw new HarnessValidationException($"{fieldName} must be a non-empty string.", fieldName);
        }

        if (requireNonBlank && string.IsNullOrWhiteSpace(value))
        {
            throw new HarnessValidationException($"{fieldName} must not be blank.", fieldName);
        }

        if (!TryCountRunes(value, out int runeCount))
        {
            throw new HarnessValidationException($"{fieldName} must be valid UTF-8 without unpaired surrogates.", fieldName);
        }

        if (value.Contains('\0', StringComparison.Ordinal))
        {
            throw new HarnessValidationException($"{fieldName} must not contain NUL characters.", fieldName);
        }

        if (runeCount > maxRunes)
        {
            throw new HarnessValidationException(
                $"{fieldName} exceeds maximum length of {maxRunes} characters.",
                fieldName);
        }
    }

    private static string ValidateAndEncodeActionId(string? actionId)
    {
        ValidateRequestIdentifier(actionId, "action_id");
        string id = actionId!;

        if (!string.Equals(id, id.Trim(), StringComparison.Ordinal))
        {
            throw new HarnessValidationException(
                "action_id must not have leading or trailing whitespace.",
                "action_id");
        }

        if (id is "." or ".." || id.Contains("..", StringComparison.Ordinal))
        {
            throw new HarnessValidationException(
                "action_id must not contain relative dot path segments.",
                "action_id");
        }

        if (id.IndexOfAny(['/', '\\', '?', '#']) >= 0)
        {
            throw new HarnessValidationException(
                "action_id must not contain path, query, or fragment delimiters.",
                "action_id");
        }

        if (id.Contains("%2f", StringComparison.OrdinalIgnoreCase) ||
            id.Contains("%5c", StringComparison.OrdinalIgnoreCase) ||
            id.Contains("%2e", StringComparison.OrdinalIgnoreCase) ||
            id.Contains("%00", StringComparison.OrdinalIgnoreCase))
        {
            throw new HarnessValidationException(
                "action_id must not contain percent-encoded path traversal sequences.",
                "action_id");
        }

        return Uri.EscapeDataString(id);
    }

    private static bool IsValidIdentifier(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        if (!TryCountRunes(value, out int runeCount) ||
            runeCount < 1 ||
            runeCount > HarnessConstants.MaxIdentifierChars)
        {
            return false;
        }

        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (c < 0x20 || c == 0x7F)
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsValidText(string? value, int maxRunes, bool requireNonBlank)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        if (requireNonBlank && string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        if (value.Contains('\0', StringComparison.Ordinal))
        {
            return false;
        }

        return TryCountRunes(value, out int runeCount) && runeCount >= 1 && runeCount <= maxRunes;
    }

    private static bool TryCountRunes(string value, out int runeCount)
    {
        runeCount = 0;
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (char.IsHighSurrogate(c))
            {
                if (i + 1 >= value.Length || !char.IsLowSurrogate(value[i + 1]))
                {
                    return false;
                }
                i++;
            }
            else if (char.IsLowSurrogate(c))
            {
                return false;
            }

            runeCount++;
        }

        return true;
    }

    private static void ValidateRawAuthorityPort(string authority)
    {
        string? portSegment = null;
        if (authority.StartsWith('['))
        {
            int closeBracket = authority.IndexOf(']');
            if (closeBracket <= 1)
            {
                throw new HarnessConfigException(
                    "BaseUrl contains an invalid IPv6 host literal.",
                    nameof(HarnessClientOptions.BaseUrl));
            }

            string rest = authority[(closeBracket + 1)..];
            if (rest.Length > 0)
            {
                if (!rest.StartsWith(':'))
                {
                    throw new HarnessConfigException(
                        "BaseUrl contains an invalid host authority.",
                        nameof(HarnessClientOptions.BaseUrl));
                }
                portSegment = rest[1..];
            }
        }
        else
        {
            if (authority.Contains('[', StringComparison.Ordinal) ||
                authority.Contains(']', StringComparison.Ordinal))
            {
                throw new HarnessConfigException(
                    "BaseUrl contains malformed IPv6 brackets.",
                    nameof(HarnessClientOptions.BaseUrl));
            }

            int colonIdx = authority.IndexOf(':');
            if (colonIdx >= 0)
            {
                if (colonIdx == 0)
                {
                    throw new HarnessConfigException(
                        "BaseUrl must include a non-empty host.",
                        nameof(HarnessClientOptions.BaseUrl));
                }

                if (authority.IndexOf(':', colonIdx + 1) >= 0)
                {
                    throw new HarnessConfigException(
                        "IPv6 host literal in BaseUrl must be enclosed in brackets.",
                        nameof(HarnessClientOptions.BaseUrl));
                }

                portSegment = authority[(colonIdx + 1)..];
            }
        }

        if (portSegment is not null)
        {
            if (portSegment.Length == 0)
            {
                throw new HarnessConfigException(
                    "BaseUrl contains an empty TCP port.",
                    nameof(HarnessClientOptions.BaseUrl));
            }

            for (int i = 0; i < portSegment.Length; i++)
            {
                if (!char.IsAsciiDigit(portSegment[i]))
                {
                    throw new HarnessConfigException(
                        "BaseUrl contains a non-numeric TCP port.",
                        nameof(HarnessClientOptions.BaseUrl));
                }
            }

            if (!int.TryParse(portSegment, NumberStyles.None, CultureInfo.InvariantCulture, out int port) ||
                port < 1 ||
                port > 65535)
            {
                throw new HarnessConfigException(
                    "BaseUrl TCP port must be between 1 and 65535.",
                    nameof(HarnessClientOptions.BaseUrl));
            }
        }
    }

    private static void ValidateRawBasePath(string rawPath)
    {
        if (rawPath.Contains("%2e", StringComparison.OrdinalIgnoreCase) ||
            rawPath.Contains("%2f", StringComparison.OrdinalIgnoreCase) ||
            rawPath.Contains("%5c", StringComparison.OrdinalIgnoreCase) ||
            rawPath.Contains("%00", StringComparison.OrdinalIgnoreCase))
        {
            throw new HarnessConfigException(
                "BaseUrl path must not contain percent-encoded dot or separator segments.",
                nameof(HarnessClientOptions.BaseUrl));
        }

        foreach (string segment in rawPath.Split('/'))
        {
            if (segment is "." or "..")
            {
                throw new HarnessConfigException(
                    "BaseUrl path must not contain '.' or '..' segments.",
                    nameof(HarnessClientOptions.BaseUrl));
            }
        }
    }

    private static bool IsPlaceholderHost(string hostNorm)
    {
        if (PlaceholderHosts.Contains(hostNorm) ||
            hostNorm.EndsWith(".invalid", StringComparison.Ordinal))
        {
            return true;
        }

        foreach (string label in hostNorm.Split('.'))
        {
            if (PlaceholderLabels.Contains(label))
            {
                return true;
            }
        }

        return false;
    }

    private static X509Certificate2Collection LoadCustomCaBundle(string caPem)
    {
        if (string.IsNullOrWhiteSpace(caPem))
        {
            throw new HarnessConfigException(
                "CaPem must not be empty or whitespace.",
                nameof(HarnessClientOptions.CaPem));
        }

        ReadOnlySpan<char> remaining = caPem.AsSpan();
        int certBlocks = 0;
        while (PemEncoding.TryFind(remaining, out PemFields fields))
        {
            ReadOnlySpan<char> label = remaining[fields.Label];
            if (!label.Equals("CERTIFICATE", StringComparison.Ordinal))
            {
                throw new HarnessConfigException(
                    "CaPem must contain only CERTIFICATE PEM blocks.",
                    nameof(HarnessClientOptions.CaPem));
            }

            certBlocks++;
            remaining = remaining[fields.Location.End..];
        }

        if (certBlocks == 0)
        {
            throw new HarnessConfigException(
                "CaPem did not contain any PEM-encoded X.509 certificates.",
                nameof(HarnessClientOptions.CaPem));
        }

        var collection = new X509Certificate2Collection();
        try
        {
            collection.ImportFromPem(caPem);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or FormatException)
        {
            DisposeCertificates(collection);
            throw new HarnessConfigException(
                "Failed to parse X.509 certificate bundle from CaPem.",
                nameof(HarnessClientOptions.CaPem));
        }

        if (collection.Count != certBlocks)
        {
            DisposeCertificates(collection);
            throw new HarnessConfigException(
                "CaPem contained unreadable X.509 certificate entries.",
                nameof(HarnessClientOptions.CaPem));
        }

        return collection;
    }

    private static X509Certificate2 LoadMtlsClientCertificate(string certPem, string keyPem)
    {
        if (string.IsNullOrWhiteSpace(certPem) || string.IsNullOrWhiteSpace(keyPem))
        {
            throw new HarnessConfigException(
                "ClientCertPem and ClientKeyPem must be non-empty PEM strings.",
                "ClientCertPem/ClientKeyPem");
        }

        try
        {
            using X509Certificate2 ephemeral = X509Certificate2.CreateFromPem(certPem, keyPem);
            byte[] pfxBytes = ephemeral.Export(X509ContentType.Pkcs12);
            try
            {
                return X509CertificateLoader.LoadPkcs12(pfxBytes, password: null);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pfxBytes);
            }
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or FormatException)
        {
            throw new HarnessConfigException(
                "Invalid client certificate or private key PEM for mutual TLS.",
                "ClientCertPem/ClientKeyPem");
        }
    }

    private static void DisposeCertificates(X509Certificate2Collection collection)
    {
        foreach (X509Certificate2 cert in collection)
        {
            cert.Dispose();
        }
    }
}
