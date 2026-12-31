package io.aiharness.sdk;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;

/**
 * Hardened, zero-external-runtime-dependency Java 21 HTTPS / mutual-TLS client
 * for the AI Harness Platform (Release 1).
 */
public final class HarnessClient implements AutoCloseable {

    private static final int MAX_ERROR_BODY_BYTES = 64 * 1024;
    private static final int MAX_BEARER_TOKEN_CHARS = 16 * 1024;
    private static final char[] HEX_UPPER = "0123456789ABCDEF".toCharArray();
    private static final byte[] KEY_MATCH_PROBE = "AI-HARNESS-MTLS1".getBytes(StandardCharsets.US_ASCII);

    private static final Set<String> PLACEHOLDER_HOSTS = Set.of(
            "example.invalid",
            "invalid",
            "replace-me",
            "replace_me",
            "placeholder",
            "todo",
            "changeme",
            "tbd");

    private static final Set<String> PLACEHOLDER_LABELS = Set.of(
            "replace-me",
            "replace_me",
            "placeholder",
            "todo",
            "changeme");

    private static final Set<String> INFERENCE_RESPONSE_KEYS = Set.of(
            "run_id",
            "route",
            "output",
            "policy_version",
            "provider",
            "model",
            "region",
            "data_classification",
            "cached");

    private static final Set<String> ACTION_PROPOSAL_RESPONSE_KEYS = Set.of(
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
            "created_at");

    private static final Set<String> ACTION_INSPECTION_RESPONSE_KEYS = Set.of(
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
            "updated_at");

    private static final Set<String> ACTION_REVIEW_RESPONSE_KEYS = Set.of(
            "action_id",
            "status",
            "reviewer",
            "policy_version",
            "effect_fingerprint",
            "reviewed_at");

    private static final Set<String> ACTION_SUMMARY_ITEM_KEYS = Set.of(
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
            "updated_at");

    private static final Set<String> ACTION_LIST_RESPONSE_KEYS = Set.of(
            "items",
            "next_cursor");

    private static final Set<String> ACTION_RESOLVE_RESPONSE_KEYS = Set.of(
            "action_id",
            "status",
            "manual_resolver_1",
            "manual_resolver_2",
            "receipt_id",
            "resolution_note",
            "awaiting_second_operator",
            "updated_at");

    private static final Set<String> AUDIT_EVENT_ITEM_KEYS = Set.of(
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
            "metadata");

    private static final Set<String> AUDIT_EVENT_LIST_RESPONSE_KEYS = Set.of(
            "items",
            "next_since_event_id");

    private static final Set<String> HEALTH_RESPONSE_KEYS = Set.of(
            "status",
            "role");

    private static final Set<String> READINESS_RESPONSE_KEYS = Set.of(
            "status");

    private static final ProxySelector NO_PROXY_SELECTOR = new ProxySelector() {
        @Override
        public List<Proxy> select(URI uri) {
            if (uri == null) {
                throw new IllegalArgumentException("URI must not be null.");
            }
            return List.of(Proxy.NO_PROXY);
        }

        @Override
        public void connectFailed(URI uri, SocketAddress sa, IOException ioe) {
            // Direct connections only; ambient HTTP(S) proxies are explicitly ignored.
        }
    };

    private final String baseUrl;
    private final TokenProvider tokenProvider;
    private final Duration timeout;
    private final int maxResponseBytes;
    private final boolean requireNoStore;
    private final HttpClient httpClient;
    private final AtomicBoolean closed = new AtomicBoolean(false);

    /**
     * Constructs a new {@link HarnessClient} enforcing TLS 1.2/1.3, optional custom CA pinning,
     * optional mutual-TLS PKCS#8 client authentication, disabled proxies, disabled redirects,
     * identity content encoding, bounded streaming reads, and zero automatic retries.
     */
    public HarnessClient(HarnessClientConfig config) {
        if (config == null) {
            throw new HarnessConfigException("HarnessClientConfig must not be null.", "config");
        }

        this.baseUrl = validateHttpsBaseUrl(config.baseUrl());
        this.tokenProvider = config.tokenProvider();
        this.timeout = config.timeout();
        this.maxResponseBytes = config.maxResponseBytes();
        this.requireNoStore = config.requireNoStore();

        SSLContext sslContext = buildSslContext(
                config.caPem(),
                config.clientCertPem(),
                config.clientKeyPem());

        SSLParameters sslParams = sslContext.getDefaultSSLParameters();
        sslParams.setProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
        sslParams.setEndpointIdentificationAlgorithm("HTTPS");

        this.httpClient = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .proxy(NO_PROXY_SELECTOR)
                .connectTimeout(config.connectTimeout())
                .sslContext(sslContext)
                .sslParameters(sslParams)
                .build();
    }

    /**
     * Returns the validated, normalized {@code https://} base URL (without trailing slash).
     */
    public String baseUrl() {
        return baseUrl;
    }

    /**
     * Validates and normalizes an AI Harness {@code https://} base URL.
     * Rejects plain {@code http://} (including loopback), embedded credentials ({@code @}),
     * fragments ({@code #}), query strings ({@code ?}), whitespace/control characters,
     * backslashes, invalid TCP ports, dot segments, and placeholder hosts.
     * Permits {@code https://127.0.0.1} and {@code https://localhost}.
     */
    public static String validateHttpsBaseUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new HarnessConfigException("baseUrl must be a non-empty HTTPS URL string.", "baseUrl");
        }
        if (countCodePointsStrict(rawUrl) < 0) {
            throw new HarnessConfigException("baseUrl contains invalid UTF-16 surrogate characters.", "baseUrl");
        }

        for (int i = 0; i < rawUrl.length(); i++) {
            char ch = rawUrl.charAt(i);
            if (ch <= 0x20 || ch == 0x7F || Character.isISOControl(ch) || Character.isWhitespace(ch)) {
                throw new HarnessConfigException(
                        "baseUrl must not contain whitespace or control characters.",
                        "baseUrl");
            }
        }

        if (rawUrl.indexOf('\\') >= 0) {
            throw new HarnessConfigException("baseUrl must not contain backslash characters.", "baseUrl");
        }
        if (rawUrl.indexOf('#') >= 0) {
            throw new HarnessConfigException("baseUrl must not contain a URL fragment.", "baseUrl");
        }
        if (rawUrl.indexOf('?') >= 0) {
            throw new HarnessConfigException("baseUrl must not contain query parameters.", "baseUrl");
        }

        int schemeSep = rawUrl.indexOf("://");
        if (schemeSep <= 0) {
            throw new HarnessConfigException("baseUrl must use https:// scheme.", "baseUrl");
        }

        String rawScheme = rawUrl.substring(0, schemeSep).toLowerCase(Locale.ROOT);
        if ("http".equals(rawScheme)) {
            throw new HarnessConfigException(
                    "baseUrl must use https://; plain http:// is prohibited.",
                    "baseUrl");
        }
        if (!"https".equals(rawScheme)) {
            throw new HarnessConfigException("baseUrl must use https:// scheme.", "baseUrl");
        }

        String afterScheme = rawUrl.substring(schemeSep + 3);
        int slashIdx = afterScheme.indexOf('/');
        String authority = slashIdx >= 0 ? afterScheme.substring(0, slashIdx) : afterScheme;

        if (authority.isEmpty()) {
            throw new HarnessConfigException("baseUrl must include a non-empty host.", "baseUrl");
        }
        if (authority.indexOf('@') >= 0) {
            throw new HarnessConfigException("baseUrl must not embed credentials.", "baseUrl");
        }

        String rawBareHost = validateRawAuthorityHostAndPort(authority);
        String hostNorm = stripTrailingDots(rawBareHost.toLowerCase(Locale.ROOT));
        if (hostNorm.isEmpty()) {
            throw new HarnessConfigException("baseUrl must include a valid host.", "baseUrl");
        }
        if (isPlaceholderHost(hostNorm)) {
            throw new HarnessConfigException("baseUrl uses an unconfigured placeholder host.", "baseUrl");
        }

        if (slashIdx >= 0) {
            String rawPath = afterScheme.substring(slashIdx);
            validateRawBasePath(rawPath);
        }

        final URI uri;
        try {
            uri = new URI(rawUrl);
        } catch (URISyntaxException ex) {
            // Never attach URISyntaxException directly because it embeds the raw input string.
            throw new HarnessConfigException("baseUrl is not a valid absolute HTTPS URL.", "baseUrl");
        }

        if (!"https".equalsIgnoreCase(uri.getScheme())) {
            throw new HarnessConfigException("baseUrl must use https:// scheme.", "baseUrl");
        }
        if (uri.getRawUserInfo() != null) {
            throw new HarnessConfigException("baseUrl must not embed credentials.", "baseUrl");
        }
        if (uri.getRawQuery() != null) {
            throw new HarnessConfigException("baseUrl must not contain query parameters.", "baseUrl");
        }
        if (uri.getRawFragment() != null) {
            throw new HarnessConfigException("baseUrl must not contain a URL fragment.", "baseUrl");
        }
        String parsedHost = uri.getHost();
        if (parsedHost == null || parsedHost.isEmpty()) {
            throw new HarnessConfigException("baseUrl must include a valid host.", "baseUrl");
        }

        String normHost = parsedHost.toLowerCase(Locale.ROOT);
        int port = uri.getPort();
        String origin = port > 0 ? ("https://" + normHost + ":" + port) : ("https://" + normHost);
        String rawUriPath = uri.getRawPath();
        String cleanPath = (rawUriPath == null || rawUriPath.isEmpty() || "/".equals(rawUriPath))
                ? ""
                : stripTrailingSlashes(rawUriPath);

        return origin + cleanPath;
    }

    /**
     * Executes {@code POST /v1/inference} for synchronous governed {@code knowledge.v1} inference.
     */
    public HarnessModels.InferenceResponse infer(HarnessModels.InferenceRequest req) {
        ensureOpen();
        if (req == null) {
            throw new HarnessValidationException("InferenceRequest must not be null.", "req");
        }

        validateRequestIdentifier(req.runId(), "run_id");
        if (!HarnessConstants.KNOWLEDGE_ROUTE.equals(req.route())) {
            throw new HarnessValidationException(
                    "route must equal '" + HarnessConstants.KNOWLEDGE_ROUTE + "'.",
                    "route");
        }
        validateRequestText(req.prompt(), "prompt", HarnessConstants.MAX_PROMPT_CHARS, true);

        Map<String, Object> body = new LinkedHashMap<>(4);
        body.put("run_id", req.runId());
        body.put("route", req.route());
        body.put("prompt", req.prompt());
        byte[] payloadBytes = StrictJson.serializeBounded(body, HarnessConstants.MAX_REQUEST_BYTES);

        RawResponse resp = sendJson(
                "POST",
                "/v1/inference",
                payloadBytes,
                true,
                req.prompt(),
                200);

        Map<String, Object> root = parseServerJsonObject(resp.rawBody(), resp.statusCode(), resp.sensitiveValues());
        return parseInferenceResponse(root, resp.statusCode(), resp.sensitiveValues());
    }

    /**
     * Executes {@code POST /v1/actions} to propose a governed {@code helpdesk.internal_note.v1} write action.
     * Sets {@code created = true} on HTTP 201 Created and {@code created = false} on HTTP 200 OK idempotent replay.
     */
    public HarnessModels.ActionProposalResponse proposeAction(HarnessModels.ActionProposalRequest req) {
        ensureOpen();
        if (req == null) {
            throw new HarnessValidationException("ActionProposalRequest must not be null.", "req");
        }

        validateRequestIdentifier(req.runId(), "run_id");
        validateRequestIdentifier(req.idempotencyKey(), "idempotency_key");
        if (!HarnessConstants.INTERNAL_NOTE_ACTION.equals(req.actionType())) {
            throw new HarnessValidationException(
                    "action_type must equal '" + HarnessConstants.INTERNAL_NOTE_ACTION + "'.",
                    "action_type");
        }
        validateRequestIdentifier(req.targetId(), "target_id");
        validateRequestIdentifier(req.ticketRevision(), "ticket_revision");
        validateRequestText(req.note(), "note", HarnessConstants.MAX_NOTE_CHARS, true);

        Map<String, Object> body = new LinkedHashMap<>(8);
        body.put("run_id", req.runId());
        body.put("idempotency_key", req.idempotencyKey());
        body.put("action_type", req.actionType());
        body.put("target_id", req.targetId());
        body.put("ticket_revision", req.ticketRevision());
        body.put("note", req.note());
        byte[] payloadBytes = StrictJson.serializeBounded(body, HarnessConstants.MAX_REQUEST_BYTES);

        RawResponse resp = sendJson(
                "POST",
                "/v1/actions",
                payloadBytes,
                true,
                req.note(),
                201,
                200);

        Map<String, Object> root = parseServerJsonObject(resp.rawBody(), resp.statusCode(), resp.sensitiveValues());
        return parseActionProposalResponse(root, resp.statusCode(), resp.sensitiveValues());
    }

    /**
     * Executes {@code GET /v1/actions/{action_id}} to inspect a governed action proposal,
     * decrypted note, and cryptographic binding metadata.
     */
    public HarnessModels.ActionInspectionResponse inspectAction(String actionId) {
        ensureOpen();
        String encodedId = validateAndEncodeActionId(actionId);
        String path = "/v1/actions/" + encodedId;

        RawResponse resp = sendJson(
                "GET",
                path,
                null,
                true,
                null,
                200);

        Map<String, Object> root = parseServerJsonObject(resp.rawBody(), resp.statusCode(), resp.sensitiveValues());
        return parseActionInspectionResponse(root, resp.statusCode(), resp.sensitiveValues());
    }

    /**
     * Executes {@code POST /v1/actions/{action_id}/reviews} to submit an independent
     * approval or rejection bound to {@code effect_fingerprint} and {@code policy_version}.
     */
    public HarnessModels.ActionReviewResponse reviewAction(String actionId, HarnessModels.ActionReviewRequest req) {
        ensureOpen();
        String encodedId = validateAndEncodeActionId(actionId);
        if (req == null) {
            throw new HarnessValidationException("ActionReviewRequest must not be null.", "req");
        }
        if (req.decision() == null) {
            throw new HarnessValidationException("decision must be 'approve' or 'reject'.", "decision");
        }
        validateRequestIdentifier(req.effectFingerprint(), "effect_fingerprint");
        validateRequestIdentifier(req.policyVersion(), "policy_version");
        if (req.reason() != null) {
            validateRequestText(req.reason(), "reason", HarnessConstants.MAX_REASON_CHARS, true);
        }

        Map<String, Object> body = new LinkedHashMap<>(4);
        body.put("decision", req.decision().wireValue());
        body.put("effect_fingerprint", req.effectFingerprint());
        body.put("policy_version", req.policyVersion());
        if (req.reason() != null) {
            body.put("reason", req.reason());
        }
        byte[] payloadBytes = StrictJson.serializeBounded(body, HarnessConstants.MAX_REQUEST_BYTES);

        String path = "/v1/actions/" + encodedId + "/reviews";
        RawResponse resp = sendJson(
                "POST",
                path,
                payloadBytes,
                true,
                req.reason(),
                200);

        Map<String, Object> root = parseServerJsonObject(resp.rawBody(), resp.statusCode(), resp.sensitiveValues());
        return parseActionReviewResponse(root, resp.statusCode(), resp.sensitiveValues());
    }

    /**
     * Executes {@code GET /v1/actions} (Reviewer Inbox; never returns decrypted notes).
     */
    public HarnessModels.ActionListResponse listActions(HarnessModels.ListActionsOptions options) {
        ensureOpen();
        List<String> queryParts = new ArrayList<>(3);
        if (options != null) {
            if (options.status() != null) {
                queryParts.add("status=" + encodeRfc3986PathSegment(options.status().wireValue()));
            }
            if (options.limit() != null) {
                int limit = options.limit().intValue();
                if (limit < 1 || limit > 200) {
                    throw new HarnessValidationException("limit must be between 1 and 200.", "limit");
                }
                queryParts.add("limit=" + limit);
            }
            if (options.cursor() != null) {
                validateRequestIdentifier(options.cursor(), "cursor");
                queryParts.add("cursor=" + encodeRfc3986PathSegment(options.cursor()));
            }
        }
        String path = queryParts.isEmpty() ? "/v1/actions" : "/v1/actions?" + String.join("&", queryParts);
        RawResponse resp = sendJson("GET", path, null, true, null, 200);
        Map<String, Object> root = parseServerJsonObject(resp.rawBody(), resp.statusCode(), resp.sensitiveValues());
        return parseActionListResponse(root, resp.statusCode(), resp.sensitiveValues());
    }

    /**
     * Executes {@code POST /v1/actions/{action_id}/resolve} for dual-control manual resolution.
     */
    public HarnessModels.ActionResolveResponse resolveManualAction(
            String actionId,
            HarnessModels.ActionResolveRequest req) {
        ensureOpen();
        String encodedId = validateAndEncodeActionId(actionId);
        if (req == null) {
            throw new HarnessValidationException("ActionResolveRequest must not be null.", "req");
        }
        if (req.outcome() == null) {
            throw new HarnessValidationException(
                    "outcome must be 'confirmed_applied' or 'confirmed_not_applied'.",
                    "outcome");
        }
        validateRequestIdentifier(req.effectFingerprint(), "effect_fingerprint");
        if (req.receiptId() != null) {
            validateRequestIdentifier(req.receiptId(), "receipt_id");
        }
        validateRequestText(req.resolutionNote(), "resolution_note", HarnessConstants.MAX_REASON_CHARS, true);

        Map<String, Object> body = new LinkedHashMap<>(4);
        body.put("outcome", req.outcome().wireValue());
        body.put("effect_fingerprint", req.effectFingerprint());
        if (req.receiptId() != null) {
            body.put("receipt_id", req.receiptId());
        }
        body.put("resolution_note", req.resolutionNote());
        byte[] payloadBytes = StrictJson.serializeBounded(body, HarnessConstants.MAX_REQUEST_BYTES);

        String path = "/v1/actions/" + encodedId + "/resolve";
        RawResponse resp = sendJson("POST", path, payloadBytes, true, req.resolutionNote(), 200);
        Map<String, Object> root = parseServerJsonObject(resp.rawBody(), resp.statusCode(), resp.sensitiveValues());
        return parseActionResolveResponse(root, resp.statusCode(), resp.sensitiveValues());
    }

    /**
     * Executes {@code GET /v1/audit-events} for tenant-scoped paged append-only audit events.
     */
    public HarnessModels.AuditEventListResponse listAuditEvents(HarnessModels.ListAuditEventsOptions options) {
        ensureOpen();
        List<String> queryParts = new ArrayList<>(3);
        if (options != null) {
            if (options.sinceEventId() != null) {
                long since = options.sinceEventId().longValue();
                if (since < 0L) {
                    throw new HarnessValidationException("since_event_id must be non-negative.", "since_event_id");
                }
                queryParts.add("since_event_id=" + since);
            }
            if (options.limit() != null) {
                int limit = options.limit().intValue();
                if (limit < 1 || limit > 500) {
                    throw new HarnessValidationException("limit must be between 1 and 500.", "limit");
                }
                queryParts.add("limit=" + limit);
            }
            if (options.actionId() != null) {
                validateRequestIdentifier(options.actionId(), "action_id");
                queryParts.add("action_id=" + encodeRfc3986PathSegment(options.actionId()));
            }
        }
        String path = queryParts.isEmpty() ? "/v1/audit-events" : "/v1/audit-events?" + String.join("&", queryParts);
        RawResponse resp = sendJson("GET", path, null, true, null, 200);
        Map<String, Object> root = parseServerJsonObject(resp.rawBody(), resp.statusCode(), resp.sensitiveValues());
        return parseAuditEventListResponse(root, resp.statusCode(), resp.sensitiveValues());
    }

    /**
     * Executes {@code GET /healthz} liveness probe (independent of database readiness).
     */
    public HarnessModels.HealthResponse healthz() {
        ensureOpen();
        RawResponse resp = sendJson(
                "GET",
                "/healthz",
                null,
                false,
                null,
                200);

        Map<String, Object> root = parseServerJsonObject(resp.rawBody(), resp.statusCode(), resp.sensitiveValues());
        return parseHealthResponse(root, resp.statusCode(), resp.sensitiveValues());
    }

    /**
     * Executes {@code GET /readyz} database readiness probe.
     */
    public HarnessModels.ReadinessResponse readyz() {
        ensureOpen();
        RawResponse resp = sendJson(
                "GET",
                "/readyz",
                null,
                false,
                null,
                200);

        Map<String, Object> root = parseServerJsonObject(resp.rawBody(), resp.statusCode(), resp.sensitiveValues());
        return parseReadinessResponse(root, resp.statusCode(), resp.sensitiveValues());
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        httpClient.shutdown();
        try {
            if (!httpClient.awaitTermination(Duration.ofMillis(500))) {
                httpClient.shutdownNow();
            }
        } catch (InterruptedException ie) {
            httpClient.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    private void ensureOpen() {
        if (closed.get()) {
            throw new IllegalStateException("HarnessClient has already been closed.");
        }
    }

    private record RawResponse(byte[] rawBody, int statusCode, List<String> sensitiveValues) {
    }

    private RawResponse sendJson(
            String method,
            String relativePath,
            byte[] bodyBytes,
            boolean isProtected,
            String payloadSecret,
            int... expectedStatuses) {
        if (!relativePath.startsWith("/") || relativePath.startsWith("//")) {
            throw new HarnessValidationException("Request path must start with a single '/'.", "path");
        }

        List<String> initialSecrets = payloadSecret != null && !payloadSecret.isEmpty()
                ? List.of(payloadSecret)
                : List.of();

        if (Thread.currentThread().isInterrupted()) {
            throw new HarnessTransportException(
                    "HTTPS request interrupted before transmission.",
                    null,
                    true,
                    new InterruptedException("Thread interrupted before transmission."),
                    initialSecrets);
        }

        String bearerToken = null;
        if (isProtected) {
            if (tokenProvider == null) {
                throw new HarnessConfigException(
                        "tokenProvider is required for protected /v1/ operations.",
                        "tokenProvider");
            }
            final String acquiredToken;
            try {
                acquiredToken = tokenProvider.getToken();
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                throw new HarnessTransportException(
                        "Token acquisition interrupted.",
                        null,
                        true,
                        ie,
                        initialSecrets);
            } catch (HarnessConfigException hce) {
                throw hce;
            } catch (Exception ex) {
                throw new HarnessConfigException(
                        "tokenProvider failed to supply a valid Bearer token.",
                        "tokenProvider");
            }
            validateBearerToken(acquiredToken);
            bearerToken = acquiredToken;
        }

        List<String> sensitiveValues = buildSensitiveValues(bearerToken, payloadSecret);

        URI requestUri = URI.create(baseUrl + relativePath);
        HttpRequest.Builder reqBuilder = HttpRequest.newBuilder(requestUri)
                .timeout(timeout)
                .header("Accept", "application/json")
                .header("Accept-Encoding", "identity");

        if (isProtected && bearerToken != null) {
            reqBuilder.header("Authorization", "Bearer " + bearerToken);
        }

        if (bodyBytes != null) {
            reqBuilder.header("Content-Type", "application/json");
            reqBuilder.method(method, HttpRequest.BodyPublishers.ofByteArray(bodyBytes));
        } else {
            reqBuilder.method(method, HttpRequest.BodyPublishers.noBody());
        }

        HttpRequest httpRequest = reqBuilder.build();

        // Single execution only — zero automatic retries.
        final HttpResponse<InputStream> response;
        try {
            response = httpClient.send(httpRequest, HttpResponse.BodyHandlers.ofInputStream());
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            throw new HarnessTransportException(
                    "HTTPS request interrupted.",
                    null,
                    true,
                    ie,
                    sensitiveValues);
        } catch (Exception ex) {
            throw classifyTransportException(ex, null, sensitiveValues);
        }

        try (InputStream bodyStream = response.body()) {
            int statusCode = response.statusCode();

            if (response.sslSession().isEmpty()) {
                throw new HarnessTransportException(
                        "Plain HTTP response rejected; TLS session missing.",
                        statusCode,
                        false,
                        null,
                        sensitiveValues);
            }

            if (statusCode >= 300 && statusCode < 400) {
                throw new HarnessTransportException(
                        "HTTP redirect status " + statusCode + " rejected.",
                        statusCode,
                        false,
                        null,
                        sensitiveValues);
            }

            if (hasNonIdentityContentEncoding(response.headers())) {
                throw new HarnessTransportException(
                        "Compressed HTTP response rejected; Content-Encoding must be identity.",
                        statusCode,
                        false,
                        null,
                        sensitiveValues);
            }

            if (statusCode < 200 || statusCode >= 300) {
                throw readAndParseApiError(bodyStream, statusCode, sensitiveValues);
            }

            if (!containsStatus(expectedStatuses, statusCode)) {
                throw new HarnessTransportException(
                        "Unexpected 2xx HTTP status " + statusCode + ".",
                        statusCode,
                        false,
                        null,
                        sensitiveValues);
            }

            if (isProtected && requireNoStore && !hasNoStoreCacheControl(response.headers())) {
                throw new HarnessTransportException(
                        "Protected /v1/ response missing required Cache-Control: no-store directive.",
                        statusCode,
                        false,
                        null,
                        sensitiveValues);
            }

            checkDeclaredContentLength(response.headers(), statusCode, sensitiveValues);

            byte[] rawBody = readBoundedResponseBody(bodyStream, statusCode, maxResponseBytes, sensitiveValues);
            return new RawResponse(rawBody, statusCode, sensitiveValues);
        } catch (HarnessException he) {
            throw he;
        } catch (Exception ex) {
            throw classifyTransportException(ex, response.statusCode(), sensitiveValues);
        }
    }

    private static void checkDeclaredContentLength(
            HttpHeaders headers,
            int statusCode,
            Collection<String> sensitiveValues) {
        List<String> values = headers.allValues("Content-Length");
        for (String rawLen : values) {
            String trimmed = rawLen.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            final long declared;
            try {
                declared = Long.parseLong(trimmed);
            } catch (NumberFormatException ex) {
                throw new HarnessTransportException(
                        "Malformed Content-Length header in HTTP response.",
                        statusCode,
                        false,
                        null,
                        sensitiveValues);
            }
            if (declared < 0) {
                throw new HarnessTransportException(
                        "Negative Content-Length header in HTTP response.",
                        statusCode,
                        false,
                        null,
                        sensitiveValues);
            }
            // Note: actual cap comparison is performed by caller or against declared length below.
        }
    }

    private void checkDeclaredContentLength(
            HttpHeaders headers,
            int statusCode,
            List<String> sensitiveValues) {
        checkDeclaredContentLength(headers, statusCode, (Collection<String>) sensitiveValues);
        for (String rawLen : headers.allValues("Content-Length")) {
            String trimmed = rawLen.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            long declared = Long.parseLong(trimmed);
            if (declared > maxResponseBytes) {
                throw new HarnessTransportException(
                        "Response Content-Length (" + declared + " bytes) exceeds " + maxResponseBytes + " byte limit.",
                        statusCode,
                        false,
                        null,
                        sensitiveValues);
            }
        }
    }

    private static byte[] readBoundedResponseBody(
            InputStream stream,
            int statusCode,
            int maxBytes,
            Collection<String> sensitiveValues) {
        if (stream == null) {
            return new byte[0];
        }
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(maxBytes, 4096));
            byte[] chunk = new byte[8192];
            int totalRead = 0;

            while (true) {
                int readLen = Math.min(chunk.length, (maxBytes + 1) - totalRead);
                int n = stream.read(chunk, 0, readLen);
                if (n < 0) {
                    break;
                }
                if (n == 0) {
                    continue;
                }
                totalRead += n;
                if (totalRead > maxBytes) {
                    throw new HarnessTransportException(
                            "Response body exceeds " + maxBytes + " byte limit.",
                            statusCode,
                            false,
                            null,
                            sensitiveValues);
                }
                out.write(chunk, 0, n);
            }
            return out.toByteArray();
        } catch (HarnessException he) {
            throw he;
        } catch (Exception ex) {
            throw classifyTransportException(ex, statusCode, sensitiveValues);
        }
    }

    private HarnessApiException readAndParseApiError(
            InputStream stream,
            int statusCode,
            Collection<String> sensitiveValues) {
        int capBytes = Math.min(maxResponseBytes, MAX_ERROR_BODY_BYTES);
        String defaultCode = defaultErrorCodeForStatus(statusCode);
        String defaultDetail = defaultErrorDetailForStatus(statusCode);

        if (stream == null) {
            return new HarnessApiException(statusCode, defaultCode, defaultDetail, sensitiveValues);
        }

        final byte[] rawError;
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream(1024);
            byte[] chunk = new byte[4096];
            int total = 0;
            boolean tooLarge = false;

            while (true) {
                int readLen = Math.min(chunk.length, (capBytes + 1) - total);
                int n = stream.read(chunk, 0, readLen);
                if (n < 0) {
                    break;
                }
                if (n == 0) {
                    continue;
                }
                total += n;
                if (total > capBytes) {
                    tooLarge = true;
                    break;
                }
                out.write(chunk, 0, n);
            }

            if (tooLarge || total == 0) {
                return new HarnessApiException(statusCode, defaultCode, defaultDetail, sensitiveValues);
            }
            rawError = out.toByteArray();
        } catch (Exception ex) {
            return new HarnessApiException(statusCode, defaultCode, defaultDetail, sensitiveValues);
        }

        final Map<String, Object> root;
        try {
            root = StrictJson.parseStrictObject(rawError, capBytes);
        } catch (Exception ex) {
            // Never dump unparsed raw bodies into HarnessApiException to prevent reflection leaks.
            return new HarnessApiException(statusCode, defaultCode, defaultDetail, sensitiveValues);
        }

        String errorCode = defaultCode;
        String detail = defaultDetail;

        String errProp = tryGetNonBlankString(root, "error");
        if (errProp != null) {
            errorCode = errProp;
        } else {
            String codeProp = tryGetNonBlankString(root, "code");
            if (codeProp != null) {
                errorCode = codeProp;
            } else {
                String statusProp = tryGetNonBlankString(root, "status");
                if (statusProp != null) {
                    errorCode = statusProp;
                }
            }
        }

        Object detailObj = root.get("detail");
        if (detailObj instanceof String detailStr) {
            if (!detailStr.isBlank()) {
                detail = detailStr;
            }
        } else if (detailObj instanceof List<?> detailList) {
            String summary = summarizeValidationItems(detailList);
            if (!summary.isEmpty()) {
                detail = summary;
            }
        }

        return new HarnessApiException(statusCode, errorCode, detail, sensitiveValues);
    }

    private static String summarizeValidationItems(List<?> items) {
        List<String> parts = new ArrayList<>(Math.min(items.size(), 8));
        for (Object item : items) {
            if (!(item instanceof Map<?, ?> itemMap)) {
                continue;
            }

            // Use ONLY field location and error type — deliberately ignoring "input", "msg",
            // and "ctx" so raw prompts or notes echoed by validation errors are never exposed.
            List<String> locSegments = new ArrayList<>(4);
            Object locObj = itemMap.get("loc");
            if (locObj instanceof List<?> locList) {
                for (Object seg : locList) {
                    if (seg instanceof String segStr) {
                        String clean = ErrorRedactor.sanitize(segStr, 64);
                        if (!clean.isEmpty()) {
                            locSegments.add(clean);
                        }
                    } else if (seg instanceof Number segNum) {
                        locSegments.add(Long.toString(segNum.longValue()));
                    }
                }
            }

            String errType = "";
            Object typeObj = itemMap.get("type");
            if (typeObj instanceof String typeStr) {
                errType = ErrorRedactor.sanitize(typeStr, 64);
            }

            String locStr = String.join(".", locSegments);
            if (!locStr.isEmpty() && !errType.isEmpty()) {
                parts.add(locStr + " (" + errType + ")");
            } else if (!locStr.isEmpty()) {
                parts.add(locStr);
            } else if (!errType.isEmpty()) {
                parts.add(errType);
            }

            if (parts.size() >= 8) {
                break;
            }
        }

        if (parts.isEmpty()) {
            return "request validation failed";
        }
        return "validation failed: " + String.join("; ", parts);
    }

    private Map<String, Object> parseServerJsonObject(
            byte[] rawBody,
            int statusCode,
            Collection<String> sensitiveValues) {
        try {
            return StrictJson.parseStrictObject(rawBody, maxResponseBytes);
        } catch (HarnessValidationException ex) {
            throw new HarnessTransportException(
                    "Server response failed strict JSON validation.",
                    statusCode,
                    false,
                    ex,
                    sensitiveValues);
        }
    }

    private static HarnessModels.InferenceResponse parseInferenceResponse(
            Map<String, Object> root,
            int statusCode,
            Collection<String> sensitiveValues) {
        assertExactObjectKeys(root, INFERENCE_RESPONSE_KEYS, "InferenceResponse", statusCode, sensitiveValues);

        String runId = readRequiredServerIdentifier(root, "run_id", statusCode, sensitiveValues);
        String route = readRequiredServerIdentifier(root, "route", statusCode, sensitiveValues);
        if (!HarnessConstants.KNOWLEDGE_ROUTE.equals(route)) {
            throw new HarnessTransportException(
                    "InferenceResponse route did not match '" + HarnessConstants.KNOWLEDGE_ROUTE + "'.",
                    statusCode,
                    false,
                    null,
                    sensitiveValues);
        }
        String output = readRequiredServerText(
                root,
                "output",
                HarnessConstants.MAX_OUTPUT_CHARS,
                false,
                statusCode,
                sensitiveValues);
        String policyVersion = readRequiredServerIdentifier(root, "policy_version", statusCode, sensitiveValues);
        String provider = readRequiredServerIdentifier(root, "provider", statusCode, sensitiveValues);
        String model = readRequiredServerIdentifier(root, "model", statusCode, sensitiveValues);
        String region = readRequiredServerIdentifier(root, "region", statusCode, sensitiveValues);
        String dataClassification = readRequiredServerIdentifier(root, "data_classification", statusCode, sensitiveValues);
        boolean cached = readRequiredServerBoolean(root, "cached", statusCode, sensitiveValues);

        return new HarnessModels.InferenceResponse(
                runId,
                route,
                output,
                policyVersion,
                provider,
                model,
                region,
                dataClassification,
                cached);
    }

    private static HarnessModels.ActionProposalResponse parseActionProposalResponse(
            Map<String, Object> root,
            int statusCode,
            Collection<String> sensitiveValues) {
        assertExactObjectKeys(root, ACTION_PROPOSAL_RESPONSE_KEYS, "ActionProposalResponse", statusCode, sensitiveValues);

        String actionId = readRequiredServerIdentifier(root, "action_id", statusCode, sensitiveValues);
        String idempotencyKey = readRequiredServerIdentifier(root, "idempotency_key", statusCode, sensitiveValues);
        ActionStatus status = readRequiredServerActionStatus(root, "status", statusCode, sensitiveValues);
        String actionType = readRequiredServerIdentifier(root, "action_type", statusCode, sensitiveValues);
        String targetId = readRequiredServerIdentifier(root, "target_id", statusCode, sensitiveValues);
        String ticketRevision = readRequiredServerIdentifier(root, "ticket_revision", statusCode, sensitiveValues);
        String actor = readRequiredServerIdentifier(root, "actor", statusCode, sensitiveValues);
        String policyVersion = readRequiredServerIdentifier(root, "policy_version", statusCode, sensitiveValues);
        String effectFingerprint = readRequiredServerIdentifier(root, "effect_fingerprint", statusCode, sensitiveValues);
        String expiresAt = readRequiredServerIdentifier(root, "expires_at", statusCode, sensitiveValues);
        String createdAt = readRequiredServerIdentifier(root, "created_at", statusCode, sensitiveValues);

        return new HarnessModels.ActionProposalResponse(
                actionId,
                idempotencyKey,
                status,
                actionType,
                targetId,
                ticketRevision,
                actor,
                policyVersion,
                effectFingerprint,
                expiresAt,
                createdAt,
                statusCode == 201);
    }

    private static HarnessModels.ActionInspectionResponse parseActionInspectionResponse(
            Map<String, Object> root,
            int statusCode,
            Collection<String> sensitiveValues) {
        assertExactObjectKeys(root, ACTION_INSPECTION_RESPONSE_KEYS, "ActionInspectionResponse", statusCode, sensitiveValues);

        String actionId = readRequiredServerIdentifier(root, "action_id", statusCode, sensitiveValues);
        String idempotencyKey = readRequiredServerIdentifier(root, "idempotency_key", statusCode, sensitiveValues);
        ActionStatus status = readRequiredServerActionStatus(root, "status", statusCode, sensitiveValues);
        String actionType = readRequiredServerIdentifier(root, "action_type", statusCode, sensitiveValues);
        String targetId = readRequiredServerIdentifier(root, "target_id", statusCode, sensitiveValues);
        String ticketRevision = readRequiredServerIdentifier(root, "ticket_revision", statusCode, sensitiveValues);
        String note = readRequiredServerText(
                root,
                "note",
                HarnessConstants.MAX_NOTE_CHARS,
                true,
                statusCode,
                sensitiveValues);
        String actor = readRequiredServerIdentifier(root, "actor", statusCode, sensitiveValues);
        String reviewer = readOptionalServerIdentifier(root, "reviewer", statusCode, sensitiveValues);
        String policyVersion = readRequiredServerIdentifier(root, "policy_version", statusCode, sensitiveValues);
        String effectFingerprint = readRequiredServerIdentifier(root, "effect_fingerprint", statusCode, sensitiveValues);
        String receiptId = readOptionalServerIdentifier(root, "receipt_id", statusCode, sensitiveValues);
        String reason = readOptionalServerText(
                root,
                "reason",
                HarnessConstants.MAX_REASON_CHARS,
                true,
                statusCode,
                sensitiveValues);
        String expiresAt = readRequiredServerIdentifier(root, "expires_at", statusCode, sensitiveValues);
        String createdAt = readRequiredServerIdentifier(root, "created_at", statusCode, sensitiveValues);
        String updatedAt = readRequiredServerIdentifier(root, "updated_at", statusCode, sensitiveValues);

        return new HarnessModels.ActionInspectionResponse(
                actionId,
                idempotencyKey,
                status,
                actionType,
                targetId,
                ticketRevision,
                note,
                actor,
                reviewer,
                policyVersion,
                effectFingerprint,
                receiptId,
                reason,
                expiresAt,
                createdAt,
                updatedAt);
    }

    private static HarnessModels.ActionReviewResponse parseActionReviewResponse(
            Map<String, Object> root,
            int statusCode,
            Collection<String> sensitiveValues) {
        assertExactObjectKeys(root, ACTION_REVIEW_RESPONSE_KEYS, "ActionReviewResponse", statusCode, sensitiveValues);

        String actionId = readRequiredServerIdentifier(root, "action_id", statusCode, sensitiveValues);
        ActionStatus status = readRequiredServerActionStatus(root, "status", statusCode, sensitiveValues);
        String reviewer = readRequiredServerIdentifier(root, "reviewer", statusCode, sensitiveValues);
        String policyVersion = readRequiredServerIdentifier(root, "policy_version", statusCode, sensitiveValues);
        String effectFingerprint = readRequiredServerIdentifier(root, "effect_fingerprint", statusCode, sensitiveValues);
        String reviewedAt = readRequiredServerIdentifier(root, "reviewed_at", statusCode, sensitiveValues);

        return new HarnessModels.ActionReviewResponse(
                actionId,
                status,
                reviewer,
                policyVersion,
                effectFingerprint,
                reviewedAt);
    }

    private static Map<String, Object> toStringKeyMap(
            Object rawObj,
            String schemaName,
            int statusCode,
            Collection<String> sensitiveValues) {
        if (!(rawObj instanceof Map<?, ?> rawMap)) {
            throw new HarnessTransportException(
                    schemaName + " must be a JSON object.",
                    statusCode,
                    false,
                    null,
                    sensitiveValues);
        }
        Map<String, Object> out = new LinkedHashMap<>(rawMap.size());
        for (Map.Entry<?, ?> entry : rawMap.entrySet()) {
            if (!(entry.getKey() instanceof String k)) {
                throw new HarnessTransportException(
                        schemaName + " object keys must be strings.",
                        statusCode,
                        false,
                        null,
                        sensitiveValues);
            }
            out.put(k, entry.getValue());
        }
        return out;
    }

    private static long readRequiredNonNegativeLong(
            Map<String, Object> root,
            String propertyName,
            int statusCode,
            Collection<String> sensitiveValues) {
        Object val = root.get(propertyName);
        if (!(val instanceof Long lVal) || lVal.longValue() < 0L) {
            throw new HarnessTransportException(
                    "Server response field '" + propertyName + "' must be a non-negative integer.",
                    statusCode,
                    false,
                    null,
                    sensitiveValues);
        }
        return lVal.longValue();
    }

    private static HarnessModels.ActionSummaryItem parseActionSummaryItem(
            Object rawItem,
            int statusCode,
            Collection<String> sensitiveValues) {
        Map<String, Object> item = toStringKeyMap(rawItem, "ActionSummaryItem", statusCode, sensitiveValues);
        assertExactObjectKeys(item, ACTION_SUMMARY_ITEM_KEYS, "ActionSummaryItem", statusCode, sensitiveValues);

        int attempts = 0;
        if (item.containsKey("reconcile_attempts") && item.get("reconcile_attempts") != null) {
            long rawAttempts = readRequiredNonNegativeLong(item, "reconcile_attempts", statusCode, sensitiveValues);
            if (rawAttempts > Integer.MAX_VALUE) {
                throw new HarnessTransportException(
                        "Server response field 'reconcile_attempts' out of int range.",
                        statusCode,
                        false,
                        null,
                        sensitiveValues);
            }
            attempts = (int) rawAttempts;
        }

        return new HarnessModels.ActionSummaryItem(
                readRequiredServerIdentifier(item, "action_id", statusCode, sensitiveValues),
                readRequiredServerIdentifier(item, "idempotency_key", statusCode, sensitiveValues),
                readRequiredServerActionStatus(item, "status", statusCode, sensitiveValues),
                readRequiredServerIdentifier(item, "action_type", statusCode, sensitiveValues),
                readRequiredServerIdentifier(item, "target_id", statusCode, sensitiveValues),
                readRequiredServerIdentifier(item, "ticket_revision", statusCode, sensitiveValues),
                readRequiredServerIdentifier(item, "actor", statusCode, sensitiveValues),
                readOptionalServerIdentifier(item, "reviewer", statusCode, sensitiveValues),
                readRequiredServerIdentifier(item, "policy_version", statusCode, sensitiveValues),
                readRequiredServerIdentifier(item, "effect_fingerprint", statusCode, sensitiveValues),
                readOptionalServerIdentifier(item, "receipt_id", statusCode, sensitiveValues),
                readOptionalServerText(item, "reason", HarnessConstants.MAX_REASON_CHARS, true, statusCode, sensitiveValues),
                attempts,
                readOptionalServerIdentifier(item, "manual_resolver_1", statusCode, sensitiveValues),
                readOptionalServerIdentifier(item, "manual_resolver_2", statusCode, sensitiveValues),
                readRequiredServerIdentifier(item, "expires_at", statusCode, sensitiveValues),
                readOptionalServerIdentifier(item, "dispatch_expires_at", statusCode, sensitiveValues),
                readRequiredServerIdentifier(item, "created_at", statusCode, sensitiveValues),
                readRequiredServerIdentifier(item, "updated_at", statusCode, sensitiveValues));
    }

    private static HarnessModels.ActionListResponse parseActionListResponse(
            Map<String, Object> root,
            int statusCode,
            Collection<String> sensitiveValues) {
        assertExactObjectKeys(root, ACTION_LIST_RESPONSE_KEYS, "ActionListResponse", statusCode, sensitiveValues);
        Object rawItems = root.get("items");
        if (!(rawItems instanceof List<?> list)) {
            throw new HarnessTransportException(
                    "ActionListResponse missing required array field 'items'.",
                    statusCode,
                    false,
                    null,
                    sensitiveValues);
        }
        List<HarnessModels.ActionSummaryItem> items = new ArrayList<>(list.size());
        for (Object el : list) {
            items.add(parseActionSummaryItem(el, statusCode, sensitiveValues));
        }
        String nextCursor = readOptionalServerIdentifier(root, "next_cursor", statusCode, sensitiveValues);
        return new HarnessModels.ActionListResponse(items, nextCursor);
    }

    private static HarnessModels.ActionResolveResponse parseActionResolveResponse(
            Map<String, Object> root,
            int statusCode,
            Collection<String> sensitiveValues) {
        assertExactObjectKeys(root, ACTION_RESOLVE_RESPONSE_KEYS, "ActionResolveResponse", statusCode, sensitiveValues);
        return new HarnessModels.ActionResolveResponse(
                readRequiredServerIdentifier(root, "action_id", statusCode, sensitiveValues),
                readRequiredServerActionStatus(root, "status", statusCode, sensitiveValues),
                readRequiredServerIdentifier(root, "manual_resolver_1", statusCode, sensitiveValues),
                readOptionalServerIdentifier(root, "manual_resolver_2", statusCode, sensitiveValues),
                readOptionalServerIdentifier(root, "receipt_id", statusCode, sensitiveValues),
                readOptionalServerText(root, "resolution_note", HarnessConstants.MAX_REASON_CHARS, true, statusCode, sensitiveValues),
                readRequiredServerBoolean(root, "awaiting_second_operator", statusCode, sensitiveValues),
                readRequiredServerIdentifier(root, "updated_at", statusCode, sensitiveValues));
    }

    private static HarnessModels.AuditEventItem parseAuditEventItem(
            Object rawItem,
            int statusCode,
            Collection<String> sensitiveValues) {
        Map<String, Object> item = toStringKeyMap(rawItem, "AuditEventItem", statusCode, sensitiveValues);
        assertExactObjectKeys(item, AUDIT_EVENT_ITEM_KEYS, "AuditEventItem", statusCode, sensitiveValues);

        long eventId = readRequiredNonNegativeLong(item, "event_id", statusCode, sensitiveValues);
        Map<String, Object> metadata = Map.of();
        if (item.containsKey("metadata") && item.get("metadata") != null) {
            metadata = toStringKeyMap(item.get("metadata"), "AuditEventItem.metadata", statusCode, sensitiveValues);
        }
        return new HarnessModels.AuditEventItem(
                eventId,
                readRequiredServerIdentifier(item, "event_uuid", statusCode, sensitiveValues),
                readRequiredServerIdentifier(item, "occurred_at", statusCode, sensitiveValues),
                readRequiredServerIdentifier(item, "tenant", statusCode, sensitiveValues),
                readRequiredServerIdentifier(item, "actor_role", statusCode, sensitiveValues),
                readRequiredServerIdentifier(item, "event_type", statusCode, sensitiveValues),
                readOptionalServerIdentifier(item, "run_id", statusCode, sensitiveValues),
                readOptionalServerIdentifier(item, "action_id", statusCode, sensitiveValues),
                readOptionalServerIdentifier(item, "subject", statusCode, sensitiveValues),
                readOptionalServerIdentifier(item, "policy_version", statusCode, sensitiveValues),
                readOptionalServerIdentifier(item, "effect_fingerprint", statusCode, sensitiveValues),
                readRequiredServerIdentifier(item, "outcome", statusCode, sensitiveValues),
                metadata);
    }

    private static HarnessModels.AuditEventListResponse parseAuditEventListResponse(
            Map<String, Object> root,
            int statusCode,
            Collection<String> sensitiveValues) {
        assertExactObjectKeys(root, AUDIT_EVENT_LIST_RESPONSE_KEYS, "AuditEventListResponse", statusCode, sensitiveValues);
        Object rawItems = root.get("items");
        if (!(rawItems instanceof List<?> list)) {
            throw new HarnessTransportException(
                    "AuditEventListResponse missing required array field 'items'.",
                    statusCode,
                    false,
                    null,
                    sensitiveValues);
        }
        List<HarnessModels.AuditEventItem> items = new ArrayList<>(list.size());
        for (Object el : list) {
            items.add(parseAuditEventItem(el, statusCode, sensitiveValues));
        }
        Long nextSince = null;
        if (root.containsKey("next_since_event_id") && root.get("next_since_event_id") != null) {
            nextSince = Long.valueOf(readRequiredNonNegativeLong(root, "next_since_event_id", statusCode, sensitiveValues));
        }
        return new HarnessModels.AuditEventListResponse(items, nextSince);
    }

    private static HarnessModels.HealthResponse parseHealthResponse(
            Map<String, Object> root,
            int statusCode,
            Collection<String> sensitiveValues) {
        assertExactObjectKeys(root, HEALTH_RESPONSE_KEYS, "HealthResponse", statusCode, sensitiveValues);

        String status = readRequiredServerIdentifier(root, "status", statusCode, sensitiveValues);
        String role = readOptionalServerIdentifier(root, "role", statusCode, sensitiveValues);
        return new HarnessModels.HealthResponse(status, role);
    }

    private static HarnessModels.ReadinessResponse parseReadinessResponse(
            Map<String, Object> root,
            int statusCode,
            Collection<String> sensitiveValues) {
        assertExactObjectKeys(root, READINESS_RESPONSE_KEYS, "ReadinessResponse", statusCode, sensitiveValues);

        String status = readRequiredServerIdentifier(root, "status", statusCode, sensitiveValues);
        return new HarnessModels.ReadinessResponse(status);
    }

    private static void assertExactObjectKeys(
            Map<String, Object> root,
            Set<String> allowedKeys,
            String schemaName,
            int statusCode,
            Collection<String> sensitiveValues) {
        for (String key : root.keySet()) {
            if (!allowedKeys.contains(key)) {
                throw new HarnessTransportException(
                        "Unexpected field '" + key + "' in " + schemaName + ".",
                        statusCode,
                        false,
                        null,
                        sensitiveValues);
            }
        }
    }

    private static String readRequiredServerIdentifier(
            Map<String, Object> root,
            String propertyName,
            int statusCode,
            Collection<String> sensitiveValues) {
        Object val = root.get(propertyName);
        if (!(val instanceof String str)) {
            throw new HarnessTransportException(
                    "Server response missing required string field '" + propertyName + "'.",
                    statusCode,
                    false,
                    null,
                    sensitiveValues);
        }
        if (!isValidIdentifier(str)) {
            throw new HarnessTransportException(
                    "Server response field '" + propertyName + "' failed identifier validation.",
                    statusCode,
                    false,
                    null,
                    sensitiveValues);
        }
        return str;
    }

    private static String readOptionalServerIdentifier(
            Map<String, Object> root,
            String propertyName,
            int statusCode,
            Collection<String> sensitiveValues) {
        if (!root.containsKey(propertyName)) {
            return null;
        }
        Object val = root.get(propertyName);
        if (val == null) {
            return null;
        }
        if (!(val instanceof String str)) {
            throw new HarnessTransportException(
                    "Server response field '" + propertyName + "' must be a string or null.",
                    statusCode,
                    false,
                    null,
                    sensitiveValues);
        }
        if (!isValidIdentifier(str)) {
            throw new HarnessTransportException(
                    "Server response field '" + propertyName + "' failed identifier validation.",
                    statusCode,
                    false,
                    null,
                    sensitiveValues);
        }
        return str;
    }

    private static ActionStatus readRequiredServerActionStatus(
            Map<String, Object> root,
            String propertyName,
            int statusCode,
            Collection<String> sensitiveValues) {
        String raw = readRequiredServerIdentifier(root, propertyName, statusCode, sensitiveValues);
        if (!ActionStatus.isValid(raw)) {
            throw new HarnessTransportException(
                    "Server response contained unrecognized action status '" + raw + "'.",
                    statusCode,
                    false,
                    null,
                    sensitiveValues);
        }
        return ActionStatus.fromWire(raw);
    }

    private static String readRequiredServerText(
            Map<String, Object> root,
            String propertyName,
            int maxCodePoints,
            boolean requireNonBlank,
            int statusCode,
            Collection<String> sensitiveValues) {
        Object val = root.get(propertyName);
        if (!(val instanceof String str)) {
            throw new HarnessTransportException(
                    "Server response missing required string field '" + propertyName + "'.",
                    statusCode,
                    false,
                    null,
                    sensitiveValues);
        }
        if (!isValidText(str, maxCodePoints, requireNonBlank)) {
            throw new HarnessTransportException(
                    "Server response field '" + propertyName + "' failed text bounds validation.",
                    statusCode,
                    false,
                    null,
                    sensitiveValues);
        }
        return str;
    }

    private static String readOptionalServerText(
            Map<String, Object> root,
            String propertyName,
            int maxCodePoints,
            boolean requireNonBlank,
            int statusCode,
            Collection<String> sensitiveValues) {
        if (!root.containsKey(propertyName)) {
            return null;
        }
        Object val = root.get(propertyName);
        if (val == null) {
            return null;
        }
        if (!(val instanceof String str)) {
            throw new HarnessTransportException(
                    "Server response field '" + propertyName + "' must be a string or null.",
                    statusCode,
                    false,
                    null,
                    sensitiveValues);
        }
        if (!isValidText(str, maxCodePoints, requireNonBlank)) {
            throw new HarnessTransportException(
                    "Server response field '" + propertyName + "' failed text bounds validation.",
                    statusCode,
                    false,
                    null,
                    sensitiveValues);
        }
        return str;
    }

    private static boolean readRequiredServerBoolean(
            Map<String, Object> root,
            String propertyName,
            int statusCode,
            Collection<String> sensitiveValues) {
        Object val = root.get(propertyName);
        if (!(val instanceof Boolean boolVal)) {
            throw new HarnessTransportException(
                    "Server response missing required boolean field '" + propertyName + "'.",
                    statusCode,
                    false,
                    null,
                    sensitiveValues);
        }
        return boolVal.booleanValue();
    }

    private static HarnessTransportException classifyTransportException(
            Exception ex,
            Integer statusCode,
            Collection<String> sensitiveValues) {
        if (containsTimeoutException(ex)) {
            String msg = ex instanceof HttpConnectTimeoutException
                    ? "HTTPS connection timed out."
                    : "HTTPS request timed out.";
            return new HarnessTransportException(msg, statusCode, true, null, sensitiveValues);
        }
        if (containsTlsException(ex)) {
            return new HarnessTransportException(
                    "TLS/mTLS handshake or certificate validation failed.",
                    statusCode,
                    false,
                    null,
                    sensitiveValues);
        }
        if (containsInterruptedIoException(ex)) {
            return new HarnessTransportException(
                    "HTTPS request interrupted or timed out.",
                    statusCode,
                    true,
                    null,
                    sensitiveValues);
        }
        return new HarnessTransportException(
                "HTTPS transport communication failed.",
                statusCode,
                false,
                null,
                sensitiveValues);
    }

    private static boolean containsTimeoutException(Throwable root) {
        Throwable cur = root;
        for (int depth = 0; cur != null && depth < 16; depth++, cur = cur.getCause()) {
            if (cur instanceof HttpTimeoutException || cur instanceof SocketTimeoutException) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsTlsException(Throwable root) {
        Throwable cur = root;
        for (int depth = 0; cur != null && depth < 16; depth++, cur = cur.getCause()) {
            if (cur instanceof SSLException || cur instanceof CertificateException) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsInterruptedIoException(Throwable root) {
        Throwable cur = root;
        for (int depth = 0; cur != null && depth < 16; depth++, cur = cur.getCause()) {
            if (cur instanceof InterruptedIOException || cur instanceof InterruptedException) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasNonIdentityContentEncoding(HttpHeaders headers) {
        for (String headerVal : headers.allValues("Content-Encoding")) {
            for (String token : headerVal.split(",")) {
                String trimmed = token.trim();
                if (!trimmed.isEmpty() && !"identity".equalsIgnoreCase(trimmed)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean hasNoStoreCacheControl(HttpHeaders headers) {
        for (String headerVal : headers.allValues("Cache-Control")) {
            for (String directive : headerVal.split(",")) {
                String trimmed = directive.trim();
                int eqIdx = trimmed.indexOf('=');
                String token = eqIdx >= 0 ? trimmed.substring(0, eqIdx).trim() : trimmed;
                if ("no-store".equalsIgnoreCase(token)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean containsStatus(int[] expectedStatuses, int actual) {
        for (int expected : expectedStatuses) {
            if (expected == actual) {
                return true;
            }
        }
        return false;
    }

    private static String tryGetNonBlankString(Map<String, Object> obj, String key) {
        Object val = obj.get(key);
        if (val instanceof String str && !str.isBlank()) {
            return str;
        }
        return null;
    }

    private static String defaultErrorCodeForStatus(int statusCode) {
        return switch (statusCode) {
            case 400 -> "bad_request";
            case 401 -> "unauthorized";
            case 403 -> "forbidden";
            case 404 -> "not_found";
            case 409 -> "conflict";
            case 413 -> "payload_too_large";
            case 422 -> "validation_error";
            case 429 -> "rate_limited";
            case 502 -> "bad_gateway";
            case 503 -> "service_unavailable";
            case 504 -> "gateway_timeout";
            default -> "http_" + statusCode;
        };
    }

    private static String defaultErrorDetailForStatus(int statusCode) {
        return switch (statusCode) {
            case 400 -> "Bad Request";
            case 401 -> "Unauthorized";
            case 403 -> "Forbidden";
            case 404 -> "Not Found";
            case 409 -> "Conflict";
            case 413 -> "Payload Too Large";
            case 422 -> "Unprocessable Entity";
            case 429 -> "Too Many Requests";
            case 500 -> "Internal Server Error";
            case 502 -> "Bad Gateway";
            case 503 -> "Service Unavailable";
            case 504 -> "Gateway Timeout";
            default -> "HTTP " + statusCode;
        };
    }

    private static List<String> buildSensitiveValues(String bearerToken, String payloadSecret) {
        boolean hasToken = bearerToken != null && !bearerToken.isEmpty();
        boolean hasSecret = payloadSecret != null && !payloadSecret.isEmpty();
        if (hasToken && hasSecret) {
            return List.of(bearerToken, payloadSecret);
        }
        if (hasToken) {
            return List.of(bearerToken);
        }
        if (hasSecret) {
            return List.of(payloadSecret);
        }
        return List.of();
    }

    private static void validateBearerToken(String token) {
        if (token == null || token.isEmpty()) {
            throw new HarnessConfigException(
                    "Token returned by tokenProvider must be a non-empty ASCII string.",
                    "tokenProvider");
        }
        if (token.length() > MAX_BEARER_TOKEN_CHARS) {
            throw new HarnessConfigException(
                    "Token returned by tokenProvider exceeds " + MAX_BEARER_TOKEN_CHARS + " character limit.",
                    "tokenProvider");
        }
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if (c < 0x21 || c > 0x7E) {
                throw new HarnessConfigException(
                        "Token returned by tokenProvider must contain only visible ASCII characters without whitespace or control characters.",
                        "tokenProvider");
            }
        }
    }

    private static void validateRequestIdentifier(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new HarnessValidationException(
                    fieldName + " must be a non-empty, non-blank string.",
                    fieldName);
        }
        int cpCount = countCodePointsStrict(value);
        if (cpCount < 0) {
            throw new HarnessValidationException(
                    fieldName + " must be valid UTF-8 without unpaired surrogates.",
                    fieldName);
        }
        if (cpCount > HarnessConstants.MAX_IDENTIFIER_CHARS) {
            throw new HarnessValidationException(
                    fieldName + " exceeds maximum length of " + HarnessConstants.MAX_IDENTIFIER_CHARS + " characters.",
                    fieldName);
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                throw new HarnessValidationException(
                        fieldName + " must not contain control characters.",
                        fieldName);
            }
        }
    }

    private static void validateRequestText(
            String value,
            String fieldName,
            int maxCodePoints,
            boolean requireNonBlank) {
        if (value == null || value.isEmpty()) {
            throw new HarnessValidationException(fieldName + " must be a non-empty string.", fieldName);
        }
        if (requireNonBlank && value.isBlank()) {
            throw new HarnessValidationException(fieldName + " must not be blank.", fieldName);
        }
        int cpCount = countCodePointsStrict(value);
        if (cpCount < 0) {
            throw new HarnessValidationException(
                    fieldName + " must be valid UTF-8 without unpaired surrogates.",
                    fieldName);
        }
        if (value.indexOf('\0') >= 0) {
            throw new HarnessValidationException(fieldName + " must not contain NUL characters.", fieldName);
        }
        if (cpCount > maxCodePoints) {
            throw new HarnessValidationException(
                    fieldName + " exceeds maximum length of " + maxCodePoints + " characters.",
                    fieldName);
        }
    }

    private static String validateAndEncodeActionId(String actionId) {
        validateRequestIdentifier(actionId, "action_id");
        if (!actionId.equals(actionId.trim())) {
            throw new HarnessValidationException(
                    "action_id must not have leading or trailing whitespace.",
                    "action_id");
        }
        if (".".equals(actionId) || "..".equals(actionId) || actionId.contains("..")) {
            throw new HarnessValidationException(
                    "action_id must not contain relative dot path segments.",
                    "action_id");
        }
        if (actionId.indexOf('/') >= 0
                || actionId.indexOf('\\') >= 0
                || actionId.indexOf('?') >= 0
                || actionId.indexOf('#') >= 0) {
            throw new HarnessValidationException(
                    "action_id must not contain path, query, or fragment delimiters.",
                    "action_id");
        }
        String lower = actionId.toLowerCase(Locale.ROOT);
        if (lower.contains("%2f")
                || lower.contains("%5c")
                || lower.contains("%2e")
                || lower.contains("%00")) {
            throw new HarnessValidationException(
                    "action_id must not contain percent-encoded path traversal sequences.",
                    "action_id");
        }
        return encodeRfc3986PathSegment(actionId);
    }

    private static String encodeRfc3986PathSegment(String segment) {
        byte[] utf8 = segment.getBytes(StandardCharsets.UTF_8);
        StringBuilder sb = new StringBuilder(utf8.length + 16);
        for (byte rawByte : utf8) {
            int b = rawByte & 0xFF;
            if ((b >= 'A' && b <= 'Z')
                    || (b >= 'a' && b <= 'z')
                    || (b >= '0' && b <= '9')
                    || b == '-'
                    || b == '.'
                    || b == '_'
                    || b == '~') {
                sb.append((char) b);
            } else {
                sb.append('%');
                sb.append(HEX_UPPER[(b >>> 4) & 0x0F]);
                sb.append(HEX_UPPER[b & 0x0F]);
            }
        }
        return sb.toString();
    }

    private static boolean isValidIdentifier(String value) {
        if (value == null || value.isBlank()) {
            return false;
        }
        int cpCount = countCodePointsStrict(value);
        if (cpCount < 1 || cpCount > HarnessConstants.MAX_IDENTIFIER_CHARS) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                return false;
            }
        }
        return true;
    }

    private static boolean isValidText(String value, int maxCodePoints, boolean requireNonBlank) {
        if (value == null || value.isEmpty()) {
            return false;
        }
        if (requireNonBlank && value.isBlank()) {
            return false;
        }
        if (value.indexOf('\0') >= 0) {
            return false;
        }
        int cpCount = countCodePointsStrict(value);
        return cpCount >= 1 && cpCount <= maxCodePoints;
    }

    private static int countCodePointsStrict(String value) {
        int count = 0;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= value.length() || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    return -1;
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                return -1;
            }
            count++;
        }
        return count;
    }

    private static String validateRawAuthorityHostAndPort(String authority) {
        String bareHost;
        String portSegment = null;

        if (authority.startsWith("[")) {
            int closeBracket = authority.indexOf(']');
            if (closeBracket <= 1) {
                throw new HarnessConfigException(
                        "baseUrl contains an invalid IPv6 host literal.",
                        "baseUrl");
            }
            bareHost = authority.substring(1, closeBracket);
            String rest = authority.substring(closeBracket + 1);
            if (!rest.isEmpty()) {
                if (!rest.startsWith(":")) {
                    throw new HarnessConfigException(
                            "baseUrl contains an invalid host authority.",
                            "baseUrl");
                }
                portSegment = rest.substring(1);
            }
        } else {
            if (authority.indexOf('[') >= 0 || authority.indexOf(']') >= 0) {
                throw new HarnessConfigException(
                        "baseUrl contains malformed IPv6 brackets.",
                        "baseUrl");
            }
            int colonIdx = authority.indexOf(':');
            if (colonIdx >= 0) {
                if (colonIdx == 0) {
                    throw new HarnessConfigException(
                            "baseUrl must include a non-empty host.",
                            "baseUrl");
                }
                if (authority.indexOf(':', colonIdx + 1) >= 0) {
                    throw new HarnessConfigException(
                            "IPv6 host literal in baseUrl must be enclosed in brackets.",
                            "baseUrl");
                }
                bareHost = authority.substring(0, colonIdx);
                portSegment = authority.substring(colonIdx + 1);
            } else {
                bareHost = authority;
            }
        }

        if (portSegment != null) {
            if (portSegment.isEmpty()) {
                throw new HarnessConfigException("baseUrl contains an empty TCP port.", "baseUrl");
            }
            for (int i = 0; i < portSegment.length(); i++) {
                char ch = portSegment.charAt(i);
                if (ch < '0' || ch > '9') {
                    throw new HarnessConfigException("baseUrl contains a non-numeric TCP port.", "baseUrl");
                }
            }
            final int port;
            try {
                port = Integer.parseInt(portSegment);
            } catch (NumberFormatException ex) {
                throw new HarnessConfigException("baseUrl TCP port must be between 1 and 65535.", "baseUrl");
            }
            if (port < 1 || port > 65535) {
                throw new HarnessConfigException("baseUrl TCP port must be between 1 and 65535.", "baseUrl");
            }
        }

        return bareHost;
    }

    private static void validateRawBasePath(String rawPath) {
        if (rawPath.contains("//")) {
            throw new HarnessConfigException(
                    "baseUrl path must not contain consecutive '//' segments.",
                    "baseUrl");
        }
        String lower = rawPath.toLowerCase(Locale.ROOT);
        if (lower.contains("%2e")
                || lower.contains("%2f")
                || lower.contains("%5c")
                || lower.contains("%00")) {
            throw new HarnessConfigException(
                    "baseUrl path must not contain percent-encoded dot or separator segments.",
                    "baseUrl");
        }
        for (String seg : rawPath.split("/")) {
            if (".".equals(seg) || "..".equals(seg)) {
                throw new HarnessConfigException(
                        "baseUrl path must not contain '.' or '..' segments.",
                        "baseUrl");
            }
        }
    }

    private static boolean isPlaceholderHost(String hostNorm) {
        if (PLACEHOLDER_HOSTS.contains(hostNorm) || hostNorm.endsWith(".invalid")) {
            return true;
        }
        for (String label : hostNorm.split("\\.")) {
            if (PLACEHOLDER_LABELS.contains(label)) {
                return true;
            }
        }
        return false;
    }

    private static String stripTrailingDots(String input) {
        int end = input.length();
        while (end > 0 && input.charAt(end - 1) == '.') {
            end--;
        }
        return input.substring(0, end);
    }

    private static String stripTrailingSlashes(String input) {
        int end = input.length();
        while (end > 0 && input.charAt(end - 1) == '/') {
            end--;
        }
        return input.substring(0, end);
    }

    private static SSLContext buildSslContext(String caPem, String clientCertPem, String clientKeyPem) {
        boolean hasCert = clientCertPem != null;
        boolean hasKey = clientKeyPem != null;
        if (hasCert != hasKey) {
            throw new HarnessConfigException(
                    "Both clientCertPem and clientKeyPem must be provided together for mutual TLS.",
                    "clientCertPem/clientKeyPem");
        }

        TrustManager[] trustManagers = null;
        if (caPem != null) {
            trustManagers = loadCustomTrustManagers(caPem);
        }

        KeyManager[] keyManagers = null;
        if (hasCert && hasKey) {
            keyManagers = loadMtlsKeyManagers(clientCertPem, clientKeyPem);
        }

        try {
            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(keyManagers, trustManagers, new SecureRandom());
            return sslContext;
        } catch (GeneralSecurityException ex) {
            throw new HarnessConfigException("Failed to initialize TLS SSLContext.", "sslContext");
        }
    }

    private static TrustManager[] loadCustomTrustManagers(String caPem) {
        List<byte[]> certDerBlocks = extractPemBlocks(caPem, "CERTIFICATE", "caPem");
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
            trustStore.load(null, null);

            int index = 0;
            for (byte[] der : certDerBlocks) {
                ByteArrayInputStream bais = new ByteArrayInputStream(der);
                Certificate cert = cf.generateCertificate(bais);
                if (!(cert instanceof X509Certificate x509) || bais.available() != 0) {
                    throw new HarnessConfigException(
                            "caPem contained an invalid X.509 certificate entry.",
                            "caPem");
                }
                trustStore.setCertificateEntry("ca-" + index, x509);
                index++;
            }

            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(trustStore);
            return tmf.getTrustManagers();
        } catch (HarnessConfigException hce) {
            throw hce;
        } catch (GeneralSecurityException | IOException ex) {
            throw new HarnessConfigException("Failed to parse X.509 certificate bundle from caPem.", "caPem");
        }
    }

    private static KeyManager[] loadMtlsKeyManagers(String clientCertPem, String clientKeyPem) {
        List<byte[]> certDerBlocks = extractPemBlocks(clientCertPem, "CERTIFICATE", "clientCertPem/clientKeyPem");
        List<byte[]> keyDerBlocks = extractPemBlocks(clientKeyPem, "PRIVATE KEY", "clientCertPem/clientKeyPem");
        if (keyDerBlocks.size() != 1) {
            throw new HarnessConfigException(
                    "clientKeyPem must contain exactly one PKCS#8 PRIVATE KEY PEM block.",
                    "clientCertPem/clientKeyPem");
        }

        byte[] keyDer = keyDerBlocks.get(0);
        char[] ephemeralPassword = generateEphemeralPassword();
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate[] chain = new X509Certificate[certDerBlocks.size()];
            for (int i = 0; i < certDerBlocks.size(); i++) {
                ByteArrayInputStream bais = new ByteArrayInputStream(certDerBlocks.get(i));
                Certificate cert = cf.generateCertificate(bais);
                if (!(cert instanceof X509Certificate x509) || bais.available() != 0) {
                    throw new HarnessConfigException(
                            "clientCertPem contained an invalid X.509 certificate.",
                            "clientCertPem/clientKeyPem");
                }
                chain[i] = x509;
            }

            PublicKey leafPublicKey = chain[0].getPublicKey();
            PrivateKey privateKey = parsePkcs8PrivateKey(keyDer, leafPublicKey);
            verifyKeyPairMatch(privateKey, leafPublicKey);

            KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
            keyStore.load(null, null);
            keyStore.setKeyEntry("client", privateKey, ephemeralPassword, chain);

            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(keyStore, ephemeralPassword);
            return kmf.getKeyManagers();
        } catch (HarnessConfigException hce) {
            throw hce;
        } catch (GeneralSecurityException | IOException ex) {
            throw new HarnessConfigException(
                    "Invalid client certificate or PKCS#8 private key PEM for mutual TLS.",
                    "clientCertPem/clientKeyPem");
        } finally {
            Arrays.fill(keyDer, (byte) 0);
            Arrays.fill(ephemeralPassword, '\0');
        }
    }

    private static PrivateKey parsePkcs8PrivateKey(byte[] keyDer, PublicKey leafPublicKey) {
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyDer);
        Set<String> candidateAlgorithms = new LinkedHashSet<>();
        if (leafPublicKey != null && leafPublicKey.getAlgorithm() != null) {
            candidateAlgorithms.add(leafPublicKey.getAlgorithm());
        }
        candidateAlgorithms.add("RSA");
        candidateAlgorithms.add("EC");
        candidateAlgorithms.add("Ed25519");
        candidateAlgorithms.add("EdDSA");
        candidateAlgorithms.add("RSASSA-PSS");

        for (String alg : candidateAlgorithms) {
            try {
                KeyFactory kf = KeyFactory.getInstance(alg);
                return kf.generatePrivate(spec);
            } catch (GeneralSecurityException ignored) {
                // Try next algorithm.
            }
        }
        throw new HarnessConfigException(
                "Unsupported or malformed PKCS#8 clientKeyPem private key.",
                "clientCertPem/clientKeyPem");
    }

    private static void verifyKeyPairMatch(PrivateKey privateKey, PublicKey publicKey) {
        String keyAlg = publicKey.getAlgorithm();
        final String sigAlg;
        if ("RSA".equalsIgnoreCase(keyAlg)) {
            sigAlg = "SHA256withRSA";
        } else if ("EC".equalsIgnoreCase(keyAlg)) {
            sigAlg = "SHA256withECDSA";
        } else if ("Ed25519".equalsIgnoreCase(keyAlg) || "EdDSA".equalsIgnoreCase(keyAlg)) {
            sigAlg = "Ed25519";
        } else if ("RSASSA-PSS".equalsIgnoreCase(keyAlg)) {
            sigAlg = "RSASSA-PSS";
        } else {
            throw new HarnessConfigException(
                    "Unsupported client certificate public key algorithm: " + keyAlg,
                    "clientCertPem/clientKeyPem");
        }

        try {
            Signature sig = Signature.getInstance(sigAlg);
            sig.initSign(privateKey);
            sig.update(KEY_MATCH_PROBE);
            byte[] signed = sig.sign();

            sig.initVerify(publicKey);
            sig.update(KEY_MATCH_PROBE);
            if (!sig.verify(signed)) {
                throw new HarnessConfigException(
                        "Client private key does not match client certificate public key.",
                        "clientCertPem/clientKeyPem");
            }
        } catch (HarnessConfigException hce) {
            throw hce;
        } catch (GeneralSecurityException ex) {
            throw new HarnessConfigException(
                    "Client private key does not match client certificate public key.",
                    "clientCertPem/clientKeyPem");
        }
    }

    private static List<byte[]> extractPemBlocks(String pem, String expectedLabel, String fieldName) {
        if (pem == null || pem.isBlank()) {
            throw new HarnessConfigException(fieldName + " must not be empty or whitespace.", fieldName);
        }

        List<byte[]> blocks = new ArrayList<>(2);
        int cursor = 0;
        final String beginPrefix = "-----BEGIN ";

        while (cursor < pem.length()) {
            cursor = skipPemWhitespace(pem, cursor);
            if (cursor >= pem.length()) {
                break;
            }

            if (!pem.startsWith(beginPrefix, cursor)) {
                throw new HarnessConfigException("Invalid PEM block header in " + fieldName + ".", fieldName);
            }

            int labelStart = cursor + beginPrefix.length();
            int labelEnd = pem.indexOf("-----", labelStart);
            if (labelEnd <= labelStart) {
                throw new HarnessConfigException("Malformed PEM block header in " + fieldName + ".", fieldName);
            }

            String label = pem.substring(labelStart, labelEnd);
            if (label.indexOf('\r') >= 0 || label.indexOf('\n') >= 0) {
                throw new HarnessConfigException("Malformed PEM block label in " + fieldName + ".", fieldName);
            }
            if (!expectedLabel.equals(label)) {
                throw new HarnessConfigException(
                        fieldName + " must contain only " + expectedLabel + " PEM blocks.",
                        fieldName);
            }

            int bodyStart = labelEnd + 5;
            String endMarker = "-----END " + label + "-----";
            int endIdx = pem.indexOf(endMarker, bodyStart);
            if (endIdx < 0) {
                throw new HarnessConfigException("Unterminated PEM block in " + fieldName + ".", fieldName);
            }

            String rawBody = pem.substring(bodyStart, endIdx);
            String cleanBase64 = stripPemWhitespace(rawBody);
            if (cleanBase64.isEmpty()) {
                throw new HarnessConfigException("Empty PEM block body in " + fieldName + ".", fieldName);
            }

            try {
                blocks.add(Base64.getDecoder().decode(cleanBase64));
            } catch (IllegalArgumentException ex) {
                throw new HarnessConfigException("Invalid Base64 data in " + fieldName + " PEM block.", fieldName);
            }

            cursor = endIdx + endMarker.length();
        }

        if (blocks.isEmpty()) {
            throw new HarnessConfigException(
                    fieldName + " did not contain any PEM-encoded " + expectedLabel + " blocks.",
                    fieldName);
        }
        return blocks;
    }

    private static int skipPemWhitespace(String s, int index) {
        int i = index;
        while (i < s.length()) {
            char c = s.charAt(i);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                i++;
            } else {
                break;
            }
        }
        return i;
    }

    private static String stripPemWhitespace(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static char[] generateEphemeralPassword() {
        byte[] randomBytes = new byte[24];
        new SecureRandom().nextBytes(randomBytes);
        String encoded = Base64.getEncoder().encodeToString(randomBytes);
        Arrays.fill(randomBytes, (byte) 0);
        return encoded.toCharArray();
    }
}
