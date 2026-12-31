package harness

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxErrorBodyBytes int64 = 64 * 1024

var errRedirectDisallowed = errors.New("harness: HTTP redirects are disallowed")

var placeholderHosts = map[string]struct{}{
	"example.invalid": {},
	"invalid":         {},
	"replace-me":      {},
	"replace_me":      {},
	"placeholder":     {},
	"todo":            {},
	"changeme":        {},
	"tbd":             {},
}

var placeholderLabels = map[string]struct{}{
	"replace-me":  {},
	"replace_me":  {},
	"placeholder": {},
	"todo":        {},
	"changeme":    {},
}

// Client is a concurrency-safe HTTPS client for the AI Harness Platform (Release 1).
type Client struct {
	baseURL          string
	tokenProvider    TokenProvider
	httpClient       *http.Client
	transport        *http.Transport
	maxResponseBytes int64
	requireNoStore   bool
}

// ValidateHTTPSBaseURL validates and normalizes an AI Harness base URL.
//
// It strictly requires https://, rejects plain http:// (including localhost),
// embedded credentials/userinfo, URL fragments, query strings, whitespace or
// control characters, invalid ports, path traversal segments, and placeholder
// hosts (example.invalid, *.invalid, replace-me, replace_me, placeholder, todo,
// changeme). Local mutual-TLS origins https://127.0.0.1 and https://localhost
// are allowed.
func ValidateHTTPSBaseURL(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", &ConfigError{Field: "BaseURL", Message: "base URL must be a non-empty string"}
	}
	if raw != strings.TrimSpace(raw) || containsWhitespaceOrControl(raw) {
		return "", &ConfigError{Field: "BaseURL", Message: "base URL must not contain whitespace or control characters"}
	}
	if strings.Contains(raw, "#") {
		return "", &ConfigError{Field: "BaseURL", Message: "base URL must not contain a URL fragment"}
	}

	u, err := url.Parse(raw)
	if err != nil {
		// Never include err.Error() because net/url echoes the raw URL (which could contain userinfo).
		return "", &ConfigError{Field: "BaseURL", Message: "invalid base URL syntax"}
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme == "http" {
		return "", &ConfigError{Field: "BaseURL", Message: "base URL must use https://; plain http:// is prohibited"}
	}
	if scheme != "https" || u.Opaque != "" {
		return "", &ConfigError{Field: "BaseURL", Message: "base URL must use https:// scheme"}
	}

	if u.User != nil || strings.Contains(u.Host, "@") {
		return "", &ConfigError{Field: "BaseURL", Message: "base URL must not embed credentials"}
	}
	if u.Fragment != "" {
		return "", &ConfigError{Field: "BaseURL", Message: "base URL must not contain a URL fragment"}
	}
	if u.RawQuery != "" || u.ForceQuery {
		return "", &ConfigError{Field: "BaseURL", Message: "base URL must not contain query parameters"}
	}

	host := u.Hostname()
	if host == "" {
		return "", &ConfigError{Field: "BaseURL", Message: "base URL must include a non-empty host"}
	}
	if hasEmptyPortDelimiter(u.Host) {
		return "", &ConfigError{Field: "BaseURL", Message: "base URL contains an empty TCP port"}
	}
	if portStr := u.Port(); portStr != "" {
		if err := validateTCPPort(portStr); err != nil {
			return "", err
		}
	}

	hostNorm := strings.TrimSuffix(strings.ToLower(host), ".")
	if hostNorm == "" {
		return "", &ConfigError{Field: "BaseURL", Message: "base URL must include a valid host"}
	}
	if isPlaceholderHost(hostNorm) {
		return "", &ConfigError{Field: "BaseURL", Message: "base URL uses an unconfigured placeholder host"}
	}

	if u.Path != "" && u.Path != "/" {
		for _, seg := range strings.Split(u.Path, "/") {
			if seg == "." || seg == ".." {
				return "", &ConfigError{Field: "BaseURL", Message: "base URL path must not contain '.' or '..' segments"}
			}
		}
	}

	normalized := "https://" + u.Host
	trimmedPath := strings.TrimRight(u.EscapedPath(), "/")
	if trimmedPath != "" {
		normalized += trimmedPath
	}
	return normalized, nil
}

// NewClient constructs a hardened AI Harness HTTPS Client from cfg.
func NewClient(cfg Config) (*Client, error) {
	baseURL, err := ValidateHTTPSBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}

	if cfg.Timeout < 0 {
		return nil, &ConfigError{Field: "Timeout", Message: "Timeout must not be negative"}
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}

	if cfg.ConnectTimeout < 0 {
		return nil, &ConfigError{Field: "ConnectTimeout", Message: "ConnectTimeout must not be negative"}
	}
	connectTimeout := cfg.ConnectTimeout
	if connectTimeout == 0 {
		connectTimeout = DefaultConnectTimeout
		if timeout < connectTimeout {
			connectTimeout = timeout
		}
	}

	if cfg.MaxResponseBytes < 0 {
		return nil, &ConfigError{Field: "MaxResponseBytes", Message: "MaxResponseBytes must not be negative"}
	}
	maxRespBytes := cfg.MaxResponseBytes
	if maxRespBytes == 0 {
		maxRespBytes = DefaultMaxResponseBytes
	}

	requireNoStore := true
	if cfg.RequireNoStore != nil {
		requireNoStore = *cfg.RequireNoStore
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	if len(cfg.CAPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cfg.CAPEM) {
			return nil, &ConfigError{
				Field:   "CAPEM",
				Message: "failed to parse CA certificate PEM bundle",
			}
		}
		tlsCfg.RootCAs = pool
	}

	hasCert := len(cfg.ClientCertPEM) > 0
	hasKey := len(cfg.ClientKeyPEM) > 0
	if hasCert != hasKey {
		return nil, &ConfigError{
			Field:   "ClientCertPEM/ClientKeyPEM",
			Message: "both ClientCertPEM and ClientKeyPEM must be provided together for mutual TLS",
		}
	}
	if hasCert && hasKey {
		cert, err := tls.X509KeyPair(cfg.ClientCertPEM, cfg.ClientKeyPEM)
		if err != nil {
			return nil, &ConfigError{
				Field:   "ClientCertPEM/ClientKeyPEM",
				Message: "invalid client certificate or private key PEM",
			}
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	dialer := &net.Dialer{
		Timeout:   connectTimeout,
		KeepAlive: 30 * 1e9, // 30s
	}

	transport := &http.Transport{
		Proxy:                 nil, // Explicitly ignore HTTP_PROXY / HTTPS_PROXY environment variables
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   connectTimeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 1e9, // 1s
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       60 * 1e9, // 60s
		DisableCompression:    true,     // Prevent decompression bomb amplification
	}

	httpClient := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errRedirectDisallowed
		},
	}

	return &Client{
		baseURL:          baseURL,
		tokenProvider:    cfg.TokenProvider,
		httpClient:       httpClient,
		transport:        transport,
		maxResponseBytes: maxRespBytes,
		requireNoStore:   requireNoStore,
	}, nil
}

// BaseURL returns the validated, normalized https:// base URL configured on the client.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// Close releases idle keep-alive connections held by the client's dedicated transport.
func (c *Client) Close() {
	if c != nil && c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

// Infer executes POST /v1/inference for synchronous governed inference (knowledge.v1).
func (c *Client) Infer(ctx context.Context, req InferenceRequest) (*InferenceResponse, error) {
	if err := validateInferenceRequest(req); err != nil {
		return nil, err
	}
	bodyBytes, err := MarshalBoundedJSON(req, MaxRequestBytes)
	if err != nil {
		return nil, err
	}

	rawResp, statusCode, err := c.doJSON(ctx, http.MethodPost, "/v1/inference", bodyBytes, true, []string{req.Prompt}, http.StatusOK)
	if err != nil {
		return nil, err
	}

	var wire struct {
		RunID              string `json:"run_id"`
		Route              string `json:"route"`
		Output             string `json:"output"`
		PolicyVersion      string `json:"policy_version"`
		Provider           string `json:"provider"`
		Model              string `json:"model"`
		Region             string `json:"region"`
		DataClassification string `json:"data_classification"`
		Cached             *bool  `json:"cached"`
	}
	if err := ValidateAndDecodeStrictObject(rawResp, c.maxResponseBytes, &wire); err != nil {
		return nil, wrapResponseValidationError(statusCode, err)
	}
	if wire.Cached == nil {
		return nil, wrapResponseValidationError(
			statusCode,
			&ValidationError{Field: "cached", Message: "required boolean field cached is missing or null"},
		)
	}

	out := &InferenceResponse{
		RunID:              wire.RunID,
		Route:              wire.Route,
		Output:             wire.Output,
		PolicyVersion:      wire.PolicyVersion,
		Provider:           wire.Provider,
		Model:              wire.Model,
		Region:             wire.Region,
		DataClassification: wire.DataClassification,
		Cached:             *wire.Cached,
	}
	if err := validateInferenceResponse(out); err != nil {
		return nil, wrapResponseValidationError(statusCode, err)
	}
	return out, nil
}

// ProposeAction executes POST /v1/actions to propose a governed helpdesk.internal_note.v1 write action.
// Response.Created is true on HTTP 201 Created and false on HTTP 200 OK idempotent replay.
func (c *Client) ProposeAction(ctx context.Context, req ActionProposalRequest) (*ActionProposalResponse, error) {
	if err := validateActionProposalRequest(req); err != nil {
		return nil, err
	}
	bodyBytes, err := MarshalBoundedJSON(req, MaxRequestBytes)
	if err != nil {
		return nil, err
	}

	rawResp, statusCode, err := c.doJSON(
		ctx,
		http.MethodPost,
		"/v1/actions",
		bodyBytes,
		true,
		[]string{req.Note},
		http.StatusCreated,
		http.StatusOK,
	)
	if err != nil {
		return nil, err
	}

	var out ActionProposalResponse
	if err := ValidateAndDecodeStrictObject(rawResp, c.maxResponseBytes, &out); err != nil {
		return nil, wrapResponseValidationError(statusCode, err)
	}
	if err := validateActionProposalResponse(&out); err != nil {
		return nil, wrapResponseValidationError(statusCode, err)
	}
	out.Created = statusCode == http.StatusCreated
	return &out, nil
}

// InspectAction executes GET /v1/actions/{action_id} to inspect a proposal's lifecycle state,
// decrypted note, and cryptographic binding metadata.
func (c *Client) InspectAction(ctx context.Context, actionID string) (*ActionInspectionResponse, error) {
	if err := validateActionID(actionID); err != nil {
		return nil, err
	}
	path := "/v1/actions/" + url.PathEscape(actionID)

	rawResp, statusCode, err := c.doJSON(ctx, http.MethodGet, path, nil, true, nil, http.StatusOK)
	if err != nil {
		return nil, err
	}

	var out ActionInspectionResponse
	if err := ValidateAndDecodeStrictObject(rawResp, c.maxResponseBytes, &out); err != nil {
		return nil, wrapResponseValidationError(statusCode, err)
	}
	if err := validateActionInspectionResponse(&out); err != nil {
		return nil, wrapResponseValidationError(statusCode, err)
	}
	return &out, nil
}

// ReviewAction executes POST /v1/actions/{action_id}/reviews to submit an independent
// approval or rejection bound to effect_fingerprint and policy_version.
func (c *Client) ReviewAction(
	ctx context.Context,
	actionID string,
	req ActionReviewRequest,
) (*ActionReviewResponse, error) {
	if err := validateActionID(actionID); err != nil {
		return nil, err
	}
	if err := validateActionReviewRequest(req); err != nil {
		return nil, err
	}
	bodyBytes, err := MarshalBoundedJSON(req, MaxRequestBytes)
	if err != nil {
		return nil, err
	}

	path := "/v1/actions/" + url.PathEscape(actionID) + "/reviews"
	var secrets []string
	if req.Reason != nil && *req.Reason != "" {
		secrets = []string{*req.Reason}
	}
	rawResp, statusCode, err := c.doJSON(ctx, http.MethodPost, path, bodyBytes, true, secrets, http.StatusOK)
	if err != nil {
		return nil, err
	}

	var out ActionReviewResponse
	if err := ValidateAndDecodeStrictObject(rawResp, c.maxResponseBytes, &out); err != nil {
		return nil, wrapResponseValidationError(statusCode, err)
	}
	if err := validateActionReviewResponse(&out); err != nil {
		return nil, wrapResponseValidationError(statusCode, err)
	}
	return &out, nil
}

// ListActions executes GET /v1/actions (Reviewer Inbox; never returns decrypted notes).
func (c *Client) ListActions(ctx context.Context, opts *ListActionsOptions) (*ActionListResponse, error) {
	query := url.Values{}
	if opts != nil {
		if opts.Status != "" {
			if !opts.Status.IsValid() {
				return nil, &ValidationError{Field: "status", Message: "invalid action status filter"}
			}
			query.Set("status", string(opts.Status))
		}
		if opts.Limit != 0 {
			if opts.Limit < 1 || opts.Limit > 200 {
				return nil, &ValidationError{Field: "limit", Message: "limit must be between 1 and 200"}
			}
			query.Set("limit", strconv.Itoa(opts.Limit))
		}
		if opts.Cursor != "" {
			if err := validateIdentifier(opts.Cursor, "cursor"); err != nil {
				return nil, err
			}
			query.Set("cursor", opts.Cursor)
		}
	}
	relPath := "/v1/actions"
	if encoded := query.Encode(); encoded != "" {
		relPath += "?" + encoded
	}

	rawResp, statusCode, err := c.doJSON(ctx, http.MethodGet, relPath, nil, true, nil, http.StatusOK)
	if err != nil {
		return nil, err
	}

	var out ActionListResponse
	if err := ValidateAndDecodeStrictObject(rawResp, c.maxResponseBytes, &out); err != nil {
		return nil, wrapResponseValidationError(statusCode, err)
	}
	if err := validateActionListResponse(&out); err != nil {
		return nil, wrapResponseValidationError(statusCode, err)
	}
	return &out, nil
}

// ResolveManualAction executes POST /v1/actions/{action_id}/resolve for dual-control resolution.
func (c *Client) ResolveManualAction(
	ctx context.Context,
	actionID string,
	req ActionResolveRequest,
) (*ActionResolveResponse, error) {
	if err := validateActionID(actionID); err != nil {
		return nil, err
	}
	if err := validateActionResolveRequest(req); err != nil {
		return nil, err
	}
	bodyBytes, err := MarshalBoundedJSON(req, MaxRequestBytes)
	if err != nil {
		return nil, err
	}

	path := "/v1/actions/" + url.PathEscape(actionID) + "/resolve"
	rawResp, statusCode, err := c.doJSON(
		ctx,
		http.MethodPost,
		path,
		bodyBytes,
		true,
		[]string{req.ResolutionNote},
		http.StatusOK,
	)
	if err != nil {
		return nil, err
	}

	type wireResolve struct {
		ActionID               string       `json:"action_id"`
		Status                 ActionStatus `json:"status"`
		ManualResolver1        string       `json:"manual_resolver_1"`
		ManualResolver2        *string      `json:"manual_resolver_2,omitempty"`
		ReceiptID              *string      `json:"receipt_id,omitempty"`
		ResolutionNote         *string      `json:"resolution_note,omitempty"`
		AwaitingSecondOperator *bool        `json:"awaiting_second_operator"`
		UpdatedAt              string       `json:"updated_at"`
	}
	var wire wireResolve
	if err := ValidateAndDecodeStrictObject(rawResp, c.maxResponseBytes, &wire); err != nil {
		return nil, wrapResponseValidationError(statusCode, err)
	}
	if wire.AwaitingSecondOperator == nil {
		return nil, wrapResponseValidationError(
			statusCode,
			&ValidationError{Field: "awaiting_second_operator", Message: "missing required boolean field"},
		)
	}
	out := &ActionResolveResponse{
		ActionID:               wire.ActionID,
		Status:                 wire.Status,
		ManualResolver1:        wire.ManualResolver1,
		ManualResolver2:        wire.ManualResolver2,
		ReceiptID:              wire.ReceiptID,
		ResolutionNote:         wire.ResolutionNote,
		AwaitingSecondOperator: *wire.AwaitingSecondOperator,
		UpdatedAt:              wire.UpdatedAt,
	}
	if err := validateActionResolveResponse(out); err != nil {
		return nil, wrapResponseValidationError(statusCode, err)
	}
	return out, nil
}

// ListAuditEvents executes GET /v1/audit-events for tenant-scoped paged append-only audit events.
func (c *Client) ListAuditEvents(
	ctx context.Context,
	opts *ListAuditEventsOptions,
) (*AuditEventListResponse, error) {
	query := url.Values{}
	if opts != nil {
		if opts.SinceEventID < 0 {
			return nil, &ValidationError{Field: "since_event_id", Message: "since_event_id must be non-negative"}
		}
		if opts.SinceEventID > 0 {
			query.Set("since_event_id", strconv.FormatInt(opts.SinceEventID, 10))
		}
		if opts.Limit != 0 {
			if opts.Limit < 1 || opts.Limit > 500 {
				return nil, &ValidationError{Field: "limit", Message: "limit must be between 1 and 500"}
			}
			query.Set("limit", strconv.Itoa(opts.Limit))
		}
		if opts.ActionID != "" {
			if err := validateIdentifier(opts.ActionID, "action_id"); err != nil {
				return nil, err
			}
			query.Set("action_id", opts.ActionID)
		}
	}
	relPath := "/v1/audit-events"
	if encoded := query.Encode(); encoded != "" {
		relPath += "?" + encoded
	}

	rawResp, statusCode, err := c.doJSON(ctx, http.MethodGet, relPath, nil, true, nil, http.StatusOK)
	if err != nil {
		return nil, err
	}

	var out AuditEventListResponse
	if err := ValidateAndDecodeStrictObject(rawResp, c.maxResponseBytes, &out); err != nil {
		return nil, wrapResponseValidationError(statusCode, err)
	}
	if err := validateAuditEventListResponse(&out); err != nil {
		return nil, wrapResponseValidationError(statusCode, err)
	}
	return &out, nil
}

// Healthz executes GET /healthz to check API liveness (independent of database readiness).
func (c *Client) Healthz(ctx context.Context) (*HealthResponse, error) {
	rawResp, statusCode, err := c.doJSON(ctx, http.MethodGet, "/healthz", nil, false, nil, http.StatusOK)
	if err != nil {
		return nil, err
	}

	var out HealthResponse
	if err := ValidateAndDecodeStrictObject(rawResp, c.maxResponseBytes, &out); err != nil {
		return nil, wrapResponseValidationError(statusCode, err)
	}
	if err := validateIdentifier(out.Status, "status"); err != nil {
		return nil, wrapResponseValidationError(statusCode, err)
	}
	if out.Role != "" {
		if err := validateIdentifier(out.Role, "role"); err != nil {
			return nil, wrapResponseValidationError(statusCode, err)
		}
	}
	return &out, nil
}

// Readyz executes GET /readyz to check API database readiness.
func (c *Client) Readyz(ctx context.Context) (*ReadinessResponse, error) {
	rawResp, statusCode, err := c.doJSON(ctx, http.MethodGet, "/readyz", nil, false, nil, http.StatusOK)
	if err != nil {
		return nil, err
	}

	var out ReadinessResponse
	if err := ValidateAndDecodeStrictObject(rawResp, c.maxResponseBytes, &out); err != nil {
		return nil, wrapResponseValidationError(statusCode, err)
	}
	if err := validateIdentifier(out.Status, "status"); err != nil {
		return nil, wrapResponseValidationError(statusCode, err)
	}
	return &out, nil
}

func (c *Client) doJSON(
	ctx context.Context,
	method string,
	relPath string,
	body []byte,
	protected bool,
	sensitivePayloads []string,
	expectedStatuses ...int,
) ([]byte, int, error) {
	if c == nil || c.httpClient == nil {
		return nil, 0, &ConfigError{Message: "client is not initialized; construct with NewClient"}
	}
	if ctx == nil {
		return nil, 0, &ValidationError{Field: "ctx", Message: "context must not be nil"}
	}
	if !strings.HasPrefix(relPath, "/") || strings.HasPrefix(relPath, "//") {
		return nil, 0, &ValidationError{Field: "path", Message: "request path must start with a single '/'"}
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, &TransportError{
			Message:   "request context canceled or deadline exceeded before send",
			Retryable: true,
			Err:       err,
		}
	}

	var bearerToken string
	if protected {
		if c.tokenProvider == nil {
			return nil, 0, &ConfigError{
				Field:   "TokenProvider",
				Message: "TokenProvider is required for protected /v1/ operations",
			}
		}
		tok, err := c.tokenProvider(ctx)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, 0, &TransportError{
					Message:   "token acquisition canceled or timed out",
					Retryable: true,
					Err:       ctxErr,
				}
			}
			if errors.Is(err, context.Canceled) {
				return nil, 0, &TransportError{
					Message:   "token acquisition canceled",
					Retryable: true,
					Err:       context.Canceled,
				}
			}
			if errors.Is(err, context.DeadlineExceeded) {
				return nil, 0, &TransportError{
					Message:   "token acquisition timed out",
					Retryable: true,
					Err:       context.DeadlineExceeded,
				}
			}
			return nil, 0, &ConfigError{
				Field:   "TokenProvider",
				Message: "TokenProvider failed to supply Bearer token",
			}
		}
		if err := validateBearerToken(tok); err != nil {
			return nil, 0, err
		}
		bearerToken = tok
	}

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}

	fullURL := c.baseURL + relPath
	httpReq, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, 0, &TransportError{
			Message:   "failed to construct HTTPS request",
			Retryable: false,
		}
	}

	httpReq.Header.Set("Accept", "application/json")
	if body != nil {
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.ContentLength = int64(len(body))
	}
	if protected {
		httpReq.Header.Set("Authorization", "Bearer "+bearerToken)
	}

	// Single execution only — zero automatic retries.
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		statusCode := 0
		if resp != nil {
			statusCode = resp.StatusCode
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
		}
		return nil, 0, classifyDoError(ctx, err, statusCode)
	}
	defer func() {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
	}()

	if resp.TLS == nil {
		return nil, 0, &TransportError{
			Message:   "plain HTTP response rejected; TLS connection state missing",
			Retryable: false,
		}
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, 0, &TransportError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("HTTP redirect status %d rejected", resp.StatusCode),
			Retryable:  false,
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, 0, readAndParseAPIError(resp, c.maxResponseBytes, bearerToken, sensitivePayloads)
	}

	if !containsInt(expectedStatuses, resp.StatusCode) {
		return nil, 0, &TransportError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("unexpected 2xx HTTP status %d", resp.StatusCode),
			Retryable:  false,
		}
	}

	if protected && c.requireNoStore && !hasNoStoreDirective(resp.Header) {
		return nil, 0, &TransportError{
			StatusCode: resp.StatusCode,
			Message:    "protected /v1/ response missing required Cache-Control: no-store directive",
			Retryable:  false,
		}
	}

	if resp.ContentLength > c.maxResponseBytes {
		return nil, 0, &TransportError{
			StatusCode: resp.StatusCode,
			Message: fmt.Sprintf(
				"response Content-Length (%d bytes) exceeds %d byte limit",
				resp.ContentLength,
				c.maxResponseBytes,
			),
			Retryable: false,
		}
	}

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, c.maxResponseBytes+1))
	if err != nil {
		return nil, 0, classifyDoError(ctx, err, resp.StatusCode)
	}
	if int64(len(rawBody)) > c.maxResponseBytes {
		return nil, 0, &TransportError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("response body exceeds %d byte limit", c.maxResponseBytes),
			Retryable:  false,
		}
	}

	return rawBody, resp.StatusCode, nil
}

func classifyDoError(ctx context.Context, err error, statusCode int) error {
	if errors.Is(err, errRedirectDisallowed) {
		return &TransportError{
			StatusCode: statusCode,
			Message:    "HTTP redirect rejected",
			Retryable:  false,
		}
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return &TransportError{
			StatusCode: statusCode,
			Message:    "HTTPS request canceled or timed out",
			Retryable:  true,
			Err:        ctxErr,
		}
	}
	if errors.Is(err, context.Canceled) {
		return &TransportError{
			StatusCode: statusCode,
			Message:    "HTTPS request canceled",
			Retryable:  true,
			Err:        context.Canceled,
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &TransportError{
			StatusCode: statusCode,
			Message:    "HTTPS request timed out",
			Retryable:  true,
			Err:        context.DeadlineExceeded,
		}
	}

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return &TransportError{
			StatusCode: statusCode,
			Message:    "HTTPS network timeout",
			Retryable:  true,
			Err:        context.DeadlineExceeded,
		}
	}

	if isTLSError(err) {
		return &TransportError{
			StatusCode: statusCode,
			Message:    "mutual TLS handshake or certificate verification failed",
			Retryable:  false,
		}
	}

	return &TransportError{
		StatusCode: statusCode,
		Message:    "HTTPS transport communication failed",
		Retryable:  false,
	}
}

func isTLSError(err error) bool {
	var certVerifyErr *tls.CertificateVerificationError
	var unknownAuthErr x509.UnknownAuthorityError
	var certInvalidErr x509.CertificateInvalidError
	var hostErr x509.HostnameError
	var sysRootsErr x509.SystemRootsError
	var recHdrErr tls.RecordHeaderError
	var alertErr tls.AlertError

	return errors.As(err, &certVerifyErr) ||
		errors.As(err, &unknownAuthErr) ||
		errors.As(err, &certInvalidErr) ||
		errors.As(err, &hostErr) ||
		errors.As(err, &sysRootsErr) ||
		errors.As(err, &recHdrErr) ||
		errors.As(err, &alertErr)
}

func wrapResponseValidationError(statusCode int, err error) error {
	return &TransportError{
		StatusCode: statusCode,
		Message:    "server response failed strict schema validation",
		Retryable:  false,
		Err:        err,
	}
}

func readAndParseAPIError(
	resp *http.Response,
	maxRespBytes int64,
	bearerToken string,
	sensitivePayloads []string,
) *APIError {
	capBytes := maxErrorBodyBytes
	if maxRespBytes > 0 && maxRespBytes < capBytes {
		capBytes = maxRespBytes
	}

	apiErr := &APIError{
		StatusCode: resp.StatusCode,
		Code:       defaultErrorCodeForStatus(resp.StatusCode),
		Detail:     http.StatusText(resp.StatusCode),
	}
	if resp.Body == nil {
		return apiErr
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, capBytes+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > capBytes {
		return apiErr
	}

	var parsed map[string]any
	if err := ValidateAndDecodeStrictObject(raw, capBytes, &parsed); err != nil {
		// Never dump unparsed raw bodies into APIError to prevent accidental reflection leaks.
		return apiErr
	}

	scrub := func(s string, maxRunes int) string {
		cleaned := s
		if len(bearerToken) >= 4 {
			cleaned = strings.ReplaceAll(cleaned, bearerToken, "[REDACTED]")
		}
		for _, secret := range sensitivePayloads {
			if secret == "" {
				continue
			}
			if cleaned == secret {
				cleaned = "[REDACTED]"
			} else if len(secret) >= 6 {
				cleaned = strings.ReplaceAll(cleaned, secret, "[REDACTED]")
			}
		}
		return sanitizeErrorFragment(cleaned, maxRunes)
	}

	if codeStr, ok := parsed["error"].(string); ok && strings.TrimSpace(codeStr) != "" {
		apiErr.Code = scrub(codeStr, maxErrorCodeRunes)
	} else if statusStr, ok := parsed["status"].(string); ok && strings.TrimSpace(statusStr) != "" {
		apiErr.Code = scrub(statusStr, maxErrorCodeRunes)
	}

	switch detailVal := parsed["detail"].(type) {
	case string:
		if strings.TrimSpace(detailVal) != "" {
			apiErr.Detail = scrub(detailVal, maxErrorDetailRunes)
		}
	case []any:
		// Sanitize FastAPI/Pydantic validation error arrays using ONLY field location and
		// error type — deliberately ignoring any "input" or "ctx" fields so raw prompts or
		// notes can never be echoed even by a misconfigured intermediary.
		if summary := summarizeValidationItems(detailVal); summary != "" {
			apiErr.Detail = scrub(summary, maxErrorDetailRunes)
		}
	}

	return apiErr
}

func summarizeValidationItems(items []any) string {
	parts := make([]string, 0, len(items))
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		var locParts []string
		if locs, ok := m["loc"].([]any); ok {
			for _, seg := range locs {
				switch v := seg.(type) {
				case string:
					if clean := sanitizeErrorFragment(v, 64); clean != "" {
						locParts = append(locParts, clean)
					}
				case json.Number:
					locParts = append(locParts, v.String())
				case float64:
					locParts = append(locParts, strconv.FormatInt(int64(v), 10))
				}
			}
		}
		errType, _ := m["type"].(string)
		errType = sanitizeErrorFragment(errType, 64)

		locStr := strings.Join(locParts, ".")
		switch {
		case locStr != "" && errType != "":
			parts = append(parts, fmt.Sprintf("%s (%s)", locStr, errType))
		case locStr != "":
			parts = append(parts, locStr)
		case errType != "":
			parts = append(parts, errType)
		}
		if len(parts) >= 8 {
			break
		}
	}
	if len(parts) == 0 {
		return "request validation failed"
	}
	return sanitizeErrorFragment("validation failed: "+strings.Join(parts, "; "), maxErrorDetailRunes)
}

func defaultErrorCodeForStatus(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "bad_request"
	case http.StatusUnauthorized:
		return "unauthorized"
	case http.StatusForbidden:
		return "forbidden"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusConflict:
		return "conflict"
	case http.StatusRequestEntityTooLarge:
		return "payload_too_large"
	case http.StatusUnprocessableEntity:
		return "validation_error"
	case http.StatusTooManyRequests:
		return "rate_limited"
	case http.StatusBadGateway:
		return "bad_gateway"
	case http.StatusServiceUnavailable:
		return "service_unavailable"
	case http.StatusGatewayTimeout:
		return "gateway_timeout"
	default:
		return fmt.Sprintf("http_%d", status)
	}
}

func hasNoStoreDirective(h http.Header) bool {
	values := h.Values("Cache-Control")
	if len(values) == 0 {
		return false
	}
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			directive := strings.TrimSpace(part)
			if strings.EqualFold(directive, "no-store") {
				return true
			}
		}
	}
	return false
}

func containsInt(list []int, target int) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

func containsWhitespaceOrControl(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func hasEmptyPortDelimiter(hostPort string) bool {
	if strings.HasSuffix(hostPort, "]") {
		return false
	}
	return strings.HasSuffix(hostPort, ":")
}

func validateTCPPort(portStr string) error {
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return &ConfigError{Field: "BaseURL", Message: "base URL contains a non-numeric TCP port"}
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return &ConfigError{Field: "BaseURL", Message: "base URL TCP port must be between 1 and 65535"}
	}
	return nil
}

func isPlaceholderHost(hostNorm string) bool {
	if _, ok := placeholderHosts[hostNorm]; ok {
		return true
	}
	if strings.HasSuffix(hostNorm, ".invalid") {
		return true
	}
	for _, label := range strings.Split(hostNorm, ".") {
		if _, ok := placeholderLabels[label]; ok {
			return true
		}
	}
	return false
}

func validateBearerToken(tok string) error {
	if tok == "" || strings.TrimSpace(tok) == "" {
		return &ConfigError{Field: "TokenProvider", Message: "Bearer token must be non-empty"}
	}
	if tok != strings.TrimSpace(tok) || containsWhitespaceOrControl(tok) {
		return &ConfigError{
			Field:   "TokenProvider",
			Message: "Bearer token must not contain whitespace or control characters",
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Fail-closed Request & Response Field Validators
// ---------------------------------------------------------------------------

func validateIdentifier(val string, field string) error {
	if strings.TrimSpace(val) == "" {
		return &ValidationError{Field: field, Message: "must be a non-empty, non-blank string"}
	}
	if utf8.RuneCountInString(val) > maxIdentifierRunes {
		return &ValidationError{
			Field:   field,
			Message: fmt.Sprintf("exceeds maximum length of %d characters", maxIdentifierRunes),
		}
	}
	if !utf8.ValidString(val) {
		return &ValidationError{Field: field, Message: "must be valid UTF-8"}
	}
	for _, r := range val {
		if r < 0x20 || r == 0x7f {
			return &ValidationError{Field: field, Message: "must not contain control characters"}
		}
	}
	return nil
}

func validateNonBlankText(val string, field string, maxRunes int) error {
	if strings.TrimSpace(val) == "" {
		return &ValidationError{Field: field, Message: "must be a non-empty, non-blank string"}
	}
	if !utf8.ValidString(val) {
		return &ValidationError{Field: field, Message: "must be valid UTF-8"}
	}
	if strings.ContainsRune(val, '\x00') {
		return &ValidationError{Field: field, Message: "must not contain NUL bytes"}
	}
	if utf8.RuneCountInString(val) > maxRunes {
		return &ValidationError{
			Field:   field,
			Message: fmt.Sprintf("exceeds maximum length of %d characters", maxRunes),
		}
	}
	return nil
}

func validateOutputText(val string, field string) error {
	if val == "" {
		return &ValidationError{Field: field, Message: "must be a non-empty string"}
	}
	if !utf8.ValidString(val) {
		return &ValidationError{Field: field, Message: "must be valid UTF-8"}
	}
	if strings.ContainsRune(val, '\x00') {
		return &ValidationError{Field: field, Message: "must not contain NUL bytes"}
	}
	if utf8.RuneCountInString(val) > maxOutputRunes {
		return &ValidationError{
			Field:   field,
			Message: fmt.Sprintf("exceeds maximum length of %d characters", maxOutputRunes),
		}
	}
	return nil
}

func validateActionID(actionID string) error {
	if err := validateIdentifier(actionID, "action_id"); err != nil {
		return err
	}
	if actionID != strings.TrimSpace(actionID) {
		return &ValidationError{Field: "action_id", Message: "must not have leading or trailing whitespace"}
	}
	if actionID == "." || actionID == ".." || strings.Contains(actionID, "..") {
		return &ValidationError{Field: "action_id", Message: "must not contain path traversal segments"}
	}
	if strings.ContainsAny(actionID, `/\?#`) {
		return &ValidationError{Field: "action_id", Message: "must not contain path, query, or fragment delimiters"}
	}
	lower := strings.ToLower(actionID)
	if strings.Contains(lower, "%2f") ||
		strings.Contains(lower, "%5c") ||
		strings.Contains(lower, "%2e") ||
		strings.Contains(lower, "%00") {
		return &ValidationError{Field: "action_id", Message: "must not contain percent-encoded path traversal sequences"}
	}
	return nil
}

func validateInferenceRequest(req InferenceRequest) error {
	if err := validateIdentifier(req.RunID, "run_id"); err != nil {
		return err
	}
	if req.Route != KnowledgeRoute {
		return &ValidationError{Field: "route", Message: "route must equal \"knowledge.v1\""}
	}
	if err := validateNonBlankText(req.Prompt, "prompt", maxPromptRunes); err != nil {
		return err
	}
	return nil
}

func validateInferenceResponse(resp *InferenceResponse) error {
	if err := validateIdentifier(resp.RunID, "run_id"); err != nil {
		return err
	}
	if resp.Route != KnowledgeRoute {
		return &ValidationError{Field: "route", Message: "response route must equal \"knowledge.v1\""}
	}
	if err := validateOutputText(resp.Output, "output"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.PolicyVersion, "policy_version"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.Provider, "provider"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.Model, "model"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.Region, "region"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.DataClassification, "data_classification"); err != nil {
		return err
	}
	return nil
}

func validateActionProposalRequest(req ActionProposalRequest) error {
	if err := validateIdentifier(req.RunID, "run_id"); err != nil {
		return err
	}
	if err := validateIdentifier(req.IdempotencyKey, "idempotency_key"); err != nil {
		return err
	}
	if req.ActionType != InternalNoteAction {
		return &ValidationError{
			Field:   "action_type",
			Message: "action_type must equal \"helpdesk.internal_note.v1\"",
		}
	}
	if err := validateIdentifier(req.TargetID, "target_id"); err != nil {
		return err
	}
	if err := validateIdentifier(req.TicketRevision, "ticket_revision"); err != nil {
		return err
	}
	if err := validateNonBlankText(req.Note, "note", maxNoteRunes); err != nil {
		return err
	}
	return nil
}

func validateActionProposalResponse(resp *ActionProposalResponse) error {
	if err := validateIdentifier(resp.ActionID, "action_id"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.IdempotencyKey, "idempotency_key"); err != nil {
		return err
	}
	if !resp.Status.IsValid() {
		return &ValidationError{Field: "status", Message: "invalid or missing action status"}
	}
	if err := validateIdentifier(resp.ActionType, "action_type"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.TargetID, "target_id"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.TicketRevision, "ticket_revision"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.Actor, "actor"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.PolicyVersion, "policy_version"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.EffectFingerprint, "effect_fingerprint"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.ExpiresAt, "expires_at"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.CreatedAt, "created_at"); err != nil {
		return err
	}
	return nil
}

func validateActionInspectionResponse(resp *ActionInspectionResponse) error {
	if err := validateIdentifier(resp.ActionID, "action_id"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.IdempotencyKey, "idempotency_key"); err != nil {
		return err
	}
	if !resp.Status.IsValid() {
		return &ValidationError{Field: "status", Message: "invalid or missing action status"}
	}
	if err := validateIdentifier(resp.ActionType, "action_type"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.TargetID, "target_id"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.TicketRevision, "ticket_revision"); err != nil {
		return err
	}
	if err := validateNonBlankText(resp.Note, "note", maxNoteRunes); err != nil {
		return err
	}
	if err := validateIdentifier(resp.Actor, "actor"); err != nil {
		return err
	}
	if resp.Reviewer != nil {
		if err := validateIdentifier(*resp.Reviewer, "reviewer"); err != nil {
			return err
		}
	}
	if err := validateIdentifier(resp.PolicyVersion, "policy_version"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.EffectFingerprint, "effect_fingerprint"); err != nil {
		return err
	}
	if resp.ReceiptID != nil {
		if err := validateIdentifier(*resp.ReceiptID, "receipt_id"); err != nil {
			return err
		}
	}
	if resp.Reason != nil {
		if err := validateNonBlankText(*resp.Reason, "reason", maxReasonRunes); err != nil {
			return err
		}
	}
	if err := validateIdentifier(resp.ExpiresAt, "expires_at"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.CreatedAt, "created_at"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.UpdatedAt, "updated_at"); err != nil {
		return err
	}
	return nil
}

func validateActionReviewRequest(req ActionReviewRequest) error {
	if !req.Decision.IsValid() {
		return &ValidationError{Field: "decision", Message: "decision must be \"approve\" or \"reject\""}
	}
	if err := validateIdentifier(req.EffectFingerprint, "effect_fingerprint"); err != nil {
		return err
	}
	if err := validateIdentifier(req.PolicyVersion, "policy_version"); err != nil {
		return err
	}
	if req.Reason != nil {
		if err := validateNonBlankText(*req.Reason, "reason", maxReasonRunes); err != nil {
			return err
		}
	}
	return nil
}

func validateActionReviewResponse(resp *ActionReviewResponse) error {
	if err := validateIdentifier(resp.ActionID, "action_id"); err != nil {
		return err
	}
	if !resp.Status.IsValid() {
		return &ValidationError{Field: "status", Message: "invalid or missing action status"}
	}
	if err := validateIdentifier(resp.Reviewer, "reviewer"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.PolicyVersion, "policy_version"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.EffectFingerprint, "effect_fingerprint"); err != nil {
		return err
	}
	if err := validateIdentifier(resp.ReviewedAt, "reviewed_at"); err != nil {
		return err
	}
	return nil
}

func validateActionListResponse(resp *ActionListResponse) error {
	if resp.Items == nil {
		return &ValidationError{Field: "items", Message: "missing required items array"}
	}
	for i := range resp.Items {
		item := &resp.Items[i]
		if err := validateIdentifier(item.ActionID, "action_id"); err != nil {
			return err
		}
		if err := validateIdentifier(item.IdempotencyKey, "idempotency_key"); err != nil {
			return err
		}
		if !item.Status.IsValid() {
			return &ValidationError{Field: "status", Message: "invalid or missing action status"}
		}
		if err := validateIdentifier(item.ActionType, "action_type"); err != nil {
			return err
		}
		if err := validateIdentifier(item.TargetID, "target_id"); err != nil {
			return err
		}
		if err := validateIdentifier(item.TicketRevision, "ticket_revision"); err != nil {
			return err
		}
		if err := validateIdentifier(item.Actor, "actor"); err != nil {
			return err
		}
		if item.Reviewer != nil {
			if err := validateIdentifier(*item.Reviewer, "reviewer"); err != nil {
				return err
			}
		}
		if err := validateIdentifier(item.PolicyVersion, "policy_version"); err != nil {
			return err
		}
		if err := validateIdentifier(item.EffectFingerprint, "effect_fingerprint"); err != nil {
			return err
		}
		if item.ReceiptID != nil {
			if err := validateIdentifier(*item.ReceiptID, "receipt_id"); err != nil {
				return err
			}
		}
		if item.Reason != nil {
			if err := validateNonBlankText(*item.Reason, "reason", maxReasonRunes); err != nil {
				return err
			}
		}
		if item.ReconcileAttempts < 0 {
			return &ValidationError{Field: "reconcile_attempts", Message: "must be non-negative"}
		}
		if item.ManualResolver1 != nil {
			if err := validateIdentifier(*item.ManualResolver1, "manual_resolver_1"); err != nil {
				return err
			}
		}
		if item.ManualResolver2 != nil {
			if err := validateIdentifier(*item.ManualResolver2, "manual_resolver_2"); err != nil {
				return err
			}
		}
		if err := validateIdentifier(item.ExpiresAt, "expires_at"); err != nil {
			return err
		}
		if item.DispatchExpiresAt != nil {
			if err := validateIdentifier(*item.DispatchExpiresAt, "dispatch_expires_at"); err != nil {
				return err
			}
		}
		if err := validateIdentifier(item.CreatedAt, "created_at"); err != nil {
			return err
		}
		if err := validateIdentifier(item.UpdatedAt, "updated_at"); err != nil {
			return err
		}
	}
	if resp.NextCursor != nil {
		if err := validateIdentifier(*resp.NextCursor, "next_cursor"); err != nil {
			return err
		}
	}
	return nil
}

func validateActionResolveRequest(req ActionResolveRequest) error {
	if !req.Outcome.IsValid() {
		return &ValidationError{Field: "outcome", Message: "outcome must be \"confirmed_applied\" or \"confirmed_not_applied\""}
	}
	if err := validateIdentifier(req.EffectFingerprint, "effect_fingerprint"); err != nil {
		return err
	}
	if req.ReceiptID != nil {
		if err := validateIdentifier(*req.ReceiptID, "receipt_id"); err != nil {
			return err
		}
	}
	if err := validateNonBlankText(req.ResolutionNote, "resolution_note", maxReasonRunes); err != nil {
		return err
	}
	return nil
}

func validateActionResolveResponse(resp *ActionResolveResponse) error {
	if err := validateIdentifier(resp.ActionID, "action_id"); err != nil {
		return err
	}
	if !resp.Status.IsValid() {
		return &ValidationError{Field: "status", Message: "invalid or missing action status"}
	}
	if err := validateIdentifier(resp.ManualResolver1, "manual_resolver_1"); err != nil {
		return err
	}
	if resp.ManualResolver2 != nil {
		if err := validateIdentifier(*resp.ManualResolver2, "manual_resolver_2"); err != nil {
			return err
		}
	}
	if resp.ReceiptID != nil {
		if err := validateIdentifier(*resp.ReceiptID, "receipt_id"); err != nil {
			return err
		}
	}
	if resp.ResolutionNote != nil {
		if err := validateNonBlankText(*resp.ResolutionNote, "resolution_note", maxReasonRunes); err != nil {
			return err
		}
	}
	if err := validateIdentifier(resp.UpdatedAt, "updated_at"); err != nil {
		return err
	}
	return nil
}

func validateAuditEventListResponse(resp *AuditEventListResponse) error {
	if resp.Items == nil {
		return &ValidationError{Field: "items", Message: "missing required items array"}
	}
	for i := range resp.Items {
		item := &resp.Items[i]
		if item.EventID < 0 {
			return &ValidationError{Field: "event_id", Message: "must be non-negative"}
		}
		if err := validateIdentifier(item.EventUUID, "event_uuid"); err != nil {
			return err
		}
		if err := validateIdentifier(item.OccurredAt, "occurred_at"); err != nil {
			return err
		}
		if err := validateIdentifier(item.Tenant, "tenant"); err != nil {
			return err
		}
		if err := validateIdentifier(item.ActorRole, "actor_role"); err != nil {
			return err
		}
		if err := validateIdentifier(item.EventType, "event_type"); err != nil {
			return err
		}
		if item.RunID != nil {
			if err := validateIdentifier(*item.RunID, "run_id"); err != nil {
				return err
			}
		}
		if item.ActionID != nil {
			if err := validateIdentifier(*item.ActionID, "action_id"); err != nil {
				return err
			}
		}
		if item.Subject != nil {
			if err := validateIdentifier(*item.Subject, "subject"); err != nil {
				return err
			}
		}
		if item.PolicyVersion != nil {
			if err := validateIdentifier(*item.PolicyVersion, "policy_version"); err != nil {
				return err
			}
		}
		if item.EffectFingerprint != nil {
			if err := validateIdentifier(*item.EffectFingerprint, "effect_fingerprint"); err != nil {
				return err
			}
		}
		if err := validateIdentifier(item.Outcome, "outcome"); err != nil {
			return err
		}
	}
	if resp.NextSinceEventID != nil && *resp.NextSinceEventID < 0 {
		return &ValidationError{Field: "next_since_event_id", Message: "must be non-negative"}
	}
	return nil
}
