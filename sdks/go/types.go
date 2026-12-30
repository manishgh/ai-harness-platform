// Package harness provides a hardened, zero-external-dependency Go client SDK
// for the AI Harness Platform (Release 1) HTTPS API.
//
// The client enforces mutual-TLS-ready HTTPS transport, strict duplicate-key
// and unknown-field JSON rejection, 32 KiB request caps, bounded response
// reads, zero HTTP redirect following, zero automatic retries, Cache-Control:
// no-store verification on protected /v1/ endpoints, and zero prompt, note, or
// token leakage in error values.
package harness

import (
	"context"
	"time"
)

const (
	// KnowledgeRoute is the governed Release 1 synchronous inference route.
	KnowledgeRoute = "knowledge.v1"

	// InternalNoteAction is the governed Release 1 reviewed helpdesk write action type.
	InternalNoteAction = "helpdesk.internal_note.v1"

	// MaxRequestBytes is the hard 32 KiB UTF-8 byte limit for client JSON requests.
	MaxRequestBytes int64 = 32 * 1024

	// DefaultMaxResponseBytes is the default 128 KiB UTF-8 byte cap for API responses.
	DefaultMaxResponseBytes int64 = 128 * 1024

	// DefaultTimeout is the default end-to-end HTTP request timeout.
	DefaultTimeout = 10 * time.Second

	// DefaultConnectTimeout is the default TCP dial and TLS handshake timeout.
	DefaultConnectTimeout = 3 * time.Second

	maxIdentifierRunes = 256
	maxPromptRunes     = 32768
	maxNoteRunes       = 32768
	maxReasonRunes     = 2048
	maxOutputRunes     = 262144
)

// ActionStatus represents the lifecycle state of a governed write action proposal.
type ActionStatus string

const (
	StatusPending  ActionStatus = "pending"
	StatusRejected ActionStatus = "rejected"
	StatusExpired  ActionStatus = "expired"
	StatusQueued   ActionStatus = "queued"
	StatusSending  ActionStatus = "sending"
	StatusDone     ActionStatus = "done"
	StatusBlocked  ActionStatus = "blocked"
	StatusUnknown  ActionStatus = "unknown"
)

// IsValid reports whether s is one of the eight Release 1 governed action states.
func (s ActionStatus) IsValid() bool {
	switch s {
	case StatusPending,
		StatusRejected,
		StatusExpired,
		StatusQueued,
		StatusSending,
		StatusDone,
		StatusBlocked,
		StatusUnknown:
		return true
	default:
		return false
	}
}

// ReviewDecision represents an independent reviewer's decision on a pending action.
type ReviewDecision string

const (
	DecisionApprove ReviewDecision = "approve"
	DecisionReject  ReviewDecision = "reject"
)

// IsValid reports whether d is an approved Release 1 review decision ("approve" or "reject").
func (d ReviewDecision) IsValid() bool {
	return d == DecisionApprove || d == DecisionReject
}

// InferenceRequest is the request payload for POST /v1/inference.
type InferenceRequest struct {
	RunID  string `json:"run_id"`
	Route  string `json:"route"`
	Prompt string `json:"prompt"`
}

// InferenceResponse is the response payload returned by POST /v1/inference.
type InferenceResponse struct {
	RunID              string `json:"run_id"`
	Route              string `json:"route"`
	Output             string `json:"output"`
	PolicyVersion      string `json:"policy_version"`
	Provider           string `json:"provider"`
	Model              string `json:"model"`
	Region             string `json:"region"`
	DataClassification string `json:"data_classification"`
	Cached             bool   `json:"cached"`
}

// ActionProposalRequest is the request payload for POST /v1/actions.
type ActionProposalRequest struct {
	RunID          string `json:"run_id"`
	IdempotencyKey string `json:"idempotency_key"`
	ActionType     string `json:"action_type"`
	TargetID       string `json:"target_id"`
	TicketRevision string `json:"ticket_revision"`
	Note           string `json:"note"`
}

// ActionProposalResponse is the response payload returned by POST /v1/actions.
// Created is populated from the HTTP status code (true for 201 Created, false
// for 200 OK idempotent replay).
type ActionProposalResponse struct {
	ActionID          string       `json:"action_id"`
	IdempotencyKey    string       `json:"idempotency_key"`
	Status            ActionStatus `json:"status"`
	ActionType        string       `json:"action_type"`
	TargetID          string       `json:"target_id"`
	TicketRevision    string       `json:"ticket_revision"`
	Actor             string       `json:"actor"`
	PolicyVersion     string       `json:"policy_version"`
	EffectFingerprint string       `json:"effect_fingerprint"`
	ExpiresAt         string       `json:"expires_at"`
	CreatedAt         string       `json:"created_at"`
	Created           bool         `json:"-"`
}

// ActionInspectionResponse is the response payload returned by GET /v1/actions/{action_id}.
type ActionInspectionResponse struct {
	ActionID          string       `json:"action_id"`
	IdempotencyKey    string       `json:"idempotency_key"`
	Status            ActionStatus `json:"status"`
	ActionType        string       `json:"action_type"`
	TargetID          string       `json:"target_id"`
	TicketRevision    string       `json:"ticket_revision"`
	Note              string       `json:"note"`
	Actor             string       `json:"actor"`
	Reviewer          *string      `json:"reviewer,omitempty"`
	PolicyVersion     string       `json:"policy_version"`
	EffectFingerprint string       `json:"effect_fingerprint"`
	ReceiptID         *string      `json:"receipt_id,omitempty"`
	Reason            *string      `json:"reason,omitempty"`
	ExpiresAt         string       `json:"expires_at"`
	CreatedAt         string       `json:"created_at"`
	UpdatedAt         string       `json:"updated_at"`
}

// ActionReviewRequest is the request payload for POST /v1/actions/{action_id}/reviews.
type ActionReviewRequest struct {
	Decision          ReviewDecision `json:"decision"`
	EffectFingerprint string         `json:"effect_fingerprint"`
	PolicyVersion     string         `json:"policy_version"`
	Reason            *string        `json:"reason,omitempty"`
}

// ActionReviewResponse is the response payload returned by POST /v1/actions/{action_id}/reviews.
type ActionReviewResponse struct {
	ActionID          string       `json:"action_id"`
	Status            ActionStatus `json:"status"`
	Reviewer          string       `json:"reviewer"`
	PolicyVersion     string       `json:"policy_version"`
	EffectFingerprint string       `json:"effect_fingerprint"`
	ReviewedAt        string       `json:"reviewed_at"`
}

// HealthResponse is the response payload returned by GET /healthz.
type HealthResponse struct {
	Status string `json:"status"`
	Role   string `json:"role,omitempty"`
}

// ReadinessResponse is the response payload returned by GET /readyz.
type ReadinessResponse struct {
	Status string `json:"status"`
}

// TokenProvider supplies a short-lived RFC 8725 RS256 Bearer access token (<= 5m lifetime)
// for each protected API call.
type TokenProvider func(ctx context.Context) (string, error)

// Config configures a hardened AI Harness HTTPS Client.
type Config struct {
	// BaseURL is the https:// origin of the AI Harness API (required).
	// Plain http://, embedded credentials, URL fragments, and placeholder hosts are rejected.
	BaseURL string

	// TokenProvider returns a fresh RS256 JWT for protected /v1/ endpoints.
	TokenProvider TokenProvider

	// CAPEM is an optional PEM-encoded root CA bundle used to verify the Harness server certificate.
	// When empty, the host system root CA pool is used.
	CAPEM []byte

	// ClientCertPEM is an optional PEM-encoded client certificate chain for mutual TLS.
	// Must be paired with ClientKeyPEM.
	ClientCertPEM []byte

	// ClientKeyPEM is an optional PEM-encoded client private key for mutual TLS.
	// Must be paired with ClientCertPEM.
	ClientKeyPEM []byte

	// Timeout is the maximum end-to-end request duration (defaults to 10s when 0).
	Timeout time.Duration

	// ConnectTimeout is the maximum TCP dial and TLS handshake duration (defaults to 3s when 0).
	ConnectTimeout time.Duration

	// MaxResponseBytes caps the maximum response payload read from the server (defaults to 128 KiB when 0).
	MaxResponseBytes int64

	// RequireNoStore enforces that protected /v1/ 2xx responses carry Cache-Control: no-store
	// (defaults to true when nil).
	RequireNoStore *bool
}

// BoolPtr returns a pointer to v for configuring optional boolean fields such as Config.RequireNoStore.
func BoolPtr(v bool) *bool {
	return &v
}
