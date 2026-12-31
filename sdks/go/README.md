# AI Harness Platform Go SDK (`github.com/platform/ai-harness-go`)

Zero-external-dependency Go client SDK for the **AI Harness Platform (Release 1)** HTTPS API.

Targets **Go 1.23+** using only the Go standard library.

## Security & Transport Guarantees

- **HTTPS + Mutual TLS**: Enforces `https://` (`TLS 1.2+`), rejects plain `http://` (including `http://localhost`), rejects embedded URL credentials, fragments, and placeholder hosts (`example.invalid`, `*.invalid`, `replace-me`, `placeholder`, `todo`, `changeme`), disables `HTTP_PROXY`/`HTTPS_PROXY` environment hijacking (`Proxy: nil`), supports custom root CAs (`CAPEM`) and mutual TLS client certificates (`ClientCertPEM` + `ClientKeyPEM`), and rejects partial cert/key configurations.
- **Zero Redirects & Zero Retries**: Never follows `3xx` redirects (fails closed with `*TransportError`) and never automatically retries uncertain billing or write calls.
- **32 KiB Strict JSON**: Enforces `32 KiB` (`MaxRequestBytes`) request caps client-side before sending, caps response reads (`DefaultMaxResponseBytes = 128 KiB`), rejects UTF-8 BOMs, rejects duplicate JSON object keys at any nesting depth, rejects trailing tokens, and rejects unknown response fields (`DisallowUnknownFields()`).
- **`Cache-Control: no-store` Verification**: Verifies protected `/v1/*` `2xx` responses carry `Cache-Control: no-store` by default (`RequireNoStore`).
- **Zero Sensitive Error Leakage**: `*ConfigError`, `*ValidationError`, `*TransportError`, and `*APIError` never embed raw prompts, helpdesk notes, or Bearer tokens in `Error()` strings.

---

## Usage

### 1. Configure Client with Custom CA, Mutual TLS, and Short-Lived RS256 Token Provider

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	harness "github.com/platform/ai-harness-go"
)

func main() {
	caPEM, err := os.ReadFile("/etc/harness/tls/ca.pem")
	if err != nil {
		panic(err)
	}
	clientCertPEM, err := os.ReadFile("/etc/harness/tls/client.crt")
	if err != nil {
		panic(err)
	}
	clientKeyPEM, err := os.ReadFile("/etc/harness/tls/client.key")
	if err != nil {
		panic(err)
	}

	// TokenProvider must supply an RFC 8725 RS256 JWT (lifetime <= 5 minutes)
	// carrying approved kid, iss, aud, tenant, app, and sub claims.
	proposerTokens := func(ctx context.Context) (string, error) {
		return mintShortLivedRS256JWT(ctx, "agent-proposer")
	}

	client, err := harness.NewClient(harness.Config{
		BaseURL:          "https://harness-api.corp.example.com:8443",
		TokenProvider:    proposerTokens,
		CAPEM:            caPEM,
		ClientCertPEM:    clientCertPEM,
		ClientKeyPEM:     clientKeyPEM,
		Timeout:          10 * time.Second,
		ConnectTimeout:   3 * time.Second,
		MaxResponseBytes: harness.DefaultMaxResponseBytes,
	})
	if err != nil {
		panic(err)
	}
	defer client.Close()

	ctx := context.Background()

	// Optional liveness & readiness probes
	if _, err := client.Healthz(ctx); err != nil {
		panic(err)
	}
	if _, err := client.Readyz(ctx); err != nil {
		panic(err)
	}

	// 1. Governed Synchronous Inference (POST /v1/inference)
	infResp, err := client.Infer(ctx, harness.InferenceRequest{
		RunID:  "run_01J9Z4K8M2",
		Route:  harness.KnowledgeRoute,
		Prompt: "Summarize the standard RMA escalation procedure for enterprise tier tickets.",
	})
	if err != nil {
		handleError(err)
		return
	}
	fmt.Printf("Model=%s Policy=%s Cached=%v\n", infResp.Model, infResp.PolicyVersion, infResp.Cached)

	// 2. Propose Governed Write Action (POST /v1/actions)
	propResp, err := client.ProposeAction(ctx, harness.ActionProposalRequest{
		RunID:          "run_01J9Z4K8M2",
		IdempotencyKey: "idem_ticket_4821_rev_7",
		ActionType:     harness.InternalNoteAction,
		TargetID:       "ticket-4821",
		TicketRevision: "rev-7",
		Note:           "Draft internal triage summary prepared for tier-2 review.",
	})
	if err != nil {
		handleError(err)
		return
	}
	fmt.Printf("ActionID=%s Status=%s Created=%v\n", propResp.ActionID, propResp.Status, propResp.Created)

	// 3. Inspect Governed Action (GET /v1/actions/{action_id})
	inspected, err := client.InspectAction(ctx, propResp.ActionID)
	if err != nil {
		handleError(err)
		return
	}

	// 4. Independent Review (POST /v1/actions/{action_id}/reviews)
	// Must use an authenticated reviewer principal distinct from the proposing actor.
	reviewerClient, err := harness.NewClient(harness.Config{
		BaseURL:       "https://harness-api.corp.example.com:8443",
		TokenProvider: func(ctx context.Context) (string, error) { return mintShortLivedRS256JWT(ctx, "human-reviewer-42") },
		CAPEM:         caPEM,
		ClientCertPEM: clientCertPEM,
		ClientKeyPEM:  clientKeyPEM,
	})
	if err != nil {
		panic(err)
	}
	defer reviewerClient.Close()

	reason := "Verified against ticket rev-7 and enterprise RMA Runbook."
	revResp, err := reviewerClient.ReviewAction(ctx, inspected.ActionID, harness.ActionReviewRequest{
		Decision:          harness.DecisionApprove,
		EffectFingerprint: inspected.EffectFingerprint,
		PolicyVersion:     inspected.PolicyVersion,
		Reason:            &reason,
	})
	if err != nil {
		handleError(err)
		return
	}
	fmt.Printf("Reviewed ActionID=%s Status=%s Reviewer=%s\n", revResp.ActionID, revResp.Status, revResp.Reviewer)

	// 5. Release 2: Reviewer Inbox, Dual-Control Manual Resolution & Paged Audit Events
	inbox, err := reviewerClient.ListActions(ctx, &harness.ListActionsOptions{Status: harness.StatusPending, Limit: 25})
	if err == nil {
		fmt.Printf("Pending inbox items=%d\n", len(inbox.Items))
	}
	auditPage, err := reviewerClient.ListAuditEvents(ctx, &harness.ListAuditEventsOptions{Limit: 100})
	if err == nil {
		fmt.Printf("Audit events=%d\n", len(auditPage.Items))
	}
}

func handleError(err error) {
	var cfgErr *harness.ConfigError
	var valErr *harness.ValidationError
	var trErr *harness.TransportError
	var apiErr *harness.APIError

	switch {
	case errors.As(err, &apiErr):
		fmt.Printf("API error: status=%d code=%s detail=%s\n", apiErr.StatusCode, apiErr.Code, apiErr.Detail)
	case errors.As(err, &valErr):
		fmt.Printf("Validation error: field=%s msg=%s\n", valErr.Field, valErr.Message)
	case errors.As(err, &trErr):
		fmt.Printf("Transport error: status=%d retryable=%v msg=%s\n", trErr.StatusCode, trErr.Retryable, trErr.Message)
	case errors.As(err, &cfgErr):
		fmt.Printf("Config error: field=%s msg=%s\n", cfgErr.Field, cfgErr.Message)
	default:
		fmt.Printf("Unexpected error: %v\n", err)
	}
}

func mintShortLivedRS256JWT(_ context.Context, _ string) (string, error) {
	return "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtpZC0xIn0.eyJzdWIiOiJ1c2VyIn0.c2lnbmF0dXJl", nil
}
```

## Running Tests

```bash
go test -v -race ./...
```
