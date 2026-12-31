# AI Harness Platform .NET SDK (`AiHarness.Sdk`)

Zero-NuGet-dependency **.NET 10 (C#)** client SDK for the **AI Harness Platform (Release 1)** HTTPS API.

Built exclusively on the .NET 10 Base Class Library (`System.Net.Http`, `System.Net.Security`, `System.Security.Cryptography`, `System.Text.Json`).

## Security & Transport Guarantees

- **Strict HTTPS & Mutual TLS**: Enforces `https://` (`TLS 1.2` / `TLS 1.3`), rejects plain `http://` (including loopback), rejects embedded credentials (`@`), fragments (`#`), query parameters (`?`), dot path segments, and placeholder hosts (`example.invalid`, `*.invalid`, `replace-me`, `replace_me`, `placeholder`, `todo`, `changeme`). Disables ambient proxies (`UseProxy = false`), disables automatic decompression (`DecompressionMethods.None`), pins custom root CAs (`CaPem`) strictly against only the configured trust store + hostname/IP match, and supports Windows SChannel-safe PKCS#12-reloaded mutual TLS client certificates (`ClientCertPem` + `ClientKeyPem`), rejecting partial cert/key configurations.
- **Zero Redirects & Zero Automatic Retries**: Rejects all `3xx` redirect statuses fail-closed with `HarnessTransportException` and never automatically retries uncertain billing or write calls.
- **32 KiB Strict RFC 8259 JSON**: Enforces the `32 KiB` (`HarnessConstants.MaxRequestBytes`) payload limit client-side before network transmission, enforces upfront `Content-Length` and streaming `MaxResponseBytes` (`128 KiB` default) limits, rejects byte-order marks (BOM), rejects duplicate JSON object keys at any nesting depth, rejects trailing tokens, and rejects unknown response fields.
- **`Cache-Control: no-store` Verification**: Verifies protected `/v1/*` `2xx` responses include `Cache-Control: no-store` by default (`RequireNoStore = true`).
- **Zero Secret or Prompt Leakage**: `HarnessConfigException`, `HarnessValidationException`, `HarnessTransportException`, and `HarnessApiException` scrub Bearer tokens, compact JWTs, URL userinfo, prompts, notes, and review reasons via `HarnessRedactor`.

---

## Usage

```csharp
using AiHarness.Sdk;

string caPem = await File.ReadAllTextAsync("/etc/harness/tls/ca.pem");
string clientCertPem = await File.ReadAllTextAsync("/etc/harness/tls/client.crt");
string clientKeyPem = await File.ReadAllTextAsync("/etc/harness/tls/client.key");

// GetToken must supply a fresh RFC 8725 RS256 JWT (max lifetime <= 5 minutes)
// with approved kid, iss, aud, tenant, app, and sub claims.
using var proposerClient = new HarnessClient(new HarnessClientOptions
{
    BaseUrl = "https://harness-api.corp.example.com:8443",
    GetToken = async ct => await MintShortLivedRs256JwtAsync("agent-proposer", ct),
    CaPem = caPem,
    ClientCertPem = clientCertPem,
    ClientKeyPem = clientKeyPem,
    Timeout = TimeSpan.FromSeconds(10),
    ConnectTimeout = TimeSpan.FromSeconds(3),
    MaxResponseBytes = HarnessConstants.DefaultMaxResponseBytes,
    RequireNoStore = true,
});

try
{
    // Optional liveness and readiness probes
    HealthResponse health = await proposerClient.HealthzAsync();
    ReadinessResponse ready = await proposerClient.ReadyzAsync();

    // 1. Governed Synchronous Inference (POST /v1/inference)
    InferenceResponse inference = await proposerClient.InferAsync(new InferenceRequest(
        RunId: "run_01J9Z4K8M2",
        Route: HarnessConstants.KnowledgeRoute,
        Prompt: "Summarize the standard RMA escalation procedure for enterprise tier tickets."));

    Console.WriteLine($"Model={inference.Model} Policy={inference.PolicyVersion} Cached={inference.Cached}");

    // 2. Propose Governed Write Action (POST /v1/actions)
    // Created is true on HTTP 201 Created and false on HTTP 200 OK idempotent replay.
    ActionProposalResponse proposal = await proposerClient.ProposeActionAsync(new ActionProposalRequest(
        RunId: "run_01J9Z4K8M2",
        IdempotencyKey: "idem_ticket_4821_rev_7",
        ActionType: HarnessConstants.InternalNoteAction,
        TargetId: "ticket-4821",
        TicketRevision: "rev-7",
        Note: "Draft internal triage summary prepared for tier-2 review."));

    Console.WriteLine($"ActionId={proposal.ActionId} Status={proposal.Status} Created={proposal.Created}");

    // 3. Inspect Governed Action (GET /v1/actions/{action_id})
    ActionInspectionResponse inspected = await proposerClient.InspectActionAsync(proposal.ActionId);

    // 4. Independent Review (POST /v1/actions/{action_id}/reviews)
    // Must authenticate as a reviewer principal distinct from the proposing actor.
    using var reviewerClient = new HarnessClient(new HarnessClientOptions
    {
        BaseUrl = "https://harness-api.corp.example.com:8443",
        GetToken = async ct => await MintShortLivedRs256JwtAsync("human-reviewer-42", ct),
        CaPem = caPem,
        ClientCertPem = clientCertPem,
        ClientKeyPem = clientKeyPem,
    });

    ActionReviewResponse review = await reviewerClient.ReviewActionAsync(
        inspected.ActionId,
        new ActionReviewRequest(
            Decision: ReviewDecision.Approve,
            EffectFingerprint: inspected.EffectFingerprint,
            PolicyVersion: inspected.PolicyVersion,
            Reason: "Verified against ticket rev-7 and enterprise RMA runbook."));

    Console.WriteLine($"Reviewed ActionId={review.ActionId} Status={review.Status} Reviewer={review.Reviewer}");
}
catch (HarnessApiException ex)
{
    Console.Error.WriteLine($"API error: HTTP {ex.StatusCode} code={ex.ErrorCode} retryable={ex.Retryable} detail={ex.Detail}");
}
catch (HarnessValidationException ex)
{
    Console.Error.WriteLine($"Validation error (field={ex.Field}): {ex.Message}");
}
catch (HarnessTransportException ex)
{
    Console.Error.WriteLine($"Transport error (status={ex.StatusCode}, retryable={ex.Retryable}): {ex.Message}");
}
catch (HarnessConfigException ex)
{
    Console.Error.WriteLine($"Configuration error (field={ex.Field}): {ex.Message}");
}

static ValueTask<string> MintShortLivedRs256JwtAsync(string subject, CancellationToken ct) =>
    ValueTask.FromResult("eyJhbGciOiJSUzI1NiIsImtpZCI6ImtpZC0xIn0.eyJzdWIiOiJ1c2VyIn0.c2lnbmF0dXJl");
```

---

## Release 2 Endpoints

Use `ListActionsAsync(new ListActionsOptions(Status: ActionStatus.Pending, Limit: 25))` for the keyset-paginated Reviewer Inbox (zero decrypted notes), `ResolveManualActionAsync(actionId, new ActionResolveRequest(ManualResolutionOutcome.ConfirmedNotApplied, fingerprint, note))` for dual-control manual resolution, and `ListAuditEventsAsync(new ListAuditEventsOptions(Limit: 100))` for tenant-scoped audit logs.

## Building & Running the Zero-NuGet Test Suite

```powershell
cd sdks/dotnet
dotnet build
dotnet run --project tests/AiHarness.Sdk.Tests
```
