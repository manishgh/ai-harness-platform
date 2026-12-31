# `@ai-harness/sdk` — TypeScript (Node.js) Client SDK

Production-grade, **zero-runtime-dependency** TypeScript / Node.js client SDK for the **AI Harness Platform (Release 1)**.

## Key Security & Transport Guarantees

- **HTTPS / TLS 1.2+ Only**: Rejects plain `http://` (including loopback), embedded URL credentials, URL fragments, and unconfigured placeholder hostnames (`example.invalid`, `*.invalid`, `replace-me`, `placeholder`, `todo`, `changeme`).
- **Mutual TLS (mTLS) Ready**: Supports custom root CA bundles (`ca`) and paired client certificates (`cert` + `key`) with strict certificate chain verification (`rejectUnauthorized: true`).
- **Per-Request Short-Lived RS256 JWT Provider**: Invokes `getToken()` on every protected `/v1/*` call and validates visible-ASCII token syntax before dispatch.
- **32 KiB Client-Side Payload Cap**: Rejects requests exceeding `32,768` UTF-8 bytes (`HarnessValidationError`) prior to network transmission.
- **Zero Redirects & Zero Automatic Retries**: Explicitly fails closed on any `3xx` redirect response (`HarnessTransportError`) and never automatically replays inference or write-action requests.
- **Strict RFC 8259 JSON & Duplicate-Key Rejection**: Rejects UTF-8 BOM, non-standard numeric constants, oversized responses (`maxResponseBytes`, default `128 KiB`), missing `Cache-Control: no-store` headers, and **duplicate JSON keys at any nesting depth**.
- **Zero Prompt / Note / Token Leakage**: Sanitized error classes scrub Bearer credentials, prompts, and action notes from all exception messages and structured error details.

## Requirements

- **Node.js `>= 22.0.0`** (runs `.ts` natively out of the box on Node 24+ with zero `npm install`, or compiles to `./dist` via `tsc`).

## Usage

### 1. Client Setup (Short-Lived RS256 JWT + Custom CA / mTLS)

```ts
import { readFileSync } from "node:fs";
import {
  HarnessClient,
  INTERNAL_NOTE_ACTION,
  KNOWLEDGE_ROUTE,
} from "@ai-harness/sdk";

const actorClient = new HarnessClient({
  baseUrl: "https://harness.internal.example.com",
  // Mint or fetch a fresh short-lived (<= 5 min) RFC 8725 RS256 JWT per call
  getToken: async () => fetchShortLivedRs256Token({ sub: "agent-triage-01" }),
  ca: readFileSync("/etc/harness/tls/ca.pem"),
  // Optional mutual TLS client credentials (must provide both cert and key together)
  cert: readFileSync("/etc/harness/tls/client.crt"),
  key: readFileSync("/etc/harness/tls/client.key"),
  timeoutMs: 10_000,
  maxResponseBytes: 131_072,
  requireNoStore: true,
});
```

### 2. Governed Inference (`POST /v1/inference`)

```ts
const inference = await actorClient.infer({
  run_id: "run_2026_0001",
  route: KNOWLEDGE_ROUTE,
  prompt: "Summarize enterprise password reset runbook steps.",
});

console.log(inference.output, inference.policy_version, inference.cached);
```

### 3. Propose Write Action (`POST /v1/actions`)

```ts
const proposal = await actorClient.proposeAction({
  run_id: "run_2026_0001",
  idempotency_key: "idem_ticket_4821_rev3",
  action_type: INTERNAL_NOTE_ACTION,
  target_id: "ticket_4821",
  ticket_revision: "rev_3",
  note: "Verified user identity factor reset audit trail; awaiting tier-2 sign-off.",
});

// `proposal.created` is true on HTTP 201, false on HTTP 200 idempotent replay
console.log(proposal.action_id, proposal.effect_fingerprint, proposal.created);
```

### 4. Independent Action Inspection & Review (`GET /v1/actions/{id}`, `POST /v1/actions/{id}/reviews`)

```ts
const reviewerClient = new HarnessClient({
  baseUrl: "https://harness.internal.example.com",
  getToken: async () => fetchShortLivedRs256Token({ sub: "reviewer-secops-02" }),
  ca: readFileSync("/etc/harness/tls/ca.pem"),
});

const inspected = await reviewerClient.inspectAction(proposal.action_id);

const reviewed = await reviewerClient.reviewAction(inspected.action_id, {
  decision: "approve",
  effect_fingerprint: inspected.effect_fingerprint,
  policy_version: inspected.policy_version,
  reason: "Confirmed against ticket revision rev_3.",
});

console.log(reviewed.status, reviewed.reviewed_at);
```

### 5. Release 2: Reviewer Inbox, Dual-Control Resolution & Audit Events

```ts
const inbox = await reviewerClient.listActions({ status: "pending", limit: 25 });
const resolved = await operator2Client.resolveManualAction(actionId, {
  outcome: "confirmed_not_applied",
  effect_fingerprint: fingerprint,
  resolution_note: "Verified absent in downstream system.",
});
const auditPage = await reviewerClient.listAuditEvents({ since_event_id: 0, limit: 100 });
```

### 6. Liveness & Readiness Probes (`GET /healthz`, `GET /readyz`)

```ts
const liveness = await actorClient.healthz();
const readiness = await actorClient.readyz();
```

### 6. Fail-Closed Error Handling

```ts
import {
  HarnessAPIError,
  HarnessConfigError,
  HarnessTransportError,
  HarnessValidationError,
} from "@ai-harness/sdk";

try {
  await actorClient.infer({
    run_id: "run_2026_0002",
    route: KNOWLEDGE_ROUTE,
    prompt: "Check KB article 404.",
  });
} catch (err) {
  if (err instanceof HarnessValidationError) {
    // Client-side schema failure or >32 KiB payload (never sent over the wire)
  } else if (err instanceof HarnessAPIError) {
    // Server 4xx/5xx (e.g., 401, 403, 409, 429, 503) — prompt/note/token never leaked
    console.error(err.statusCode, err.errorCode);
  } else if (err instanceof HarnessTransportError) {
    // Network/TLS failure, timeout/abort, 3xx redirect, duplicate JSON key, or missing no-store
    console.error(err.statusCode, err.message);
  } else if (err instanceof HarnessConfigError) {
    // Invalid baseUrl, TLS configuration, or token provider output
    console.error(err.message);
  }
}
```

## Running Tests

Runs directly on Node.js 24+ using native TypeScript support and `node:test`:

```bash
node --test test/client.test.ts
```
