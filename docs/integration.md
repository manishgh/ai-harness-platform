# Customer Service Integration Contract (Release 1)

This document defines the normative external boundary contract required to integrate customer-operated **Policy**, **Inference**, and **Connector** services—as well as caller **RS256 JWT authentication**—with the AI Harness Platform (Release 1).

For language-independent client API schemas (`/v1/inference`, `/v1/actions`, `/v1/actions/{action_id}`, `/v1/actions/{action_id}/reviews`), see [`docs/openapi.json`](openapi.json). For cluster setup, promotion gates, and operational playbooks, see [`docs/runbook.md`](runbook.md).

---

## 1. Non-Negotiable Deployment Dependencies

The governance guarantees of AI Harness Platform hold **only** when both architectural preconditions below are enforced in the customer environment:

1. **Remove Alternative Write Credentials from Application Pods**: Agent application pods must have **zero** direct write credentials (API keys, OAuth client secrets, database write roles, webhook signing keys) and **zero** direct network egress to destination systems of record (such as helpdesk or CRM backends). The Harness API (`POST /v1/actions`) must be the sole path by which an agent application can propose an external write.
2. **Re-enforce Authorization and Durable Idempotency at the Destination**: The customer Connector and destination system must never treat `harness-worker` as an unchecked superuser. Before committing a side effect, the destination boundary must authenticate the worker's dedicated mTLS client identity **and** independently re-verify current actor and reviewer permissions, policy validity, proposal expiry, target `ticket_revision`, and durable `(tenant, idempotency_key)` deduplication across retries and database restores.

---

## 2. Shared Transport & Wire-Format Rules

All outbound calls from the Harness to customer services use `StrictMTLSClient` (`src/harness/transport.py`) and enforce the following invariants:

| Rule | Enforcement |
| :--- | :--- |
| **HTTPS Only** | Base URLs must use `https://` without embedded credentials, query strings, fragments, or `.invalid` / placeholder hostnames. Plain `http://` (including `http://127.0.0.1` and `http://localhost`) is rejected at startup and request time. |
| **Mutual TLS (Role-Separated)** | TLS 1.2+ with `ssl.CERT_REQUIRED`, server certificate CA verification, strict hostname verification, and distinct client X.509 certificates per role: **API identity** (`harness-api-tls`) calls Policy & Inference routes; **Worker identity** (`harness-worker-tls`) calls Connector routes. Customer services must reject cross-role certificates (for example, `harness-api-tls` presented to the Connector). |
| **Zero Redirects** | `follow_redirects` is disabled. Any `3xx` HTTP response from an upstream endpoint immediately fails closed as a non-retryable `TransportError`. |
| **Strict RFC 8259 JSON** | Request bodies are serialized as deterministic UTF-8 JSON (`Content-Type: application/json`). Upstream responses must be top-level JSON objects without UTF-8 BOM, duplicate object keys at any nesting depth, `NaN`/`Infinity`/`-Infinity`, NUL bytes (`\u0000`), or undeclared fields (`extra="forbid"`). |
| **Bounded Response Size** | Streaming reads abort immediately if an upstream payload exceeds `131,072` bytes (`128 KiB` default contract cap) or `max_output_bytes` (`65,536` bytes default for inference outputs). |
| **No Blind Retries** | Outbound HTTP calls execute at most once per invocation. Timeouts and `5xx` errors on `POST /generate` or `POST /execute` are never automatically retried. |

---

## 3. Policy & Inference Boundary (API Identity Only)

These routes are invoked **exclusively** by `harness-api` over mutual TLS (`policy_base_url` and `inference_base_url`). `harness-worker` and `harness-migration` pods are blocked by Kubernetes `NetworkPolicy` from reaching `policy_inference_cidrs`.

> **Path Resolution Note**: In `PolicyInferenceClient`, default relative paths are `/v1/policy/authorize`, `/v1/inference/generate`, and `/v1/policy/release` (configurable to `/authorize`, `/generate`, and `/release` when the version prefix is included in `policy_base_url` / `inference_base_url`). The logical endpoint contracts below apply identically.

### 3.1 `POST /authorize` (Pre-Call Policy Evaluation)

Evaluates caller authorization, tenant entitlements, and model/action routing before reserving quota, consulting the exact-match cache, invoking a model, persisting an action proposal, or recording a review decision.

#### Request JSON — `knowledge.v1` Inference

```json
{
  "operation": "inference",
  "tenant": "acme-corp",
  "app": "support-triage-agent",
  "sub": "user:alice@acme.example",
  "run_id": "run_01J8Z5K7M2Q4R6T8V0X2Y4Z6",
  "route": "knowledge.v1",
  "prompt": "Summarize the SLA escalation steps for Severity-2 tickets."
}
```

#### Request JSON — `helpdesk.internal_note.v1` Action Proposal

```json
{
  "operation": "action.propose",
  "tenant": "acme-corp",
  "app": "support-triage-agent",
  "sub": "agent:triage-bot-prod",
  "run_id": "run_01J8Z5K7M2Q4R6T8V0X2Y4Z6",
  "action_type": "helpdesk.internal_note.v1",
  "target_id": "ticket-4821",
  "ticket_revision": "rev-19",
  "idempotency_key": "idem-ticket-4821-rev-19-note-1",
  "effect_fingerprint": "sha256:9c3d3fbe7f22dca91408e76c4deea73ecd4e75d0e55c46ad817c6d947e8fa9d9"
}
```

#### Request JSON — `helpdesk.internal_note.v1` Independent Review

```json
{
  "operation": "action.review",
  "tenant": "acme-corp",
  "app": "review-console",
  "sub": "user:bob.reviewer@acme.example",
  "action_id": "act_01J8Z5P4N6Q8S0U2W4Y6A8C0",
  "actor": "agent:triage-bot-prod",
  "decision": "approve",
  "action_type": "helpdesk.internal_note.v1",
  "target_id": "ticket-4821",
  "ticket_revision": "rev-19",
  "effect_fingerprint": "sha256:9c3d3fbe7f22dca91408e76c4deea73ecd4e75d0e55c46ad817c6d947e8fa9d9",
  "policy_version": "pol-2026-04-15.2"
}
```

#### Response JSON (`PolicyAuthorizeResponse`)

Allowed `knowledge.v1` inference response:

```json
{
  "allowed": true,
  "policy_version": "pol-2026-04-15.2",
  "policy_generation": "gen-20260415-02",
  "provider": "azure-openai",
  "model": "gpt-4o-2024-11-20",
  "region": "us-east-1",
  "data_classification": "internal-confidential",
  "cache_scope": {
    "entitlements": ["kb:support-tier-2", "kb:sla-handbook"],
    "model_revision": "gpt-4o-2024-11-20-sys-v4",
    "data_revisions": {
      "kb_index": "idx-20260415-0830"
    }
  },
  "reason": null
}
```

Allowed action proposal or review response:

```json
{
  "allowed": true,
  "policy_version": "pol-2026-04-15.2",
  "policy_generation": "gen-20260415-02",
  "reason": null
}
```

Denied response (any operation):

```json
{
  "allowed": false,
  "policy_version": "pol-2026-04-15.2",
  "policy_generation": "gen-20260415-02",
  "reason": "caller_lacks_route_entitlement"
}
```

#### Field & Fail-Closed Semantics

- **`allowed`** (`StrictBool`, required): Must be JSON `true` or `false` (strings/integers rejected). When `false`, the Harness logs an audit event (`outcome="policy_denied"`) and returns `403 Forbidden` without consuming daily quota or executing downstream work.
- **`policy_version`** (`IdentifierStr`, `1..256` chars, required): Immutable identifier of the evaluated policy bundle; bound into `actions.policy_version`, `audit_events.policy_version`, and verified on `/release` and `/reviews`.
- **`policy_generation`** (`SafeStr`, `0..256` chars, required): Monotonic policy epoch mixed into the exact-match cache key so policy revocations immediately invalidate cached entries.
- **`provider`, `model`, `region`, `data_classification`** (`IdentifierStr | null`): **Mandatory and non-empty** when `allowed: true` for `knowledge.v1` inference. Missing any of these four routing attributes causes `harness-api` to fail closed (`502 Bad Gateway`) before model generation.
- **`cache_scope`** (`CacheScope | null`): Optional object containing:
  - `entitlements`: non-empty list of non-blank entitlement strings (`list[SafeStr]`)
  - `model_revision`: non-blank model/system-prompt revision string (`SafeStr`)
  - `data_revisions`: non-empty string-to-string map of retrieval/corpus revisions (`dict[SafeStr, SafeStr]`)
  If `cache_capacity > 0` in `APIConfig` but `policy_generation` is blank or `cache_scope` omits or leaves empty any of `entitlements`, `model_revision`, or `data_revisions`, `BoundedExactCache.make_key()` returns `None` and caching is bypassed fail-closed.
- **`reason`** (`ReasonStr | null`, `1..2048` chars): Bounded machine/operator denial code (must never echo raw prompts or notes).

---

### 3.2 `POST /generate` (Governed Model Invocation)

Invoked on `inference_base_url` **only** after `POST /authorize` returns `allowed: true`, daily tenant inference quota is reserved, and the exact-match cache misses (or is disabled).

#### Request JSON

```json
{
  "tenant": "acme-corp",
  "app": "support-triage-agent",
  "sub": "user:alice@acme.example",
  "run_id": "run_01J8Z5K7M2Q4R6T8V0X2Y4Z6",
  "route": "knowledge.v1",
  "prompt": "Summarize the SLA escalation steps for Severity-2 tickets.",
  "policy_version": "pol-2026-04-15.2",
  "provider": "azure-openai",
  "model": "gpt-4o-2024-11-20",
  "region": "us-east-1",
  "data_classification": "internal-confidential"
}
```

#### Response JSON (`InferenceGenerateResponse`)

```json
{
  "output": "1. Page the on-call service owner within 15 minutes...",
  "provider": "azure-openai",
  "model": "gpt-4o-2024-11-20",
  "region": "us-east-1"
}
```

#### Validation & Billing Safety Rules

- **Size & Text Validation**: `output` must be a non-empty strict UTF-8 string (`1..262,144` characters), contain zero NUL bytes (`\u0000`), and fit within `APIConfig.max_output_bytes` (default `65,536` UTF-8 bytes).
- **Approved Routing Match**: `provider`, `model`, and `region` returned by `/generate` must match the values approved by `/authorize`. Any silent fallback to an unapproved region or model fails closed and blocks release.
- **No Automatic Retry on Uncertain Billing**: If `/generate` times out, drops the connection, or returns `5xx`, the Harness records a failed audit event and returns an error to the caller without retrying, preventing unbounded duplicate token charges.

---

### 3.3 `POST /release` (Post-Generation & Post-Cache Output Gate)

Invoked on `policy_base_url` before returning any inference output to the client—**both on fresh `/generate` responses and on in-process exact cache hits**.

#### Request JSON

```json
{
  "tenant": "acme-corp",
  "app": "support-triage-agent",
  "sub": "user:alice@acme.example",
  "run_id": "run_01J8Z5K7M2Q4R6T8V0X2Y4Z6",
  "route": "knowledge.v1",
  "prompt": "Summarize the SLA escalation steps for Severity-2 tickets.",
  "output": "1. Page the on-call service owner within 15 minutes...",
  "policy_version": "pol-2026-04-15.2",
  "provider": "azure-openai",
  "model": "gpt-4o-2024-11-20",
  "region": "us-east-1",
  "data_classification": "internal-confidential",
  "cached": false
}
```

#### Response JSON (`PolicyReleaseResponse`)

```json
{
  "allowed": true,
  "policy_version": "pol-2026-04-15.2",
  "reason": null
}
```

#### Release & Cache-Control Rules

- **Matching `policy_version` Required**: `PolicyReleaseResponse.policy_version` must equal the `policy_version` returned by `/authorize` for the current request. A mismatch fails closed even if `allowed` is `true`.
- **Cache-Hit Invalidation**: When `cached: true`, if `/release` returns `allowed: false` or a mismatched `policy_version`, `BoundedExactCache.record_rejected_hit()` immediately evicts the cached entry and denies the response.
- **HTTP Response Headers**: All `/v1/inference` responses include `Cache-Control: no-store` so gateways, proxies, and client SDKs never cache governed outputs outside the Harness policy loop.

---

## 4. Connector Boundary (Worker Identity Only)

Connector routes on `connector_base_url` are invoked **exclusively** by `harness-worker` (and `harness reconcile` running under worker credentials) using the worker mTLS client certificate (`harness-worker-tls`).

> **Path Resolution Note**: In `ConnectorClient`, default relative paths are `/v1/connector/execute` and `/v1/connector/status/{idempotency_key}` (or `/v1/connector/status?idempotency_key=...`), configurable to `/execute` and `/status/{idempotency_key}` relative to `connector_base_url`.

### 4.1 Canonical `effect_fingerprint` Computation

Both the Harness (`harness.crypto.compute_effect_fingerprint`) and the customer Connector compute `effect_fingerprint` identically as `"sha256:" + hex(SHA-256(UTF-8(canonical_json(fields))))`, where `canonical_json` sorts keys lexicographically with compact separators (`","`, `":"`) and `ensure_ascii=False` over the six non-empty strings:

```json
{"action_type":"helpdesk.internal_note.v1","idempotency_key":"idem-ticket-4821-rev-19-note-1","note":"Customer confirmed workaround on bridge.","target_id":"ticket-4821","tenant":"acme-corp","ticket_revision":"rev-19"}
```

---

### 4.2 `POST /execute` (Approved Action Execution)

Dispatches a single reviewed, approved (`queued -> sending`) write action after reserving one unit from the tenant's `daily_write_limit`.

#### Request JSON

```json
{
  "action_id": "act_01J8Z5P4N6Q8S0U2W4Y6A8C0",
  "tenant": "acme-corp",
  "idempotency_key": "idem-ticket-4821-rev-19-note-1",
  "run_id": "run_01J8Z5K7M2Q4R6T8V0X2Y4Z6",
  "action_type": "helpdesk.internal_note.v1",
  "target_id": "ticket-4821",
  "ticket_revision": "rev-19",
  "note": "Customer confirmed workaround on bridge.",
  "actor": "agent:triage-bot-prod",
  "reviewer": "user:bob.reviewer@acme.example",
  "policy_version": "pol-2026-04-15.2",
  "effect_fingerprint": "sha256:9c3d3fbe7f22dca91408e76c4deea73ecd4e75d0e55c46ad817c6d947e8fa9d9",
  "expires_at": "2026-04-15T14:30:00Z"
}
```

#### Response JSON (`ConnectorExecuteResponse`)

Committed outcome:

```json
{
  "status": "committed",
  "action_id": "act_01J8Z5P4N6Q8S0U2W4Y6A8C0",
  "idempotency_key": "idem-ticket-4821-rev-19-note-1",
  "effect_fingerprint": "sha256:9c3d3fbe7f22dca91408e76c4deea73ecd4e75d0e55c46ad817c6d947e8fa9d9",
  "receipt_id": "rcpt_hd_8841209",
  "reason": null
}
```

Authoritatively denied outcome (no side effect committed):

```json
{
  "status": "denied",
  "action_id": "act_01J8Z5P4N6Q8S0U2W4Y6A8C0",
  "idempotency_key": "idem-ticket-4821-rev-19-note-1",
  "effect_fingerprint": "sha256:9c3d3fbe7f22dca91408e76c4deea73ecd4e75d0e55c46ad817c6d947e8fa9d9",
  "receipt_id": null,
  "reason": "ticket_revision_conflict"
}
```

#### Mandatory Destination Checks

Before writing to the destination helpdesk system, the Connector **must** enforce all five checks atomically:

1. **Current Actor & Reviewer Permissions**: Confirm `actor` and `reviewer` are distinct (`actor != reviewer`), belong to `tenant`, and both currently hold active propose/approve entitlements (catching revocations that occurred after `reviewed_at`).
2. **Policy & Expiry Validity**: Verify `policy_version` has not been revoked by an emergency policy block, `action_type` is currently enabled at the destination, and the proposal has not passed its authoritative execution deadline (`expires_at`).
3. **Target Optimistic Concurrency (`ticket_revision`)**: Verify the helpdesk ticket `target_id` in `tenant` is still at `ticket_revision`. If the ticket was modified after proposal time, return `{"status": "denied", "reason": "ticket_revision_conflict"}` without writing the note.
4. **Effect Fingerprint Integrity**: Recompute `effect_fingerprint` over `{action_type, idempotency_key, note, target_id, tenant, ticket_revision}` and deny if it differs from the request `effect_fingerprint`.
5. **Durable Idempotency Across Retries and Restores**: Persist `(tenant, idempotency_key) -> (action_id, effect_fingerprint, receipt_id)` in the same durable destination transaction as the internal note.
   - If `(tenant, idempotency_key)` was already committed with the **same** `action_id` and `effect_fingerprint`, return the original `committed` payload and `receipt_id` without creating a second note.
   - If `(tenant, idempotency_key)` exists with a **different** `effect_fingerprint` or `action_id`, return `status: "denied"` (`reason: "idempotency_key_conflict"`).

#### Worker State-Transition Rules on `POST /execute`

- **`status == "committed"`**: `harness-worker` verifies non-empty `receipt_id` **and** exact equality on `action_id`, `idempotency_key`, and `effect_fingerprint`, then atomically records the audit event and transitions `sending -> done`. If any echoed field mismatches or `receipt_id` is absent, the worker refuses `done` and transitions `sending -> unknown`.
- **`status == "denied"`**: `harness-worker` records `reason` in `actions` and `audit_events` and transitions `sending -> blocked` (terminal).
- **Transport Error, Timeout, `5xx`, or Invalid JSON**: `harness-worker` **never** transitions the row back to `queued`. It transitions `sending -> unknown` and triggers `HarnessUnknownReceiptPersisting` if unresolved after 1 minute.

---

### 4.3 `GET /status/{idempotency_key}` (Authoritative Read-Only Receipt Lookup)

Read-only endpoint queried by `harness-worker` before recovering a stale `sending` lease (`claimed_at` older than `stale_sending_seconds`, default `90s`) and by operators running `harness reconcile --action-id <action_id>`.

- **Request**: `GET /status/{URL-encoded idempotency_key}?tenant=<tenant>&action_id=<action_id>` (with `Accept: application/json`; must never mutate destination state).

#### Response JSON (`ConnectorStatusResponse`)

```json
{
  "status": "committed",
  "action_id": "act_01J8Z5P4N6Q8S0U2W4Y6A8C0",
  "idempotency_key": "idem-ticket-4821-rev-19-note-1",
  "effect_fingerprint": "sha256:9c3d3fbe7f22dca91408e76c4deea73ecd4e75d0e55c46ad817c6d947e8fa9d9",
  "receipt_id": "rcpt_hd_8841209",
  "reason": null
}
```

Allowed `status` values (`Literal["committed", "not_found", "pending", "denied"]`):

| `status` | Meaning at Destination | Resolution for `unknown` Action | Resolution for Stale `sending` Lease |
| :--- | :--- | :--- | :--- |
| `committed` | Side effect durably committed. Must echo `receipt_id`, `action_id`, `idempotency_key`, and `effect_fingerprint`. | Advances `unknown -> done` **only** if `action_id`, `idempotency_key`, `effect_fingerprint`, and non-empty `receipt_id` all match; otherwise stays `unknown`. | Advances `sending -> done` when all four fields match; otherwise transitions `sending -> unknown`. |
| `denied` | Destination authoritatively rejected the request without side effect (`reason` populated). | Remains `unknown` (`trg_actions_guardrails` permits `unknown -> done` only); logged for operator closure. | Transitions `sending -> blocked` with `reason`. |
| `pending` | Destination transaction is still in flight. | Remains `unknown`; operator re-checks after destination settles. | Transitions `sending -> unknown` (never re-dispatched blindly). |
| `not_found` | Destination has no record of `idempotency_key`. | Remains `unknown` (never automatically re-queued); operator verifies target ticket before authorizing a fresh proposal with a new `idempotency_key`. | Transitions `sending -> unknown` so operators confirm no late commit can land. |

---

## 5. Caller Authentication & RS256 Token Contract

Every client request to `POST /v1/inference`, `POST /v1/actions`, `GET /v1/actions/{action_id}`, and `POST /v1/actions/{action_id}/reviews` must authenticate with an RFC 8725 compliant **RS256** Bearer JWT (`src/harness/auth.py`).

### 5.1 HTTP Header Rules

- **Single `Authorization` Header**: Must be present exactly once in strict ASCII format `Authorization: Bearer <compact-jwt>`. Missing or duplicate `Authorization` headers fail closed with `401 Unauthorized`.
- **Duplicate Identity Header Rejection**: Any request carrying duplicate custom identity headers (`X-Tenant-Id`, `X-Tenant`, `X-User-Id`, `X-User`, `X-Forwarded-User`, `X-App-Id`, `X-App`, `X-Actor`, `X-Subject`, `Proxy-Authorization`) is rejected immediately (`401 Unauthorized`). Authenticated principal context (`tenant`, `app`, `sub`) is derived **exclusively** from the verified JWT payload—never from HTTP headers or request JSON.
- **Size Cap**: Compact JWT string length must not exceed `8,192` bytes (`MAX_JWT_BYTES`).

### 5.2 JOSE Header Requirements

```json
{
  "alg": "RS256",
  "typ": "JWT",
  "kid": "idp-prod-2026-q2"
}
```

- `alg`: Must be exact string `"RS256"`. Symmetric algorithms (`HS256`), `"none"`, and unconfigured algorithms are rejected.
- `kid`: Must match a key ID in `jwt.trusted_public_keys`, backed by an RSA public key of at least **`2048` bits**.
- `typ`: Optional; if present, must be `"JWT"` or `"at+jwt"` (case-insensitive).
- **Forbidden Parameters**: Presence of `jku`, `jwk`, `x5u`, `x5c`, or `crit` in the JOSE header causes immediate rejection (`forbidden_header`).
- **Strict JSON**: Duplicate JSON keys anywhere in the decoded JOSE header or payload are rejected prior to claim acceptance.

### 5.3 Required JWT Claims & Lifetime Bounds

```json
{
  "iss": "https://idp.acme.example",
  "aud": "ai-harness-api",
  "tenant": "acme-corp",
  "app": "support-triage-agent",
  "sub": "user:alice@acme.example",
  "iat": 1776261600,
  "exp": 1776261900,
  "jti": "tok_01J8Z5K1A2B3C4D5E6F7G8H9"
}
```

| Claim | Type | Validation Rule |
| :--- | :--- | :--- |
| `iss` | `string` | Non-empty (`<= 256` chars, no control chars or surrounding whitespace); must exactly match `jwt.issuer`. |
| `aud` | `string \| list[string]` | Must equal (or be a non-empty string array containing) `jwt.audience`. |
| `tenant` | `string` | Non-empty (`<= 256` chars, no control chars or surrounding whitespace); partitions quotas, action visibility, AAD encryption, and audit events. |
| `app` | `string` | Non-empty (`<= 256` chars); identifies the calling agent or review application for policy evaluation. |
| `sub` | `string` | Non-empty (`<= 256` chars); binds `actor_sub` on `POST /v1/actions` and enforces `reviewer_sub != actor_sub` on `POST /v1/actions/{action_id}/reviews`. |
| `iat` | `number` | Finite Unix timestamp (seconds; booleans and `NaN`/`Infinity` rejected). Must satisfy `iat <= now + clock_skew_seconds` (default skew `5s`). |
| `exp` | `number` | Finite Unix timestamp. Must satisfy `exp > iat`, **`exp - iat <= 300` seconds** (5-minute maximum token lifetime), and `now <= exp + clock_skew_seconds`. |
| `nbf` | `number` (optional) | When present and non-null, must be finite and satisfy `now + clock_skew_seconds >= nbf`. |
| `jti` | `string` (optional) | When present and non-null, must be a non-empty string (`<= 256` chars) without control characters. |
