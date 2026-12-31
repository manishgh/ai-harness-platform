# `ai-harness-sdk` — Python Client SDK

Production-grade, **zero-external-runtime-dependency** Python client SDK for the **AI Harness Platform** HTTPS API (supports plain LLM apps via `infer()` as well as tool-using agents via `propose_action()`, `list_actions()`, `inspect_action()`, `review_action()`, `resolve_manual_action()`, and `list_audit_events()`).

Built exclusively on the Python 3.12+ standard library (`http.client`, `ssl`, `socket`, `json`, `urllib.parse`, `dataclasses`, `enum`, `typing`) with 100% schema fidelity to `docs/openapi.json`.

## Key Security & Transport Guarantees

- **HTTPS / TLS 1.2+ Only**: Unconditionally rejects plain `http://` (including loopback), embedded URL credentials, query parameters, URL fragments, path traversal segments, and placeholder hosts (`example.invalid`, `*.invalid`, `replace-me`, `placeholder`, `todo`, `changeme`, `tbd`).
- **Mutual TLS (mTLS) Hardened**: Builds an isolated `ssl.SSLContext` (`PROTOCOL_TLS_CLIENT`, `TLSVersion.TLSv1_2` minimum, `OP_NO_COMPRESSION`, `CERT_REQUIRED`, `check_hostname = True`) supporting custom `ca_file` / inline `ca_pem` trust roots and paired `cert_file` + `key_file` client certificates.
- **Per-Request Short-Lived RS256 JWT Provider**: Invokes `token_provider()` on every protected `/v1/*` call and validates visible-ASCII Bearer token syntax prior to transmission.
- **32 KiB Outbound Payload Cap**: Rejects serialized JSON payloads exceeding `32,768` UTF-8 bytes (`HarnessValidationError`) before opening a network socket.
- **Zero Redirects & Zero Automatic Retries**: Sends `Accept-Encoding: identity`, rejects compressed responses, explicitly fails closed on any HTTP `3xx` redirect (`HarnessTransportError`), and executes at most one attempt per call.
- **Strict RFC 8259 JSON & Schema Validation**: Rejects UTF-8/UTF-16/UTF-32 BOMs, invalid UTF-8, `NaN`/`Infinity`, trailing data, unknown fields (`additionalProperties: false`), missing `Cache-Control: no-store` on `/v1/*` 2xx responses, oversized responses (`max_response_bytes`, default `128 KiB`), and **duplicate JSON keys at any nesting depth**.
- **Zero Prompt / Note / Token Leakage**: Frozen dataclasses suppress sensitive fields from `repr()`, and all `HarnessError` subclasses scrub Bearer credentials, compact JWTs, raw prompts, action notes, and control characters.

## Requirements

- **Python `>= 3.12`** (tested on Python 3.12–3.14, zero third-party runtime packages).

## Usage

### 1. Client Setup (RS256 JWT Provider + Custom CA / mTLS)

```python
from ai_harness_sdk import (
    ActionProposalRequest,
    ActionReviewRequest,
    ClientConfig,
    HarnessClient,
    INTERNAL_NOTE_ACTION,
    InferenceRequest,
    KNOWLEDGE_ROUTE,
    ReviewDecision,
)

config = ClientConfig(
    base_url="https://harness.corp.internal:8443",
    # Return a fresh short-lived (<= 5 min) RFC 8725 RS256 JWT per call
    token_provider=lambda: mint_short_lived_rs256_jwt(sub="agent-triage-01"),
    ca_file="/etc/harness/tls/ca.crt",
    # Optional mutual TLS client credentials (must be provided together)
    cert_file="/etc/harness/tls/client.crt",
    key_file="/etc/harness/tls/client.key",
    timeout_seconds=10.0,
    max_response_bytes=131_072,
    require_no_store=True,
)

client = HarnessClient(config)
```

### 2. Governed Inference (`POST /v1/inference`)

```python
inference = client.infer(
    InferenceRequest(
        run_id="run_2026_0001",
        route=KNOWLEDGE_ROUTE,
        prompt="Summarize enterprise MFA reset runbook steps.",
    )
)
print(inference.output, inference.policy_version, inference.cached)
```

### 3. Propose Write Action (`POST /v1/actions`)

```python
proposal = client.propose_action(
    ActionProposalRequest(
        run_id="run_2026_0001",
        idempotency_key="idem_ticket_4821_rev3",
        action_type=INTERNAL_NOTE_ACTION,
        target_id="ticket_4821",
        ticket_revision="rev_3",
        note="Verified identity factor reset audit trail; awaiting tier-2 sign-off.",
    )
)
# proposal.created is True on HTTP 201 Created, False on HTTP 200 idempotent replay
print(proposal.action_id, proposal.effect_fingerprint, proposal.created)
```

### 4. Independent Action Inspection & Review (`GET /v1/actions/{id}`, `POST /v1/actions/{id}/reviews`)

```python
reviewer_client = HarnessClient(
    ClientConfig(
        base_url="https://harness.corp.internal:8443",
        token_provider=lambda: mint_short_lived_rs256_jwt(sub="reviewer-secops-02"),
        ca_file="/etc/harness/tls/ca.crt",
        cert_file="/etc/harness/tls/client.crt",
        key_file="/etc/harness/tls/client.key",
    )
)

inspected = reviewer_client.inspect_action(proposal.action_id)

reviewed = reviewer_client.review_action(
    inspected.action_id,
    ActionReviewRequest(
        decision=ReviewDecision.APPROVE,
        effect_fingerprint=inspected.effect_fingerprint,
        policy_version=inspected.policy_version,
        reason="Confirmed against ticket revision rev_3.",
    ),
)
print(reviewed.status, reviewed.reviewed_at)
```

### 5. Liveness & Readiness Probes (`GET /healthz`, `GET /readyz`)

```python
liveness = client.healthz()
readiness = client.readyz()
print(liveness.status, liveness.role, readiness.status)
```

### 6. Fail-Closed Error Handling

```python
from ai_harness_sdk import (
    HarnessAPIError,
    HarnessConfigError,
    HarnessTransportError,
    HarnessValidationError,
)

try:
    client.infer(
        InferenceRequest(
            run_id="run_2026_0002",
            route=KNOWLEDGE_ROUTE,
            prompt="Check KB article 404.",
        )
    )
except HarnessValidationError as err:
    # Client-side schema failure or >32 KiB payload (never transmitted)
    print(err.field, err.message)
except HarnessAPIError as err:
    # Structured 4xx/5xx API error with secrets/prompts scrubbed
    print(err.status_code, err.error_code, err.detail)
except HarnessTransportError as err:
    # TLS/mTLS verification failure, timeout, 3xx redirect, missing no-store, or malformed wire response
    print(err.status_code, err.retryable, err.message)
except HarnessConfigError as err:
    # Insecure URL, invalid TLS files/PEM, or malformed token from token_provider
    print(err.field, err.message)
```

## Running Verification Suite

```powershell
$env:PYTHONPATH = "src"
c:\project\harness\.venv\Scripts\python.exe -m pytest -v --basetemp=.pytest_tmp
```
