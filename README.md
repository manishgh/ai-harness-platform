# AI Harness Platform (Release 2 — Enterprise Write Controls)

> **Release Status: Staging Candidate**
> Local automated checks pass against SQLite and simulated external services. Production traffic remains gated on customer policy and connector service integration, live PostgreSQL integration verification, container and Kubernetes cluster validation, and regional disaster-recovery drills.

Start with `README.md`, then read [`docs/integration.md`](docs/integration.md) for the customer service contract and [`docs/runbook.md`](docs/runbook.md) for setup, promotion, incident response, and restoration. [`docs/openapi.json`](docs/openapi.json) describes the language-independent client API.

---

## Architecture Overview

AI Harness Platform (Release 1) provides a fail-closed governance boundary between agent applications written in any language and enterprise models or write-capable systems of record. One hardened, non-root container image (`ENTRYPOINT ["harness"]`) executes in three strictly isolated runtime roles:

1. **HTTPS API (`harness api`)** — Serves four language-independent client operations over mutual TLS (`8443/TCP`), authenticates short-lived RS256 JWTs, enforces strict 32 KiB JSON parsing, evaluates pre-call and post-call policy via the customer Policy & Inference boundary, encrypts proposed write payloads with AES-256-GCM, and records transactional audit events under the `harness_api` database role:
   - `POST /v1/inference` — Synchronous governed inference for route `knowledge.v1` (pre-call authorization, daily inference quota reservation, optional exact-match in-process cache lookup, provider generation on cache miss, mandatory fresh output release check on both hits and misses, and `Cache-Control: no-store`).
   - `POST /v1/actions` — Propose a governed write action (`helpdesk.internal_note.v1`) bound to `idempotency_key`, `target_id`, and `ticket_revision`, computing a canonical SHA-256 `effect_fingerprint` and storing an AAD-bound AES-256-GCM ciphertext.
   - `GET /v1/actions/{action_id}` — Inspect tenant-scoped action lifecycle status (`pending`, `rejected`, `expired`, `queued`, `sending`, `done`, `blocked`, `unknown`), decrypted note content, actor/reviewer identities, `effect_fingerprint`, and downstream `receipt_id` or denial `reason`.
   - `POST /v1/actions/{action_id}/reviews` — Submit an independent review (`approve` or `reject`) from an authenticated principal distinct from the proposer (`reviewer != actor`), cryptographically bound to the exact `effect_fingerprint` and `policy_version` within the review expiry window.
2. **Execution Worker (`harness worker`)** — Claims approved `queued` actions atomically (`SELECT ... FOR UPDATE SKIP LOCKED`), enforces per-tenant `daily_write_limit` (default `0`), decrypts notes in memory immediately before dispatch, calls the customer Connector over mutual TLS using a dedicated worker identity, exposes Prometheus metrics and probes (`9108/TCP`), and records transactional ledger transitions under the `harness_worker` database role. Ambiguous downstream failures transition `sending -> unknown` rather than re-queueing.
3. **Schema Migration Job (`harness migrate`)** — Applies idempotent DDL, partial indexes, append-only `audit_events` triggers, `actions` state-machine/role-separation guardrails, and least-privilege role grants (`schema/v1.sql`) under `harness_owner` with zero egress to Policy, Inference, or Connector endpoints.

---

## Repository Map

```text
.
├── Dockerfile                          # Hardened non-root (10001:10001) image requiring pinned @sha256 BASE_IMAGE
├── pyproject.toml                      # Package metadata, dependencies, and `harness` CLI entrypoint
├── schema/
│   └── v1.sql                          # Idempotent PostgreSQL v1 schema, append-only & role triggers, grants
├── deploy/
│   ├── site.example.yaml               # Fail-closed site configuration template (placeholders rejected at render)
│   └── alerts.yaml                     # Prometheus SLO burn, queue age, unknown receipt, and ledger safety alerts
├── docs/
│   ├── integration.md                  # Customer Policy, Inference, Connector, and RS256 JWT service contract
│   ├── runbook.md                      # Setup, sizing, promotion gates, cutover, incident & PITR runbook
│   └── openapi.json                    # Language-independent OpenAPI 3.1 client specification
├── src/harness/
│   ├── __init__.py                     # Package version metadata
│   ├── api.py                          # FastAPI service, 32 KiB strict JSON enforcement, 4 client endpoints + probes
│   ├── auth.py                         # RFC 8725 RS256 JWT verifier (<= 300s lifetime) & duplicate header rejection
│   ├── cache.py                        # Bounded LRU+TTL exact-match inference cache (capacity=0 disabled by default)
│   ├── cli.py                          # CLI dispatcher: api, worker, migrate, reconcile, export-openapi, render-deploy
│   ├── config.py                       # Fail-closed role configs, HTTPS validator, PostgreSQL TLS validator
│   ├── crypto.py                       # AES-256-GCM NoteCipher (tenant/action AAD) & canonical effect_fingerprint
│   ├── db.py                           # Transactional SQLite/PostgreSQL store, SKIP LOCKED claim, atomic audit writes
│   ├── deploy_render.py                # Validated Kubernetes manifest renderer (01-base, 02-migration, 03-runtime)
│   ├── models.py                       # Strict Pydantic v2 (extra="forbid") schemas for API and external contracts
│   ├── strict_json.py                  # RFC 8259 strict parser (duplicate-key, NaN/Infinity, BOM rejection)
│   ├── telemetry.py                    # Redacted structured logging & bounded Prometheus metrics
│   ├── transport.py                    # Mutual-TLS HTTPS clients (no plain HTTP, no redirects, no blind retries)
│   └── worker.py                       # Approved action dispatcher, stale lease recovery, receipt reconciliation
└── tests/                              # Unit, security, contract, manifest rendering, and PostgreSQL integration suites
    └── test_postgres_integration.py    # Live PostgreSQL role-separation, trigger, and SKIP LOCKED concurrency tests
```

---

## Quickstart

### 1. Install Dependencies and Run Local Tests

```powershell
# Activate the virtual environment and install with dev + PostgreSQL extras
.\.venv\Scripts\python.exe -m pip install -e ".[dev,postgres]"

# Run the local automated test suite (SQLite + simulated mTLS externals)
.\.venv\Scripts\python.exe -m pytest
```

### 2. Export the Language-Independent OpenAPI Specification

```powershell
harness export-openapi --out docs/openapi.json
```

### 3. Render Hardened Kubernetes Manifests

Copy `deploy/site.example.yaml` to a site configuration file, replace all `*.example.invalid` and `REPLACE_ME` placeholders with approved endpoints, CIDRs, secret names, and an immutable `@sha256:<64-hex>` image digest, then render the three ordered manifest bundles (`01-base.yaml`, `02-migration.yaml`, `03-runtime.yaml`):

```powershell
harness render-deploy --site deploy/site.prod.yaml --out build/manifests
```

### 4. Run Live PostgreSQL Integration Tests

Provide a PostgreSQL connection string (`HARNESS_PG_DSN`) to exercise PL/pgSQL triggers, role separation (`harness_api` vs `harness_worker`), and concurrent `FOR UPDATE SKIP LOCKED` claiming:

```powershell
# PowerShell
$env:HARNESS_PG_DSN = "postgresql://harness_owner:secret@db.internal:5432/harness?sslmode=verify-full"
pytest tests/test_postgres_integration.py
```

```bash
# POSIX shell
HARNESS_PG_DSN="postgresql://harness_owner:secret@db.internal:5432/harness?sslmode=verify-full" \
  pytest tests/test_postgres_integration.py
```

---

## Security & Architecture Guarantees

| Control Domain | Release 1 Enforcement |
| :--- | :--- |
| **Short-Lived RS256 Authentication** | RFC 8725 RS256 verification (`>= 2048`-bit RSA key pinned by `kid`), required `iss`, `aud`, `tenant`, `app`, `sub`, `iat`, `exp` with `exp - iat <= 300` seconds (5 minutes), forbidden `jku`/`jwk`/`x5u`/`x5c`/`crit` headers, and immediate rejection of duplicate `Authorization` or custom identity headers. |
| **32 KiB Strict JSON Parsing** | Request bodies capped at `32,768` bytes; UTF-8 BOM, NUL bytes, `NaN`/`Infinity`, duplicate JSON keys at any depth, and undeclared fields (`extra="forbid"`) fail closed before business logic executes. |
| **Mutual-TLS HTTPS Transport** | Upstream clients enforce `https://` with TLS 1.2+, server CA verification, hostname checking, and role-specific client certificates. Plain `http://` (including localhost) and all `3xx` HTTP redirects are rejected; zero automatic retries occur on uncertain billing or write calls. |
| **Exact Cache Off by Default** | `cache_capacity = 0` disables response caching by default. When enabled, keys hash `tenant`, `sub`, `app`, `route`, `prompt`, `policy_generation`, and complete `CacheScope` (`entitlements`, `model_revision`, `data_revisions`) via SHA-256; every cache hit still requires a fresh `/release` policy check and returns `Cache-Control: no-store`. |
| **Encrypted Notes & Effect Fingerprints** | Proposed notes are encrypted at rest with AES-256-GCM (`v1:<key_id>:<nonce>:<ct>`) bound to `{action_id, tenant, idempotency_key}` AAD. Canonical SHA-256 `effect_fingerprint` binds `{action_type, idempotency_key, note, target_id, tenant, ticket_revision}`. |
| **Bound Independent Review** | Reviews require an authenticated subject distinct from the proposing actor (`reviewer != actor`), fresh policy authorization, active proposal expiry window, and exact match on both `effect_fingerprint` and `policy_version`. |
| **Atomic `SKIP LOCKED` Claim** | Workers claim `queued` rows via `FOR UPDATE SKIP LOCKED` into `sending` with worker lease metadata. Stale `sending` leases query Connector receipt status before recovery so crashed workers cannot trigger blind duplicate sends. |
| **No `unknown -> queued` Resend** | Timeout, transport drop, `5xx`, or receipt mismatch during `POST /execute` transitions the action to `unknown` and pages operators after 1 minute. Both application logic and PostgreSQL trigger `trg_actions_guardrails` prohibit `unknown -> queued`; `unknown` only resolves forward to `done` upon verified Connector receipt. |
| **Zero Write Budget Default** | `daily_write_limit` defaults to `0` in code and `deploy/site.example.yaml`, guaranteeing newly deployed environments cannot emit external mutations until explicitly opened per rollout gate. |
| **Role Separation & Append-Only Ledger** | Distinct Kubernetes ServiceAccounts, NetworkPolicies, mTLS certs, Secrets, and PostgreSQL roles (`harness_owner`, `harness_api`, `harness_worker`). `audit_events` blocks `UPDATE`, `DELETE`, and `TRUNCATE` via database triggers, and every state mutation shares a single database transaction with its audit insert so failed audit writes abort state transitions. |
| **Zero Sensitive Telemetry** | Prompts, model outputs, raw helpdesk notes, tokens, and keys are excluded from `audit_events`, logs, exception messages, and Prometheus metrics. |

---

## Explicit Testing Limits

Local repository verification (`pytest`) is necessary but **not sufficient** for production cutover:

1. **Simulated External Dependencies**: Default unit and functional tests run against SQLite and in-process simulated Policy, Inference, and Connector transports. They do not verify customer-hosted Policy/Connector behavior, IAM revocation latency, or external model provider quotas.
2. **Database Engine & Trigger Semantics**: SQLite tests validate application transaction boundaries and state transitions, whereas PostgreSQL PL/pgSQL triggers (`trg_audit_events_immutable`, `trg_actions_guardrails`), role privilege separation (`harness_api` vs `harness_worker`), TLS `sslmode=verify-full`, and `FOR UPDATE SKIP LOCKED` row-locking semantics are only proven when `tests/test_postgres_integration.py` runs against a live PostgreSQL instance via `HARNESS_PG_DSN`.
3. **Container & Cluster Controls**: `harness render-deploy` statically validates the 16 Kubernetes manifests offline, but image digest admission policies, CNI enforcement of default-deny and CIDR `NetworkPolicy` rules, Secret volume permissions, HPA scaling, and PodDisruptionBudgets require validation inside a target staging cluster.
4. **Operational & Recovery Readiness**: Removing direct destination write credentials from agent application pods, verifying end-to-end mTLS certificate rotation, executing unknown-receipt reconciliation, and proving regional Point-in-Time Recovery (`<= 60m` RTO, `<= 5m` RPO) must pass the six-owner **Stage Promotion Gates** in [`docs/runbook.md`](docs/runbook.md) prior to serving production traffic.


---

## Multi-Language Client SDKs (Zero External Runtime Dependencies)

All five SDKs wrap the complete governed HTTPS API from [`docs/openapi.json`](docs/openapi.json) (`POST /v1/inference`, `POST /v1/actions`, `GET /v1/actions` Reviewer Inbox, `GET /v1/actions/{action_id}`, `POST /v1/actions/{action_id}/reviews`, `POST /v1/actions/{action_id}/resolve`, `GET /v1/audit-events`, plus `/healthz` and `/readyz`), enforcing `https://`-only URLs, TLS 1.2+ / optional mTLS, 32 KiB client-side request caps, strict duplicate-key JSON rejection, zero HTTP redirect following, zero automatic retries, `Cache-Control: no-store` verification, and secret/prompt/note/resolution-note redaction in error objects:

| Language | Path | Runtime Dependencies | Verification Command |
|---|---|---|---|
| **TypeScript (Node.js)** | [`sdks/typescript/`](sdks/typescript/README.md) | None (Node.js built-ins) | `cd sdks/typescript && node --test test/client.test.ts` |
| **Go** | [`sdks/go/`](sdks/go/README.md) | None (Go stdlib) | `cd sdks/go && go vet ./... && go test -v -cover ./...` |
| **Python** | [`sdks/python/`](sdks/python/README.md) | None (Python 3.12+ stdlib) | `cd sdks/python && PYTHONPATH=src pytest -v tests/test_client.py` |
| **.NET (C#)** | [`sdks/dotnet/`](sdks/dotnet/README.md) | None (.NET 10 BCL) | `cd sdks/dotnet && dotnet build && dotnet run --project tests/AiHarness.Sdk.Tests` |
| **Java 21** | [`sdks/java/`](sdks/java/README.md) | None (JDK 21 stdlib) | `cd sdks/java && javac --release 21 -Xlint:all -Werror ... && java -ea ... HarnessClientTest` |

---

## Enterprise Deployment, Observability & Operations

- **Supply Chain, Governance & CI/CD**: [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs all platform, 5 SDKs, Helm lint/template fail-closed gate, and live PostgreSQL 16 TLS `SKIP LOCKED`/role-grant integration tests plus Trivy vulnerability scanning (`v0.36.0`) and Syft SPDX SBOM generation; [`.github/workflows/release.yml`](.github/workflows/release.yml) scans BEFORE publishing digest-pinned releases signed via Cosign keyless OIDC; [`requirements.lock.in`](requirements.lock.in) + [`Dockerfile`](Dockerfile) support `--require-hashes` builds; governance includes [`LICENSE`](LICENSE) (Apache-2.0), [`SECURITY.md`](SECURITY.md), and [`.github/CODEOWNERS`](.github/CODEOWNERS).
- **One-Command Local/Staging Stack & Smoke Check**: [`docker-compose.yml`](docker-compose.yml) boots PostgreSQL 16 (TLS), ephemeral cert/key bootstrapper, schema migration job, reference Policy/Inference & Connector mTLS adapters, API (`:8443` HTTPS + `:9109` internal metrics), Worker (`:9108` internal metrics), OpenTelemetry Collector ([`deploy/otel-collector.yaml`](deploy/otel-collector.yaml)), and Prometheus with [`deploy/alerts.yaml`](deploy/alerts.yaml); verify end-to-end via [`scripts/compose_smoke.py`](scripts/compose_smoke.py) and import [`deploy/grafana/dashboard.json`](deploy/grafana/dashboard.json).
- **Helm & Kustomize**: Production-hardened Helm chart in [`deploy/helm/ai-harness/`](deploy/helm/ai-harness/Chart.yaml) and Kustomize base/staging overlays in [`deploy/kustomize/`](deploy/kustomize/base/kustomization.yaml).
- **Runtime Hardening**: Bounded PostgreSQL connection pooling (`psycopg_pool`) with `statement_timeout`, `lock_timeout`, and `idle_in_transaction_session_timeout`; live HTTPS JWKS refresh (`JWKSRefresher` + `SIGHUP`) and zero-downtime multi-key AES-256-GCM rotation (`ENCRYPTION_PREVIOUS_KEYS_JSON`); allowlist structured JSON logging ([`src/harness/logging_utils.py`](src/harness/logging_utils.py)); and internal API `/metrics` server (`:9109`) tracking 2xx/4xx/5xx/timeout SLO series cleanly.
- **Audit WORM, Retention & Key Rotation**: Hash-chained WORM audit exporter (`harness audit-export` / `harness verify-worm`) with SQL watermark pushdown, S3 Object Lock adapter (`IfNoneMatch="*"`), online active-note key rotation, and PostgreSQL/SQLite terminal-note tenant retention crypto-shredding in [`src/harness/audit_ops.py`](src/harness/audit_ops.py).
- **Reference Boundary Adapters & Reviewer UX**: Starter OPA/Rego policy ([`deploy/opa/harness_policy.rego`](deploy/opa/harness_policy.rego)), Policy/Inference adapter supporting OPA + OpenAI / Anthropic / Vertex AI / Mock ([`src/harness/adapters/policy_opa.py`](src/harness/adapters/policy_opa.py)), Helpdesk Connector adapter supporting Zendesk / Jira / InMemory with per-key serialized idempotency receipts ([`src/harness/adapters/connector_helpdesk.py`](src/harness/adapters/connector_helpdesk.py)), and Human Reviewer CLI + CSRF-hardened zero-CDN local Web UI ([`src/harness/reviewer.py`](src/harness/reviewer.py)).
- **Automated Drills & Pilot Pack**: Peak & 2× burst SLO/integrity load drill ([`scripts/load_drill.py`](scripts/load_drill.py)), WAL/snapshot PITR resurrected-work quarantine drill ([`scripts/dr_pitr_drill.py`](scripts/dr_pitr_drill.py)), and 1-hour VPC Pilot Verification Drills A, B, and C ([`scripts/pilot_drills.py`](scripts/pilot_drills.py) + [`docs/pilot-guide.md`](docs/pilot-guide.md)).
- **Release 2 Safety, Agent Ergonomics & Scale Controls (`schema/v2.sql`)**:
  - **Wraparound-Safe Out-of-Order WORM Export**: `audit_events.commit_xid xid8` + `commit_xid < pg_snapshot_xmin(pg_current_snapshot())` ensures concurrent transactions committing out of order can never be skipped by watermark export.
  - **Ed25519 Approval Signing Custody**: API signs every approval envelope with `HARNESS_APPROVAL_SIGNING_KEY_B64` (private key only in `harness-api-secrets`), and Workers cryptographically verify every claimed row with public keys (`HARNESS_APPROVAL_VERIFY_KEYS_JSON` in `harness-worker-secrets`) before dispatch, failing closed (`sending -> blocked` `invalid_approval_signature`) on rogue-DBA tampering.
  - **Runtime Pause Controls (`runtime_controls`)**: `harness pause-intake` / `resume-intake` (`429` + `Retry-After`) and `harness pause-dispatch` / `resume-dispatch` (pauses claiming safely without blocking queued work or triggering false queue-age pages).
  - **Auto-Reconciliation & Dual-Control Resolution**: Workers automatically reconcile `unknown` actions on a `10s / 30s / 120s / 300s` read-only backoff schedule before escalating to `manual`, which requires two distinct non-actor operators via `POST /v1/actions/{action_id}/resolve` (`done` or `resolved_not_applied`).
  - **Reviewer Inbox, 30m Dispatch Clock & Stateless HTTP MCP**: Keyset-paginated `GET /v1/actions` (zero decrypted notes in list view), distinct 30-minute `dispatch_expires_at` clock upon approval, `GET /v1/audit-events`, RFC 9728 `GET /.well-known/oauth-protected-resource`, and stateless Streamable HTTP MCP `POST /mcp` (`propose_private_note`, `get_action_status`).
  - **Scale Pack**: Dedicated non-pooled PostgreSQL `LISTEN harness_actions_queued` wakeup, bounded worker concurrency (`worker_concurrency` default `6`, hard cap `20`), per-second token-bucket connector write rate limiting, dedicated read-only `harness_metrics` DB role, and optional custom-metric Worker HPA (`worker.hpa.enabled: false` default).
