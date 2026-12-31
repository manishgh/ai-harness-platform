# AI Harness Platform (Release 2 — Enterprise Write Controls)

**A fail-closed governance, human-approval, and execution control plane that sits between AI agents (in any language) and enterprise LLMs or write-capable systems of record.**

> **New to agentic AI development?** Start with the **[Beginner's Guide & Help Document (`docs/getting-started.md`)](docs/getting-started.md)** — it explains what a harness is, the 5 harness maturity levels with real-world examples, and exact copy-pasteable steps to run everything locally in 5 minutes.

---

## What Is an AI Harness — and Why Does It Matter?

When you move an AI agent from a laptop demo to production, the LLM is only the **engine** and your agent loop is only the **driver**. Without an external **harness** (brakes, seatbelts, speed limiter, black-box flight recorder, and two-key launch switch), even a well-prompted agent fails in dangerous ways:

| Problem Without a Harness | How AI Harness Platform Solves It |
| :--- | :--- |
| **Prompt injection triggers real writes** because the agent pod holds `ZENDESK_API_KEY` or DB write creds. | Agent pods have **zero direct write credentials**. They can only submit proposals (`POST /v1/actions`) that require policy authorization and independent human approval (`reviewer != actor`). |
| **Network timeout + retry = duplicate mutations** (double refunds, duplicate ticket notes). | Strict `idempotency_key` + `ticket_revision` binding; ambiguous failures move to `unknown` (never blindly resent) and recover via automatic read-only `GET /status` reconciliation. |
| **Runaway agent loops burn budget** or spam downstream systems. | Transactional daily per-tenant inference and write quotas (`daily_write_limit` defaults to **`0`**), per-second connector write rate limiting, and instant `pause-intake` / `pause-dispatch` switches. |
| **No proof of what was approved vs. executed** or insider/DB tampering. | Canonical SHA-256 `effect_fingerprint`, AES-256-GCM encrypted notes at rest, **Ed25519 approval signing** (API private key, Worker public-key-only verification), and immutable hash-chained WORM audit logs. |
| **Sensitive prompts & notes leak** into logs, caches, or error traces. | Zero-sensitive-telemetry logging/metrics, `Cache-Control: no-store`, pre-release output policy checks even on cache hits, and zero decrypted notes in list/inbox responses. |

---

## The 5 Levels of Agentic Harness Maturity

Not sure how much governance your project needs? See the full walkthrough and code examples in [`docs/getting-started.md`](docs/getting-started.md#2-the-5-levels-of-agentic-harness-maturity-with-examples):

| Level | Pattern | Example | Production Safety |
| :--- | :--- | :--- | :--- |
| **Level 0** | Raw LLM + direct API keys in agent code | Script calls OpenAI and posts directly to Zendesk | Prototype only — vulnerable to prompt injection & duplicate writes |
| **Level 1** | In-process prompt rules & regex checks | Agent checks `if "SSN" in text` inside its own process | Easily bypassed by bugs, retries, or another team's agent |
| **Level 2** | **Governed Inference Gateway** (`POST /v1/inference`) | Support Q&A bot with policy pre-check, daily quota, and buffered output `/release` gate | Safe for **read-only** enterprise AI |
| **Level 3** | **Human-Approved Write Control Plane** (`POST /v1/actions`) | Triage agent proposes internal note -> independent human approves exact `effect_fingerprint` -> worker dispatches once | Safe for **human-reviewed writes** |
| **Level 4** | **Enterprise Custody & Resilience (This Platform)** | Level 3 + Ed25519 signed approvals, auto read-only reconciliation (`10s/30s/120s/300s`), dual-control `manual` resolution, `pause-intake`/`pause-dispatch`, wraparound-safe WORM audit, MCP facade & least-privilege DB roles | **Enterprise-ready** write control plane |

---

## How It Works (End-to-End Flow)

```text
  Agent App (Python / TS / Go / .NET / Java / MCP)  ── zero direct write credentials ──┐
                                                                                        ▼
  ┌────────────────────────────────────────────────────────────────────────────────────────┐
  │  1. Propose   POST /v1/actions (or POST /mcp)  ──► Policy check + AES-256-GCM encrypt  │
  │                                                    + SHA-256 effect_fingerprint        │
  │  2. Review    GET /v1/actions (Inbox, no notes) ──► Human reviewer (reviewer != actor) │
  │               GET /v1/actions/{id}                  inspects note, approves exact hash │
  │               POST /v1/actions/{id}/reviews     ──► API signs with Ed25519 -> queued   │
  │  3. Dispatch  harness-worker (LISTEN + SKIP LOCKED) verifies Ed25519 pubkey, checks    │
  │               30m clock + budget + rate limit   ──► Calls Connector ONCE over mTLS     │
  │  4. Recover   Ambiguous failure -> unknown      ──► Auto GET /status (10s/30s/120s/300s)│
  │               4 inconclusive checks -> manual   ──► 2 distinct operators POST /resolve │
  └────────────────────────────────────────────────────────────────────────────────────────┘
```

One hardened, non-root container image (`ENTRYPOINT ["harness"]`) runs in three strictly isolated runtime roles:
1. **HTTPS API (`harness api`)** — Serves governed inference (`POST /v1/inference`), write proposals (`POST /v1/actions`), keyset-paginated Reviewer Inbox (`GET /v1/actions`), single-action inspection (`GET /v1/actions/{id}`), bound independent reviews (`POST /v1/actions/{action_id}/reviews`), dual-control manual resolution (`POST /v1/actions/{action_id}/resolve`), paged audit events (`GET /v1/audit-events`), and stateless Streamable HTTP MCP (`POST /mcp` + RFC 9728 `GET /.well-known/oauth-protected-resource`) under the `harness_api` DB role.
2. **Execution Worker (`harness worker`)** — Wakes on PostgreSQL `LISTEN harness_actions_queued`, claims rows atomically via `FOR UPDATE SKIP LOCKED` with bounded concurrency (`6` default, cap `20`), verifies Ed25519 approval signatures using public keys only, enforces `daily_write_limit` (default `0`) and per-second rate caps, dispatches once over worker-only mTLS, and runs scheduled read-only reconciliation (`10s / 30s / 120s / 300s -> manual`) under `harness_worker` (with optional read-only `harness_metrics` scraping role).
3. **Schema Migration & Control Job (`harness migrate` / `pause-*`)** — Applies idempotent `schema/v1.sql` + `schema/v2.sql` DDL, immutable `audit_events` triggers, `actions` state-machine guardrails, `runtime_controls`, and least-privilege grants under `harness_owner`.

---

## Documentation Map

| If You Want To... | Read This Document |
| :--- | :--- |
| **Learn what a harness is, its 5 levels, code examples & exact local setup** | [`docs/getting-started.md`](docs/getting-started.md) |
| **Run the 1-day customer pilot acceptance drills (Drills A, B, C)** | [`docs/pilot-guide.md`](docs/pilot-guide.md) |
| **Integrate Policy, Inference, Connector & RS256 JWT services** | [`docs/integration.md`](docs/integration.md) |
| **Deploy to Kubernetes, size capacity, promote stages & run DR/PITR** | [`docs/runbook.md`](docs/runbook.md) |
| **Inspect or generate clients from the OpenAPI 3.1 contract** | [`docs/openapi.json`](docs/openapi.json) |
| **Report a security vulnerability** | [`SECURITY.md`](SECURITY.md) |

---

## Exact Step-by-Step Quickstart

### Option 1: 5-Minute Local Verification & Pilot Drills (No Docker)

```powershell
# 1. Clone and create virtual environment (Windows PowerShell; use python3 & source .venv/bin/activate on Linux/macOS)
git clone https://github.com/manishgh/ai-harness-platform.git
cd ai-harness-platform
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,postgres]"

# 2. Run all 31 platform, transport, enterprise ops & Release 2 tests
.\.venv\Scripts\python.exe -m pytest -v tests/test_service.py tests/test_deployment.py tests/test_transport.py tests/test_runtime_enterprise.py tests/test_enterprise_ops.py tests/test_release2.py

# 3. Run the packaged One-Day Pilot Verification Drills (Drills A, B, C)
.\.venv\Scripts\python.exe scripts/pilot_drills.py
```

### Option 2: 10-Minute Full Enterprise Stack Locally (Docker Compose)

```bash
# 1. Boot PostgreSQL 16 (TLS), mTLS bootstrapper, migrations, OPA/Helpdesk adapters, API, Worker, OTel & Prometheus
docker compose up --build -d

# 2. Run the end-to-end live mTLS smoke check
python scripts/compose_smoke.py

# 3. Optional: Launch the local zero-CDN Human Reviewer Web UI (http://127.0.0.1:8090)
python -m harness.reviewer --api-url https://127.0.0.1:8443 --ca-file <ca.crt> serve-ui --port 8090
```

### Option 3: Call the Harness From Your Agent (5 Zero-Dependency SDKs or MCP)

All five SDKs wrap the complete governed HTTPS API in [`docs/openapi.json`](docs/openapi.json) (`POST /v1/inference`, `POST /v1/actions`, `GET /v1/actions` Reviewer Inbox, `GET /v1/actions/{action_id}`, `POST /v1/actions/{action_id}/reviews`, `POST /v1/actions/{action_id}/resolve`, `GET /v1/audit-events`, plus `/healthz` and `/readyz`) with **zero external runtime dependencies**, `https://`-only URLs, TLS 1.2+ / mTLS, 32 KiB client-side request caps, strict duplicate-key JSON rejection, zero redirects, zero automatic retries, `Cache-Control: no-store` enforcement, and automatic secret/prompt/note redaction in error objects:

| Language | Path | Runtime Dependencies | Verification Command |
| :--- | :--- | :--- | :--- |
| **Python** | [`sdks/python/`](sdks/python/README.md) | None (Python 3.12+ stdlib) | `cd sdks/python && PYTHONPATH=src pytest -v tests/test_client.py` |
| **TypeScript (Node.js)** | [`sdks/typescript/`](sdks/typescript/README.md) | None (Node.js built-ins) | `cd sdks/typescript && node --test test/client.test.ts` |
| **Go** | [`sdks/go/`](sdks/go/README.md) | None (Go stdlib) | `cd sdks/go && go vet ./... && go test -v -race -cover ./...` |
| **.NET (C#)** | [`sdks/dotnet/`](sdks/dotnet/README.md) | None (.NET 10 BCL) | `cd sdks/dotnet && dotnet build -c Release && dotnet run -c Release --project tests/AiHarness.Sdk.Tests` |
| **Java 21** | [`sdks/java/`](sdks/java/README.md) | None (JDK 21 stdlib) | `cd sdks/java && javac --release 21 -Xlint:all -Werror ... && java -ea ... HarnessClientTest` |

MCP-native agents can connect directly to `POST /mcp` (`propose_private_note`, `get_action_status`) with RFC 9728 discovery at `GET /.well-known/oauth-protected-resource`. See copy-pasteable code examples in [`docs/getting-started.md`](docs/getting-started.md#4-real-world-code-examples).

### Option 4: Production Kubernetes Deployment & Live PostgreSQL Gate

```bash
# Render validated Kubernetes manifests (refuses any unmodified placeholder or mutable image tag)
harness render-deploy --site deploy/site.prod.yaml --out build/manifests

# Or deploy via the production Helm chart (fails closed on placeholders)
helm lint deploy/helm/ai-harness -f my-prod-values.yaml

# Run live PostgreSQL 16 TLS integration tests (idempotent v1+v2, SKIP LOCKED, commit_xid WORM, LISTEN, role grants)
HARNESS_PG_DSN="postgresql://harness_owner:secret@db.internal:5432/harness?sslmode=verify-full" \
  pytest -v tests/test_postgres_integration.py
```

---

## Repository Map

```text
.
├── Dockerfile                          # Hardened non-root (10001:10001) image requiring pinned @sha256 BASE_IMAGE
├── docker-compose.yml                  # One-command local/staging stack (PG16 TLS, adapters, API, Worker, OTel, Prom)
├── pyproject.toml                      # Package metadata, dependencies, and `harness` CLI entrypoint
├── schema/
│   ├── v1.sql                          # Idempotent PostgreSQL v1 schema, append-only & role triggers, grants
│   └── v2.sql                          # Release 2: Ed25519 custody, runtime_controls, commit_xid, manual, LISTEN, harness_metrics
├── deploy/
│   ├── site.example.yaml               # Fail-closed site config template (placeholders rejected at render)
│   ├── alerts.yaml                     # Prometheus SLO burn, queue age, unknown/manual receipt & custody alerts
│   ├── grafana/dashboard.json          # Ready-to-import Grafana dashboard (SLO, queue, manual cases, custody)
│   ├── helm/ai-harness/                # Production Helm chart with fail-closed gates & optional Worker HPA
│   ├── kustomize/                      # Kustomize base + staging overlays
│   ├── opa/harness_policy.rego         # Starter OPA/Rego policy rules
│   └── otel-collector.yaml             # OpenTelemetry collector config with strict allowlist redaction
├── docs/
│   ├── getting-started.md              # Beginner's guide: harness levels, examples, exact step-by-step usage & FAQ
│   ├── pilot-guide.md                  # One-day enterprise pilot sign-off guide (Drills A, B, C)
│   ├── integration.md                  # Customer Policy, Inference, Connector & RS256 JWT contract
│   ├── runbook.md                      # Setup, sizing, promotion gates, cutover, incident & PITR runbook
│   └── openapi.json                    # Language-independent OpenAPI 3.1 client specification
├── sdks/                               # Five zero-external-dependency client SDKs (python, typescript, go, dotnet, java)
├── scripts/
│   ├── pilot_drills.py                 # Automated Pilot Drills A, B, C (revocation, GET-only recovery, forged sig)
│   ├── load_drill.py                   # Peak & 2x burst SLO/integrity load drill
│   ├── dr_pitr_drill.py                # WAL/snapshot PITR resurrected-work quarantine drill
│   └── compose_smoke.py                # Live mTLS end-to-end smoke check for docker-compose stack
├── src/harness/
│   ├── api.py                          # FastAPI service: /v1/* endpoints, Inbox, /resolve, /audit-events, /mcp, :9109 metrics
│   ├── auth.py                         # RFC 8725 RS256 JWT verifier (<= 300s lifetime), JWKS refresh & duplicate-header rejection
│   ├── audit_ops.py                    # Hash-chained WORM exporter (S3 Object Lock / local), key rotation & crypto-shredding
│   ├── cache.py                        # Bounded LRU+TTL exact-match inference cache (capacity=0 disabled by default)
│   ├── cli.py                          # CLI: api, worker, migrate, reconcile, pause-*/resume-*, audit-export, render-deploy
│   ├── config.py                       # Fail-closed role configs, HTTPS validator, PostgreSQL TLS validator
│   ├── crypto.py                       # AES-256-GCM NoteCipher (AAD), canonical effect_fingerprint & Ed25519 custody signer/verifier
│   ├── ledger.py                       # Transactional SQLite/PostgreSQL store, SKIP LOCKED, commit_xid WORM, runtime_controls
│   ├── mcp.py                          # Stateless Streamable HTTP MCP JSON-RPC 2.0 facade + RFC 9728 metadata
│   ├── reviewer.py                     # Independent Human Reviewer CLI + CSRF-hardened zero-CDN local Web UI
│   ├── transport.py                    # Mutual-TLS HTTPS clients (no plain HTTP, no redirects, no blind retries)
│   ├── worker.py                       # LISTEN/NOTIFY bounded concurrent dispatcher, Ed25519 check, rate limit & auto-reconcile
│   └── adapters/                       # Reference OPA/LLM policy adapter & Zendesk/Jira helpdesk connector adapter
└── tests/                              # Unit, security, transport, enterprise ops, Release 2 & live PostgreSQL 16 TLS suites
```

---

## Security & Architecture Guarantees

| Control Domain | Platform Enforcement |
| :--- | :--- |
| **Short-Lived RS256 Authentication** | RFC 8725 RS256 verification (`>= 2048`-bit RSA key pinned by `kid`), required `iss`, `aud`, `tenant`, `app`, `sub`, `iat`, `exp` with `exp - iat <= 300s`, live JWKS refresh (`SIGHUP`/periodic), forbidden `jku`/`jwk`/`x5u`/`x5c`/`crit` headers, and immediate rejection of duplicate `Authorization` or custom identity headers. |
| **32 KiB Strict JSON Parsing** | Request bodies capped at `32,768` bytes; UTF-8 BOM, NUL bytes, `NaN`/`Infinity`, duplicate JSON keys at any depth, and undeclared fields (`extra="forbid"`) fail closed before business logic executes. |
| **Mutual-TLS HTTPS Transport** | Upstream clients enforce `https://` with TLS 1.2+, server CA verification, hostname checking, and role-specific client certificates. Plain `http://` (including localhost) and all `3xx` redirects are rejected; zero automatic retries occur on uncertain billing or write calls. |
| **Encrypted Notes & Effect Fingerprints** | Notes are encrypted at rest with AES-256-GCM (`v1:<key_id>:<nonce>:<ct>`) bound to `{action_id, tenant, idempotency_key}` AAD with zero-downtime multi-key rotation. Canonical SHA-256 `effect_fingerprint` binds `{action_type, idempotency_key, note, target_id, tenant, ticket_revision}`. |
| **Ed25519 Approval Custody** | Reviews require `reviewer != actor`, fresh policy check, active 15m review window, and exact `effect_fingerprint` + `policy_version` match. API signs approvals with its Ed25519 private key; Workers verify with public keys only before dispatch, blocking rogue-DBA tampering (`invalid_approval_signature`). |
| **Non-Resending Auto-Reconciliation & Dual-Control** | Workers claim via `FOR UPDATE SKIP LOCKED` with a separate 30m `dispatch_expires_at` clock. Ambiguous failures transition `sending -> unknown` (DB triggers forbid `unknown -> queued`), auto-reconcile read-only at `10s / 30s / 120s / 300s`, and escalate to `manual` requiring two distinct non-actor operators via `POST /v1/actions/{action_id}/resolve`. |
| **Safe Pause Controls & Zero Write Budget Default** | `daily_write_limit` defaults to `0`. `harness pause-intake` returns `429` + `Retry-After: 60`; `harness pause-dispatch` pauses worker claims cleanly without blocking queued work or firing false queue-age alerts. |
| **Role Separation & Wraparound-Safe WORM Audit** | Distinct Kubernetes ServiceAccounts, NetworkPolicies, mTLS certs, Secrets, and PostgreSQL roles (`harness_owner`, `harness_api`, `harness_worker`, `harness_metrics`). `audit_events` blocks `UPDATE`/`DELETE`/`TRUNCATE` via triggers, and WORM export filters `commit_xid < pg_snapshot_xmin(pg_current_snapshot())` so out-of-order commits are never skipped. |
| **Zero Sensitive Telemetry** | Prompts, model outputs, raw helpdesk notes, resolution notes, tokens, and keys are excluded from `audit_events`, logs, exception messages, inbox listings, and Prometheus metrics. |

---

## Enterprise CI/CD & Explicit Testing Limits

- **CI/CD & Supply Chain**: [`.github/workflows/ci.yml`](.github/workflows/ci.yml) verifies all 8 gates on every push/PR (Python platform + Release 2 + OpenAPI drift + Python SDK, Live PostgreSQL 16 TLS + `SKIP LOCKED` + `commit_xid` WORM + `LISTEN` + role grants, TypeScript SDK, Go `vet + race`, .NET 10 SDK, Java 21 `-Xlint:all -Werror`, Helm fail-closed lint/render, and Trivy vulnerability scan + Syft SPDX SBOM); [`.github/workflows/release.yml`](.github/workflows/release.yml) scans before publishing Cosign-signed digest-pinned releases. Governance includes [`LICENSE`](LICENSE) (Apache-2.0), [`SECURITY.md`](SECURITY.md), and [`.github/CODEOWNERS`](.github/CODEOWNERS).
- **Production Cutover Limits**: Automated repository tests verify protocol, database trigger, and transport invariants against simulated/local boundaries. Production cutover additionally requires removing direct destination write credentials from agent pods, wiring customer-hosted Policy/Connector services per [`docs/integration.md`](docs/integration.md), validating CNI `NetworkPolicy` enforcement in the target cluster, and completing the six-owner promotion gates in [`docs/runbook.md`](docs/runbook.md).
