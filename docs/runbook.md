# Production Operations Runbook (Release 1)

This runbook governs environment setup, capacity sizing, six-owner stage promotion gates, progressive cutover, emergency rollback, incident response, Point-in-Time Recovery (PITR), and audit/key lifecycle management for the AI Harness Platform (Release 1).

See [`README.md`](../README.md) for architecture overview and [`docs/integration.md`](integration.md) for external Policy, Inference, Connector, and RS256 JWT contracts.

---

## 1. Setup & Configuration

### 1.1 Build and Pin the Hardened Container Image

`Dockerfile` intentionally defaults `BASE_IMAGE` to an all-zero digest so unconfigured builds fail closed. Build using an approved, vulnerability-scanned internal base digest and record the resulting immutable image digest:

```bash
docker build \
  --build-arg BASE_IMAGE=registry.corp.internal/base/python:3.12-slim@sha256:<64-lowercase-hex> \
  -t registry.corp.internal/platform/ai-harness:1.0.0 .

docker push registry.corp.internal/platform/ai-harness:1.0.0
# Record immutable digest: registry.corp.internal/platform/ai-harness@sha256:<64-lowercase-hex>
```

### 1.2 Provision Separate PostgreSQL Roles

Connect to PostgreSQL (TLS `verify-full` enforced on server) as a superuser or administrative role and create the three isolated database principals before running migrations. `schema/v1.sql` automatically binds least-privilege table/sequence grants and PL/pgSQL role guardrails (`trg_actions_guardrails`, `trg_audit_events_immutable`) to `harness_api` and `harness_worker`:

```sql
CREATE ROLE harness_owner LOGIN PASSWORD '<strong-migration-password>';
CREATE ROLE harness_api   LOGIN PASSWORD '<strong-api-password>';
CREATE ROLE harness_worker LOGIN PASSWORD '<strong-worker-password>';

CREATE DATABASE harness OWNER harness_owner;
REVOKE ALL ON DATABASE harness FROM PUBLIC;
GRANT CONNECT ON DATABASE harness TO harness_owner, harness_api, harness_worker;
```

| PostgreSQL Role | Used Exclusively By | Allowed Operations | Database-Enforced Restrictions (`schema/v1.sql`) |
| :--- | :--- | :--- | :--- |
| `harness_owner` | `Job/harness-db-migrate` | Schema DDL, index creation, trigger/function installation, role grants (`schema/v1.sql`). | Never mounted in `harness-api` or `harness-worker` pods; migration pod has zero egress to Policy, Inference, or Connector CIDRs. |
| `harness_api` | `Deployment/harness-api` | `SELECT` on `schema_migrations`; `SELECT, INSERT, UPDATE` on `actions` and `daily_reservations`; `SELECT, INSERT` on `audit_events`. | Cannot `DELETE` from `actions`; cannot set `status` to `sending`, `done`, `unknown`, or `blocked`; cannot set or modify `receipt_id`, `claimed_by`, or `claimed_at`; cannot `UPDATE`, `DELETE`, or `TRUNCATE` `audit_events`. |
| `harness_worker` | `Deployment/harness-worker` & `harness reconcile` | `SELECT` on `schema_migrations`; `SELECT, UPDATE` on `actions`; `SELECT, INSERT, UPDATE` on `daily_reservations`; `SELECT, INSERT` on `audit_events`. | Cannot `INSERT` or `DELETE` on `actions`; cannot set `status` to `pending`, `queued`, or `rejected`; cannot modify `reviewer_sub`, `reviewed_at`, `encrypted_note`, or `effect_fingerprint`; cannot transition `unknown` to anything except `done`; cannot mutate `audit_events`. |

### 1.3 Provision Separate mTLS Certificates and Five Distinct Kubernetes Secrets

`harness render-deploy` rejects any site configuration that shares secret names across roles (`len({api_secret_name, worker_secret_name, migration_secret_name, api_tls_secret_name, worker_tls_secret_name}) == 5`). Provision all five secrets out-of-band via your cluster secret manager into the target namespace (`ai-harness`):

1. **`harness-api-secrets`** (mounted only by `harness-api`):
   - `HARNESS_DB_DSN`: `postgresql://harness_api:<pw>@<host>:5432/harness?sslmode=verify-full`
   - `JWT_ISSUER`, `JWT_AUDIENCE`, `JWT_TRUSTED_PUBLIC_KEYS_JSON` (`{"<kid>": "-----BEGIN PUBLIC KEY-----\n..."}`)
   - `ENCRYPTION_KEY_ID` (for example `kek-2026-q2`, no `:` or whitespace) and `ENCRYPTION_KEY_B64` (32-byte AES-256 key, base64-encoded)
2. **`harness-worker-secrets`** (mounted only by `harness-worker`):
   - `HARNESS_DB_DSN`: `postgresql://harness_worker:<pw>@<host>:5432/harness?sslmode=verify-full`
   - `ENCRYPTION_KEY_ID` and `ENCRYPTION_KEY_B64` (matching active note encryption key)
3. **`harness-migration-secrets`** (mounted only by `harness-db-migrate`):
   - `HARNESS_DB_DSN`: `postgresql://harness_owner:<pw>@<host>:5432/harness?sslmode=verify-full`
4. **`harness-api-tls`** (`ca.crt`, `tls.crt`, `tls.key` at `0400`): Server certificate for `8443/TCP` and client certificate authorized **only** on Policy & Inference endpoints (rejected by Connector).
5. **`harness-worker-tls`** (`ca.crt`, `tls.crt`, `tls.key` at `0400`): Client certificate with distinct Subject/SAN authorized **only** on Connector endpoints (`/execute`, `/status/{idempotency_key}`).

### 1.4 Prepare Site File and Render the 16 Hardened Kubernetes Objects

Copy `deploy/site.example.yaml` to `deploy/site.prod.yaml` and replace every placeholder (`*.example.invalid`, `REPLACE_ME`):

- Keep initial rollout defaults fail-closed: `daily_write_limit: 0` and `cache_capacity: 0`.
- Specify immutable lowercase `@sha256:<64-hex>` image digest, `https://` upstream URLs, `postgres_sslmode: verify-full`, explicit `/32` or bounded subnet CIDRs (`0.0.0.0/0` and `::/0` are rejected), `api_min_replicas >= 3`, `worker_replicas >= 3`, and `2 <= pdb_min_available < replicas`.

Render the three staged YAML bundles:

```bash
harness render-deploy --site deploy/site.prod.yaml --out build/manifests
```

This produces **16 Kubernetes objects** across three ordered files:

| Bundle | Count | Rendered Objects |
| :--- | :---: | :--- |
| `01-base.yaml` | **8** | `ServiceAccount/harness-api`, `ServiceAccount/harness-worker`, `ServiceAccount/harness-migration` (`automountServiceAccountToken: false`), `ConfigMap/harness-config`, `NetworkPolicy/harness-default-deny`, `NetworkPolicy/harness-api-netpol`, `NetworkPolicy/harness-worker-netpol`, `NetworkPolicy/harness-migration-netpol` |
| `02-migration.yaml` | **1** | `Job/harness-db-migrate` (`harness migrate`, non-root `10001:10001`, read-only rootfs, `activeDeadlineSeconds: 300`) |
| `03-runtime.yaml` | **7** | `Deployment/harness-api`, `Service/harness-api`, `HorizontalPodAutoscaler/harness-api`, `PodDisruptionBudget/harness-api`, `Deployment/harness-worker`, `Service/harness-worker-metrics`, `PodDisruptionBudget/harness-worker` |

### 1.5 Apply Manifests in Strict Order

Never apply all manifests in a single unordered pass. Execute in exact sequence:

```bash
# 1. Create namespace (if not pre-created) and apply base accounts, ConfigMap, and NetworkPolicies
kubectl create namespace ai-harness --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f build/manifests/01-base.yaml

# 2. Provision/sync the 5 distinct Kubernetes Secrets and verify presence
kubectl get secret -n ai-harness \
  harness-api-secrets harness-worker-secrets harness-migration-secrets \
  harness-api-tls harness-worker-tls

# 3. Server-side dry-run validation of migration and runtime bundles
kubectl apply --dry-run=server -f build/manifests/02-migration.yaml
kubectl apply --dry-run=server -f build/manifests/03-runtime.yaml

# 4. Run schema migration Job and wait for clean completion before starting runtime pods
kubectl apply -f build/manifests/02-migration.yaml
kubectl wait --for=condition=complete --timeout=300s job/harness-db-migrate -n ai-harness

# 5. Apply API and Worker runtime workloads and load Prometheus alert rules
kubectl apply -f build/manifests/03-runtime.yaml
kubectl rollout status deployment/harness-api -n ai-harness --timeout=180s
kubectl rollout status deployment/harness-worker -n ai-harness --timeout=180s
```

Load `deploy/alerts.yaml` into your Prometheus / Alertmanager rule pipeline and confirm zero syntax or evaluation errors.

---

## 2. Capacity Sizing & Safe Pause Procedure

### 2.1 Worker Replica Sizing Formula

Each `harness-worker` process claims and dispatches approved writes sequentially per worker loop over mutual TLS. Size `worker_replicas` to keep steady-state utilization within `target_util` (`0.50`–`0.65`) plus multi-zone failure headroom (minimum `3` replicas across `topology.kubernetes.io/zone`):

```text
worker_replicas = max(3, ceil((peak_writes_per_sec * mean_dispatch_sec) / target_util) + headroom)
```

- **Example**: `peak_writes_per_sec = 4.0`, `mean_dispatch_sec = 0.45s` (PostgreSQL claim + Connector mTLS RTT + audit commit), `target_util = 0.60`, single-zone loss `headroom = 2` -> `ceil((4.0 * 0.45) / 0.60) + 2 = ceil(3.0) + 2 = 5` replicas (`pdb_min_available: 3`).

### 2.2 API Concurrency & Replica Sizing

`POST /v1/inference` holds an open request across three upstream mTLS round-trips (`/authorize`, `/generate` on cache miss, and `/release`) plus local PostgreSQL audit/quota transactions. Size `api_min_replicas` and `api_max_replicas` using Little's Law:

```text
concurrent_inflight = peak_inference_rps * p95_end_to_end_latency_sec
api_min_replicas    = max(3, ceil(concurrent_inflight / (safe_pod_concurrency * target_util)) + zone_headroom)
```

- Keep `api_cpu_target_percent` at `65` (default) so HPA scales out before TLS/RSA verification saturates CPU.
- **PostgreSQL Connection Budget**: Ensure `(api_max_replicas * api_db_pool_max) + (worker_replicas * worker_db_conns) + migration_reserve < 0.75 * postgres_max_connections`, with `postgres_statement_timeout_ms: 5000` and `postgres_connect_timeout: 3`.

### 2.3 Safe Pause Procedure (Draining vs. Zero Write Budget)

> **CRITICAL OPERATIONAL WARNING — Do Not Pause Active Queues with `daily_write_limit: 0`**
> Setting `daily_write_limit: 0` while approved actions exist in `queued` status does **not** hold them in the queue: when a running worker claims a `queued` action and finds the daily write budget at `0`, it transitions the action to terminal **`blocked`** (`reason: write_budget_exhausted`). Because `trg_actions_guardrails` prohibits transitioning out of terminal `blocked`, those approved actions are **permanently blocked** and would require fresh proposals and reviews. Use `daily_write_limit: 0` only for dark-launch environments or hard daily tenant caps.

To safely pause write dispatch for planned maintenance without losing or blocking queued approvals:

1. **Stop New Action Intake/Approvals**: Pause `/v1/actions` and `/v1/actions/{action_id}/reviews` routes at the ingress gateway (return `503 Service Unavailable` with `Retry-After`) or disable proposal submission in calling applications.
2. **Drain Running Workers**: Watch `harness_actions_status_count{status="queued"}` and `harness_actions_status_count{status="sending"}` drop to `0`.
3. **Scale Workers Down Cleanly (If Downstream Connector Maintenance Follows)**: Run `kubectl scale deployment/harness-worker -n ai-harness --replicas=0` (temporarily relaxing `PodDisruptionBudget/harness-worker` if required during the maintenance window). Any unstarted `queued` rows remain safely in `queued` status in PostgreSQL until `harness-worker` scales back up.

---

## 3. Stage Promotion Gates

Production traffic remains blocked until all six domain owners sign off on their verification actions and exit conditions in staging:

| Gate Owner | Required Verification Actions | Mandatory Exit Condition |
| :--- | :--- | :--- |
| **1. Platform** | Build image from digest-pinned base; render 16 Kubernetes objects from production site YAML; deploy to multi-zone cluster; verify non-root (`10001:10001`), read-only rootfs, HPA, PDBs, and independent `/healthz` vs `/readyz` behavior. | All 16 objects healthy across `>= 3` zones; pods run unprivileged with immutable `@sha256` digest; simulated DB drop fails `/readyz` without restarting pods via `/healthz`. |
| **2. Security** | Execute RFC 8725 negative JWT suite (`alg: none`, `HS256`, unknown `kid`, `exp - iat > 300s`, duplicate headers, `jku`/`jwk`); test cross-role mTLS rejection; test CNI `NetworkPolicy` isolation; audit application pods and telemetry outputs. | `100%` invalid tokens/headers rejected (`401`); API pod blocked from Connector CIDR & rejected by Connector mTLS; zero direct destination write creds in app pods; zero prompts/notes/secrets in logs or metrics. |
| **3. Database** | Provision `harness_owner`, `harness_api`, `harness_worker` with `sslmode=verify-full`; run `HARNESS_PG_DSN=... pytest tests/test_postgres_integration.py`; verify trigger denials and continuous WAL archiving. | All PostgreSQL integration tests pass; `UPDATE`/`DELETE`/`TRUNCATE` on `audit_events` fail with SQLSTATE `55000`; forbidden cross-role `actions` updates fail with `42501`/`23514`; WAL archiving lag `< 60s`. |
| **4. Operations** | Load `deploy/alerts.yaml` into Prometheus; trigger synthetic firing of fast-burn, queue-age, `unknown` receipt, audit-failure, and unauthorized-write alerts; run end-to-end `harness reconcile` drill with on-call engineers. | Paging alerts route to primary on-call within `60s`; dashboards separate `HarnessPolicyDenialSpike` from availability SLO burn; on-call resolves synthetic `unknown` action cleanly via `harness reconcile`. |
| **5. Application** | Validate customer Policy (`/authorize`, `/release`), Inference (`/generate`), and Connector (`/execute`, `/status/{idempotency_key}`) endpoints under strict JSON and mTLS; test independent review UI binding `effect_fingerprint` and `policy_version`. | Zero schema or duplicate-key errors; self-approval (`reviewer == actor`), stale `policy_version`, and modified `ticket_revision` deterministically rejected; Connector deduplicates retried `idempotency_key` durably. |
| **6. Reliability** | Execute peak load & soak test (`2x` expected RPS/writes); inject Policy timeout, DB failover, and Connector mid-flight drop; execute full isolated database PITR restoration drill with Connector receipt comparison. | `99.9%` availability and `< 60s` queue age sustained under load; zero duplicate downstream writes under fault injection; timed PITR drill completes in **`<= 60m` RTO** with **`<= 5m` RPO** and zero resurrected duplicates. |

---

## 4. Cutover & Emergency Rollback

### 4.1 Progressive Traffic Cutover

1. **Dedicated Test Tenant First**: Deploy with `daily_write_limit: 0` and `cache_capacity: 0`. Run synthetic `knowledge.v1` inference and `helpdesk.internal_note.v1` proposals on an isolated test tenant. Then raise `daily_write_limit` to a small bounded value (for example `10`) for the test tenant, execute an independent approval, and verify `queued -> sending -> done`, Connector `receipt_id`, and `audit_events` export.
2. **Stepped Canary Ramp (`1% -> 10% -> 50% -> 100%`)**: Shift production caller traffic through the gateway in four stages: **1%**, **10%**, **50%**, and **100%**, holding for **at least 30 minutes at every step** before advancing.
3. **Hold-Point Advancement Criteria**: Advance to the next step only if during the full `>= 30m` hold:
   - Availability SLO fast/slow burn alerts are silent (`5xx` + timeouts `< 0.1%`),
   - Queue oldest age remains `< 60s`,
   - `unknown` action count is `0`,
   - `harness_audit_write_failures_total` and `harness_duplicate_write_attempts_total` are `0`.
4. **No Shadow Write Duplication**: **Never** dual-dispatch or duplicate production write actions across legacy paths and the Harness to compare outputs. Compare write governance using read-only policy evaluation or synthetic test-tenant tickets only.

### 4.2 Emergency Rollback

If an availability burn, security boundary defect, or unexpected `unknown` receipt spike occurs during cutover:

1. **Freeze External Writes at the Connector**: Enable the Connector's emergency write-deny switch (or pause intake at the gateway and drain in-flight `sending` workers) so no further destination mutations occur.
2. **Preserve All Evidence and Ledger State**: Never delete, truncate, or overwrite `audit_events`, `actions`, or Connector receipt tables.
3. **Restore Prior Compatible Artifacts**: Roll `Deployment/harness-api` and `Deployment/harness-worker` back to the prior verified `@sha256` image digest, compatible policy bundle, and corresponding secret version.
4. **Retain Additive Schema Changes**: Keep additive database migrations (new nullable columns, tables, or indexes) intact until the rollback window closes. Destructive schema changes are prohibited during application release windows.

---

## 5. Service Objectives & Alerting (`deploy/alerts.yaml`)

| Objective | Target | Alert Rule(s) & Threshold | Operational Semantics |
| :--- | :--- | :--- | :--- |
| **API Availability** | **`99.9%`** over 30 days | `HarnessAvailabilitySLOFastBurn` (14.4x over `1h` & `5m` for `2m`, **critical page**); `HarnessAvailabilitySLOSlowBurn` (6x over `6h` & `30m` for `15m`, warning). | Counts HTTP `5xx` responses and request/upstream timeouts only. Intentional fail-closed policy denials (`outcome="policy_denied"`) are excluded from availability error budget and monitored separately via `HarnessPolicyDenialSpike` (`> 25%` over `10m`). |
| **Approved Queue Age** | **`< 60s`** | `HarnessActionQueueAgeHigh` (`max(harness_queue_oldest_age_seconds) > 60` for `2m`, warning). | Measures wait time of `queued` approved actions prior to worker claim. Sustained breach indicates worker undersizing, DB lock contention, or Connector latency degradation. |
| **Ambiguous Receipts** | **`0`** unresolved | `HarnessUnknownReceiptPersisting` (`status="unknown"` count `> 0` or age `> 60s` for **`1m`**, **critical page**). | Fires whenever an action enters `unknown` and persists beyond 1 minute. Requires Playbook 2 (`harness reconcile`). |
| **Audit & Write Safety** | **`0`** unauthorized or unlogged writes | `HarnessAuditWriteFailure` (`> 0` in `5m`, **critical page**); `HarnessDuplicateOrUnauthorizedWriteAttempt` (`> 0` in `5m`, **critical page**); `HarnessWorkerDispatchFailureSpike` (warning). | Immediate page on any failed transactional audit insert or blocked duplicate/role-violation mutation attempt. |
| **Regional Recovery** | **`<= 60m` RTO / `<= 5m` RPO** | Verified quarterly via Playbook 4 PITR restoration drill. | Bounded by continuous WAL archiving (`<= 5m` checkpoint/archive window) and automated isolated restore + receipt reconciliation (`<= 60m`). |

---

## 6. Incident Response Playbooks

### Playbook 1: Policy Service or PostgreSQL Outage

1. **Verify Pod Stability (Do Not Couple Liveness to Dependencies)**: Confirm `/healthz` remains `200 OK` so kubelet does **not** restart `harness-api` or `harness-worker` pods in a crash loop during an upstream outage, while `/readyz` returns non-200 to shed traffic cleanly at the Service/gateway layer.
2. **Confirm Fail-Closed Halting**:
   - During a **Policy outage**, `harness-api` rejects `/v1/inference` and `/v1/actions*` before reserving quota, calling `/generate`, or writing proposals.
   - During a **PostgreSQL or `audit_events` write failure** (`HarnessAuditWriteFailure`), every state mutation shares a single database transaction with its `audit_events` insert—failed audit writes automatically roll back the enclosing transaction and halt state transitions.
3. **Recover and Verify**:
   - Restore PostgreSQL connectivity/storage or Policy service health.
   - Confirm `/readyz` returns `200 OK` across all replicas.
   - Check `actions` for any rows left in `sending` beyond `stale_sending_seconds` (`90s`) or in `unknown`; workers automatically reconcile stale `sending` rows via `GET /status/{idempotency_key}`, while any `unknown` rows follow Playbook 2.

### Playbook 2: Unknown Receipt Reconciliation (`HarnessUnknownReceiptPersisting`)

Triggered when a timeout, network drop, `5xx`, or mismatched response during `POST /execute` places an action into `unknown` for `> 1 minute`.

1. **Hard Prohibitions**:
   - **Never** run manual SQL to move `unknown -> queued` (`trg_actions_guardrails` blocks it with SQLSTATE `23514`).
   - **Never** manually re-POST `/execute` without checking receipt status.
2. **Run Authoritative Receipt Reconciliation Under Worker Identity**:
   Execute `harness reconcile` from an administrative maintenance job/exec session configured with `harness-worker-secrets` and `harness-worker-tls`:

   ```bash
   harness reconcile --action-id <action_id>
   ```

3. **Evaluate Outcome**:
   - **Confirmed Commit (`unknown -> done`)**: If Connector `GET /status/{idempotency_key}` returns `status: "committed"` with a non-empty `receipt_id` **and** exact matches on `action_id`, `idempotency_key`, and `effect_fingerprint`, `harness reconcile` atomically records the audit event and transitions the action to `done`.
   - **Unresolved (`not_found`, `pending`, `denied`, or Metadata Mismatch)**: `harness reconcile` keeps the row in `unknown` and writes an audit entry. Escalate to the destination helpdesk owner to inspect `target_id` directly:
     - If the note **was** written outside the receipt index, repair the Connector receipt record so `harness reconcile` can close `unknown -> done`.
     - If destination owners confirm the note **never** landed and cannot land late, leave the `unknown` row immutable as an audit artifact and instruct the user/application to submit a new proposal with a **fresh** `idempotency_key` and current `ticket_revision`.

### Playbook 3: Policy Regression

Triggered when a newly deployed policy bundle erroneously permits unintended routes/actions or causes a `HarnessPolicyDenialSpike`.

1. **Contain Immediately at the Connector**: Disable the affected `action_type` (`helpdesk.internal_note.v1`) at the customer Connector so any actions already approved and `queued` under the faulty policy cannot execute at the destination.
2. **Pin Prior Compatible Policy & Application Version**: Roll the Policy service (and coupled application config, if any) to the last verified `policy_version` and bump `policy_generation` so any in-process inference caches immediately miss old entries.
3. **Check for Mandatory Revocations Before Rolling Back**:
   > **Hard Security Rule**: **Never roll back a policy bundle past a required user, tenant, or app permission revocation.** If the faulty policy bundle also included an emergency entitlement revocation, forward-patch the prior known-good bundle to include that revocation under a new `policy_version` / `policy_generation` rather than reverting the revocation.
4. **Validate Denials & Reopen Gradually**: Run allow/deny regression vectors against `/authorize` and `/release`, re-enable for **one test/canary tenant first**, verify `audit_events` outcomes, and then reopen remaining tenants.

### Playbook 4: Database Loss & Point-in-Time Recovery (PITR)

Target: **`<= 60 minutes` RTO** and **`<= 5 minutes` RPO**.

1. **Fence the Old Database Writer**: Revoke network access and credentials/VIP ownership on the failed PostgreSQL primary immediately so split-brain writes cannot occur if the old node recovers.
2. **Block Connector Egress**: Scale `Deployment/harness-worker` to `0` replicas and/or engage the Connector write-deny switch so zero actions can dispatch during restoration.
3. **Restore Base Backup + Archived WAL in Isolation**: Restore the latest verified PostgreSQL base backup and replay archived WAL segments up to the recovery target timestamp inside an isolated recovery subnet (with `harness-api` and `harness-worker` still disconnected).
4. **Verify Schema, Triggers, and Encryption Keys**:
   - Confirm `SELECT version FROM schema_migrations;` returns `'v1'`.
   - Confirm `trg_audit_events_immutable`, `trg_audit_events_no_truncate`, and `trg_actions_guardrails` are active.
   - Verify active `ENCRYPTION_KEY_ID` / `ENCRYPTION_KEY_B64` decrypts a sample restored `actions.encrypted_note` using its `{action_id, tenant, idempotency_key}` AAD.
5. **Reconcile Receipts & Quarantine Resurrected Work**:
   Because a `<= 5m` RPO window means an action could have committed at the Connector seconds before primary loss while still appearing as `queued` or `sending` in the restored WAL state:
   - Cross-reference restored `actions` (`status IN ('queued', 'sending', 'unknown')`) and externally exported WORM `audit_events` against Connector `GET /status/{idempotency_key}`.
   - For every action that Connector reports as `committed` (with matching `action_id`, `idempotency_key`, `effect_fingerprint`, and `receipt_id`), advance status to `done` with an explicit recovery audit event before starting workers.
   - Quarantine any non-terminal restored rows whose downstream status is `pending` or ambiguous (`sending -> unknown`) so workers cannot auto-dispatch resurrected work; require fresh proposals for expired or unverified pre-loss items.
6. **Reopen Traffic Gradually**: Point `harness-api` and `harness-worker` to the promoted PostgreSQL endpoint, validate with the dedicated test tenant first, re-enable Connector writes, and ramp production traffic `1% -> 10% -> 50% -> 100%`.

---

## 7. Audit Export, Privacy & Cryptographic Lifecycle

### 7.1 Append-Only Audit Export to Independent Storage

`audit_events` is protected against `UPDATE`, `DELETE`, and `TRUNCATE` inside PostgreSQL, but database-resident logs alone do not survive storage corruption or administrative compromise. Run a continuous read-only exporter outside the `ai-harness` namespace that tails `SELECT * FROM audit_events WHERE event_id > :last_exported_id ORDER BY event_id ASC` and writes immutable batches to independently controlled, Object-Lock / WORM storage or enterprise SIEM with `< 60s` lag. During Playbook 4 (PITR), compare the highest exported `event_id` against the restored database to quantify exact RPO loss.

### 7.2 Telemetry & Log Privacy Invariants

- **Zero Raw Content in Telemetry**: Prompts, model outputs, decrypted or raw helpdesk notes, Bearer JWTs, database passwords, and encryption keys must **never** be written to `audit_events.metadata_json`, stdout/stderr structured logs, exception messages, or Prometheus metric labels.
- Only bounded identifiers (`run_id`, `action_id`, `tenant`, `actor_role`, `policy_version`), cryptographic digests (`effect_fingerprint` `sha256:...`), and numeric counters are permitted.

### 7.3 Tenant Retention, Deletion & Note Key Rotation

- **Envelope Encryption Format**: `actions.encrypted_note` stores `v1:<key_id>:<b64_nonce>:<b64_ct>` encrypted via AES-256-GCM (`NoteCipher`) with canonical JSON AAD `{"action_id": "...", "idempotency_key": "...", "tenant": "..."}`. Ciphertexts cannot be transplanted across tenants or action IDs.
- **Rotating `ENCRYPTION_KEY_ID`**:
  1. Generate a fresh 32-byte base64 key (`python -c "from harness.crypto import generate_encryption_key_b64; print(generate_encryption_key_b64())"`) and assign a new `key_id` (for example `kek-2026-q3`).
  2. Follow the **Safe Pause Procedure** (Section 2.3) so zero `queued` or `sending` actions remain under the old key, and re-encrypt any active `pending` rows (or let the `900s` `review_window_seconds` drain) while verifying `effect_fingerprint` invariance.
  3. Update `ENCRYPTION_KEY_ID` and `ENCRYPTION_KEY_B64` simultaneously in `harness-api-secrets` and `harness-worker-secrets`, roll both Deployments, and validate test-tenant proposal + execution.
  4. Retain the retired key in enterprise KMS/Vault only for the contractual `GET /v1/actions/{action_id}` historical inspection retention window.
- **Tenant Offboarding & Retention Purge**: When a tenant's retention period expires or a contractual erasure request executes, run an authorized `harness_owner` maintenance procedure to purge expired `actions` payloads (and destroy tenant-scoped retired key material) while preserving non-PII governance records (`event_uuid`, `action_id`, `effect_fingerprint`, `policy_version`, `outcome`) in the immutable `audit_events` ledger.
