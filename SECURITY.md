# Security Policy — AI Harness Platform

## Supported Versions

| Version | Supported | Status |
|---|---|---|
| `1.x` (Release 1) | Yes | Staging candidate — production traffic requires completing the 6-owner promotion gates in [`docs/runbook.md`](docs/runbook.md) |

## Reporting a Vulnerability

**Do not open public GitHub issues for suspected security vulnerabilities.**

Please report security issues privately via GitHub Security Advisories (`Security -> Advisories -> Report a vulnerability`) with:
- Component affected (`api`, `worker`, `schema/v1.sql`, `deploy_render`, `helm`, or specific SDK)
- Minimal reproduction steps and impact assessment (e.g., auth bypass, cross-tenant data leak, maker-checker bypass, duplicate side effect, or telemetry leakage)
- Suggested remediation if known

We acknowledge reports within 2 business days and aim to issue a coordinated fix and advisory within 14 days for High/Critical issues.

## Security Boundaries & Non-Negotiable Deployment Assumptions

1. **Identity & Authentication**: All `/v1/*` API calls require an RFC 8725 RS256 JWT (`<= 300s` lifetime, pinned `kid`, strict JOSE header allowlist `{"alg","typ","kid"}`, duplicate header and duplicate JSON key rejection).
2. **Role Separation**: `harness_api`, `harness_worker`, and `harness_owner` (migration) use distinct PostgreSQL credentials, distinct Kubernetes ServiceAccounts/Secrets, distinct NetworkPolicies, and distinct mTLS client certificates.
3. **No Alternative Write Paths**: Application pods must NOT hold direct destination write credentials (e.g., Zendesk/Jira API tokens or unrestricted egress). Destinations must independently re-verify actor/reviewer permissions, policy version, expiry, ticket revision, and durable `idempotency_key`.
4. **Zero Prompt / Raw Note Telemetry**: Prompts, decrypted helpdesk notes, LLM outputs, and Bearer tokens must never be logged, exported to metrics, or stored in `audit_events.metadata_json`.
5. **No Blind Resend**: Actions in `unknown` status can only transition forward to `done` via authoritative read-only receipt reconciliation (`harness reconcile`) matching `action_id`, `idempotency_key`, and `effect_fingerprint`.
