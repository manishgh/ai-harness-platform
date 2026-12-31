# One-Day Enterprise Pilot Guide — AI Harness Platform

This guide walks an engineering lead through proving the three core write-control safety guarantees in an isolated staging or local environment before connecting production systems of record.

## Automated Pilot Verification (Drills A, B, and C)

Run the packaged pilot drill harness directly:

```bash
python scripts/pilot_drills.py
```

The harness proves three mandatory acceptance criteria with zero external secrets:

1. **Drill A — Authorization Revoked After Approval**: An agent proposes a private internal note, an independent reviewer approves it (`pending -> queued`), the proposing actor is revoked before dispatch, and the worker/connector transitions the action to `blocked` with **0 downstream writes**.
2. **Drill B — Lost Acknowledgment After Commit (GET-Only Recovery)**: The helpdesk connector commits the note and drops the TCP connection before returning the receipt. The worker marks `unknown` (never re-queuing or resending `POST /execute`), then automatically executes a scheduled read-only `GET /v1/connector/status` check after 10s, resolving `unknown -> done` with **exactly 1 downstream receipt**.
3. **Drill C — Altered Fingerprint & Forged DB Approval Blocked**: Submitting a review with an altered `effect_fingerprint` fails closed with HTTP `409`. Additionally, simulating a rogue DBA directly updating `status='queued'` with an invalid Ed25519 signature causes the worker to reject dispatch (`blocked`, `reason="invalid_approval_signature"`) with **0 downstream writes**.

## Operational Pause & Manual Escalation Controls

- **Pause intake safely** (returns HTTP `429` with `Retry-After: 60` on new proposals without touching queued work):
  ```bash
  harness pause-intake --reason "incident-triage" --operator "sre-oncall"
  harness resume-intake --operator "sre-oncall"
  ```
- **Pause dispatch safely** (halts worker claims without transitioning `queued` items to `blocked`; scheduled read-only reconciliation continues uninterrupted):
  ```bash
  harness pause-dispatch --reason "helpdesk-maintenance" --operator "sre-oncall"
  harness resume-dispatch --operator "sre-oncall"
  ```
- **Dual-control manual resolution**: If 4 scheduled read-only checks (`10s`, `30s`, `120s`, `300s`) are inconclusive, the action escalates to `manual` and triggers `HarnessManualCaseReviewRequired`. Two distinct authenticated operators (both independent of `actor`) resolve it via `POST /v1/actions/{action_id}/resolve` as either `confirmed_applied` (with verified `receipt_id`) or `confirmed_not_applied`.

## MCP Agent Integration

MCP-native agents discover OAuth settings at `GET /.well-known/oauth-protected-resource` (RFC 9728) and call `POST /mcp` (JSON-RPC 2.0) with tools `propose_private_note` and `get_action_status`, inheriting the exact same RS256 JWT, 32 KiB strict JSON, intake-pause, policy, encryption, and audit invariants as the REST API.
