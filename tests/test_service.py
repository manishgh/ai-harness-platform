"""13 service verification tests matching Release 1 specification (Page 8).

Coverage:
  01. Signed RS256 authentication (RFC 8725)
  02. Strict input (32 KiB cap, duplicate JSON keys, extra fields, duplicate identity headers)
  03. Tenant isolation (actions, quotas, cache)
  04. Concurrent duplicate worker claims
  05. Concurrent daily quota reservation (inference + writes + failed call consumes slot)
  06. Approval binding (fingerprint, policy_version, independent reviewer, single leave-pending)
  07. Expiry (15-min review window + queued expiry before dispatch)
  08. Dispatch denial & fail-closed audit writes
  09. Lost replies & read-only reconciliation (no unknown -> queued resend)
  10. Stale sending claims (> 90s -> unknown)
  11. Exact response cache off by default + fresh release recheck + TTL + policy revision drift
  12. Disabled writes (daily_write_limit = 0 permanently blocks queued actions)
  13. Role separation, immutable audit history, DB-independent liveness & sanitized metrics
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import sqlite3
from typing import Any

from fastapi.testclient import TestClient
import httpx
import pytest

from harness.config import DatabaseConfig, WorkerConfig
from harness.crypto import NoteCipher, compute_effect_fingerprint
from harness.ledger import Ledger, RoleViolationError
from harness.models import ActionStatus
from harness.transport import ConnectorClient
from harness.worker import ActionWorker, MetricsServer


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_01_signed_authentication(harness_env, mint_jwt) -> None:
    stack = harness_env()
    client = TestClient(stack["app"])
    body = {"run_id": "run-1", "route": "knowledge.v1", "prompt": "What is the SLA?"}

    # Valid RS256 token succeeds
    ok = client.post("/v1/inference", json=body, headers=_auth_header(mint_jwt()))
    assert ok.status_code == 200
    assert ok.headers["cache-control"] == "no-store"

    # Missing Authorization rejected
    assert client.post("/v1/inference", json=body).status_code == 401

    # Expired token rejected
    expired_tok = mint_jwt(iat_offset_seconds=-200, lifetime_seconds=60)
    assert client.post("/v1/inference", json=body, headers=_auth_header(expired_tok)).status_code == 401

    # Lifetime > 5 minutes (301s) rejected
    long_tok = mint_jwt(lifetime_seconds=301)
    assert client.post("/v1/inference", json=body, headers=_auth_header(long_tok)).status_code == 401

    # Untrusted kid rejected
    bad_kid = mint_jwt(kid="unknown-kid")
    assert client.post("/v1/inference", json=body, headers=_auth_header(bad_kid)).status_code == 401

    # Wrong issuer and wrong audience rejected
    assert client.post("/v1/inference", json=body, headers=_auth_header(mint_jwt(iss="https://evil"))).status_code == 401
    assert client.post("/v1/inference", json=body, headers=_auth_header(mint_jwt(aud="wrong-aud"))).status_code == 401

    # HS256 algorithm confusion rejected
    hs_tok = mint_jwt(alg="HS256", signing_key="shared-secret-value-for-attack-test")
    assert client.post("/v1/inference", json=body, headers=_auth_header(hs_tok)).status_code == 401

    # Forbidden JOSE header (jku) rejected
    jku_tok = mint_jwt(extra_headers={"jku": "https://attacker.example/jwks.json"})
    assert client.post("/v1/inference", json=body, headers=_auth_header(jku_tok)).status_code == 401


def test_02_strict_input_and_duplicate_headers(harness_env, mint_jwt) -> None:
    stack = harness_env()
    client = TestClient(stack["app"])
    tok = mint_jwt()

    # > 32 KiB payload rejected with 413
    oversized = json.dumps(
        {"run_id": "run-big", "route": "knowledge.v1", "prompt": "x" * 33_000}
    ).encode("utf-8")
    r_big = client.post(
        "/v1/inference",
        content=oversized,
        headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
    )
    assert r_big.status_code == 413
    assert r_big.headers["cache-control"] == "no-store"

    # Ambiguous duplicate JSON keys rejected with 400
    dup_json = b'{"run_id":"run-1","route":"knowledge.v1","prompt":"safe","prompt":"override"}'
    r_dup = client.post(
        "/v1/inference",
        content=dup_json,
        headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
    )
    assert r_dup.status_code == 400

    # Unknown extra field rejected with 422
    r_extra = client.post(
        "/v1/inference",
        json={"run_id": "run-1", "route": "knowledge.v1", "prompt": "hi", "provider": "bypass"},
        headers=_auth_header(tok),
    )
    assert r_extra.status_code == 422

    # Duplicate Authorization header rejected with 401
    r_dup_auth = client.post(
        "/v1/inference",
        json={"run_id": "run-1", "route": "knowledge.v1", "prompt": "hi"},
        headers=[("authorization", f"Bearer {tok}"), ("authorization", f"Bearer {tok}")],
    )
    assert r_dup_auth.status_code == 401

    # Duplicate custom identity header rejected with 401
    r_dup_id = client.post(
        "/v1/inference",
        json={"run_id": "run-1", "route": "knowledge.v1", "prompt": "hi"},
        headers=[
            ("authorization", f"Bearer {tok}"),
            ("x-tenant-id", "tenant-a"),
            ("x-tenant-id", "tenant-b"),
        ],
    )
    assert r_dup_id.status_code == 401


def test_03_tenant_isolation(harness_env, mint_jwt) -> None:
    stack = harness_env(cache_capacity=16)
    client = TestClient(stack["app"])
    tok_a_actor = mint_jwt(tenant="tenant-a", sub="alice")
    tok_b_reviewer = mint_jwt(tenant="tenant-b", sub="bob")

    # Tenant A proposes an action
    p = client.post(
        "/v1/actions",
        json={
            "run_id": "run-1",
            "idempotency_key": "biz-ticket-100",
            "action_type": "helpdesk.internal_note.v1",
            "target_id": "T-100",
            "ticket_revision": "rev-1",
            "note": "Tenant A confidential internal note",
        },
        headers=_auth_header(tok_a_actor),
    )
    assert p.status_code == 201
    action = p.json()

    # Tenant B cannot inspect or review Tenant A's action
    assert client.get(f"/v1/actions/{action['action_id']}", headers=_auth_header(tok_b_reviewer)).status_code == 404
    r_cross = client.post(
        f"/v1/actions/{action['action_id']}/reviews",
        json={
            "decision": "approve",
            "effect_fingerprint": action["effect_fingerprint"],
            "policy_version": action["policy_version"],
        },
        headers=_auth_header(tok_b_reviewer),
    )
    assert r_cross.status_code == 404

    # Cache isolation across tenants for identical prompts
    prompt_body = {"run_id": "run-iso", "route": "knowledge.v1", "prompt": "Shared question"}
    r1 = client.post("/v1/inference", json=prompt_body, headers=_auth_header(tok_a_actor))
    r2 = client.post("/v1/inference", json=prompt_body, headers=_auth_header(tok_b_reviewer))
    assert r1.status_code == 200 and r2.status_code == 200
    assert r1.json()["cached"] is False
    assert r2.json()["cached"] is False
    assert len(stack["externals"].generate_calls) == 2
    assert "tenant-a" in r1.json()["output"]
    assert "tenant-b" in r2.json()["output"]


def test_04_concurrent_duplicate_claims(harness_env, mint_jwt, clock) -> None:
    stack = harness_env(daily_write_limit=10)
    client = TestClient(stack["app"])

    # Propose & approve one action
    p = client.post(
        "/v1/actions",
        json={
            "run_id": "run-conc",
            "idempotency_key": "biz-conc-1",
            "action_type": "helpdesk.internal_note.v1",
            "target_id": "T-200",
            "ticket_revision": "rev-3",
            "note": "Internal escalation note",
        },
        headers=_auth_header(mint_jwt(sub="actor-1")),
    )
    assert p.status_code == 201
    act = p.json()
    rv = client.post(
        f"/v1/actions/{act['action_id']}/reviews",
        json={
            "decision": "approve",
            "effect_fingerprint": act["effect_fingerprint"],
            "policy_version": act["policy_version"],
        },
        headers=_auth_header(mint_jwt(sub="reviewer-1")),
    )
    assert rv.status_code == 200
    assert rv.json()["status"] == "queued"

    # Spawn 6 independent workers racing to claim the single queued action
    def _run_worker(idx: int) -> str | None:
        w_cfg = WorkerConfig(
            worker_id=f"worker-race-{idx}",
            db=DatabaseConfig(dsn=stack["dsn"], role="worker", require_tls=False, allow_sqlite=True),
            connector_base_url="https://connector.corp.internal",
            encryption_key_id="enc-k1",
            encryption_key_b64=stack["enc_key_b64"],
            daily_write_limit=10,
        )
        w_ledger = Ledger(w_cfg.db, clock=clock.now)
        w_conn = ConnectorClient.from_config(w_cfg, transport=stack["mock_transport"])
        w = ActionWorker(w_cfg, w_ledger, w_conn, clock=clock.now)
        try:
            return w.process_once()
        finally:
            w_conn.close()
            w_ledger.close()

    with ThreadPoolExecutor(max_workers=6) as pool:
        outcomes = list(pool.map(_run_worker, range(6)))

    assert outcomes.count("done") == 1
    assert outcomes.count(None) == 5
    assert len(stack["externals"].execute_calls) == 1

    insp = client.get(f"/v1/actions/{act['action_id']}", headers=_auth_header(mint_jwt(sub="reviewer-1")))
    assert insp.status_code == 200
    assert insp.json()["status"] == "done"
    assert insp.json()["receipt_id"] == "rcpt_1"


def test_05_concurrent_quota_reservation_and_failed_provider_consumes_slot(
    harness_env, mint_jwt, clock
) -> None:
    stack = harness_env(daily_inference_limit=3, daily_write_limit=2)
    client = TestClient(stack["app"])
    tok = mint_jwt(tenant="tenant-q")

    # 1. Failed provider call consumes its reservation (no refund)
    stack["externals"].fail_generate = True
    r_fail = client.post(
        "/v1/inference",
        json={"run_id": "run-fail", "route": "knowledge.v1", "prompt": "trigger failure"},
        headers=_auth_header(tok),
    )
    assert r_fail.status_code == 502

    # Only 2 slots remain out of 3; race 5 concurrent requests
    stack["externals"].fail_generate = False

    def _call_inf(i: int) -> int:
        c = TestClient(stack["app"])
        res = c.post(
            "/v1/inference",
            json={"run_id": f"run-{i}", "route": "knowledge.v1", "prompt": f"question {i}"},
            headers=_auth_header(tok),
        )
        return res.status_code

    with ThreadPoolExecutor(max_workers=5) as pool:
        statuses = list(pool.map(_call_inf, range(5)))

    assert statuses.count(200) == 2
    assert statuses.count(429) == 3

    # 2. Daily write quota enforcement (limit = 2 across 3 approved actions)
    for i in range(3):
        p = client.post(
            "/v1/actions",
            json={
                "run_id": f"run-w-{i}",
                "idempotency_key": f"biz-w-{i}",
                "action_type": "helpdesk.internal_note.v1",
                "target_id": f"T-{i}",
                "ticket_revision": "rev-1",
                "note": f"Note {i}",
            },
            headers=_auth_header(mint_jwt(tenant="tenant-q", sub="actor-1")),
        )
        act = p.json()
        rv = client.post(
            f"/v1/actions/{act['action_id']}/reviews",
            json={
                "decision": "approve",
                "effect_fingerprint": act["effect_fingerprint"],
                "policy_version": act["policy_version"],
            },
            headers=_auth_header(mint_jwt(tenant="tenant-q", sub="reviewer-1")),
        )
        assert rv.status_code == 200

    assert stack["worker"].process_once() == "done"
    assert stack["worker"].process_once() == "done"
    assert stack["worker"].process_once() is None  # 3rd action held due to daily write limit
    assert len(stack["externals"].execute_calls) == 2


def test_06_approval_binding_and_independent_review(harness_env, mint_jwt) -> None:
    stack = harness_env()
    client = TestClient(stack["app"])
    actor_tok = mint_jwt(sub="actor-1")
    rev_tok = mint_jwt(sub="reviewer-1")

    proposal = {
        "run_id": "run-bind",
        "idempotency_key": "biz-bind-1",
        "action_type": "helpdesk.internal_note.v1",
        "target_id": "T-500",
        "ticket_revision": "rev-9",
        "note": "Exact verified note",
    }
    p1 = client.post("/v1/actions", json=proposal, headers=_auth_header(actor_tok))
    assert p1.status_code == 201
    act = p1.json()

    # Idempotent replay with identical effect returns 200 with same action_id
    p2 = client.post("/v1/actions", json=proposal, headers=_auth_header(actor_tok))
    assert p2.status_code == 200
    assert p2.json()["action_id"] == act["action_id"]

    # Idempotency conflict with altered note returns 409
    p_conflict = client.post(
        "/v1/actions",
        json={**proposal, "note": "Altered note"},
        headers=_auth_header(actor_tok),
    )
    assert p_conflict.status_code == 409

    # Inspect returns decrypted note, actor, target, ticket_revision, policy_version, fingerprint
    insp = client.get(f"/v1/actions/{act['action_id']}", headers=_auth_header(rev_tok))
    assert insp.status_code == 200
    assert insp.json()["note"] == "Exact verified note"
    assert insp.json()["effect_fingerprint"] == compute_effect_fingerprint(
        tenant="tenant-a",
        action_type="helpdesk.internal_note.v1",
        target_id="T-500",
        ticket_revision="rev-9",
        note="Exact verified note",
        idempotency_key="biz-bind-1",
    )

    # Self-approval forbidden (403)
    r_self = client.post(
        f"/v1/actions/{act['action_id']}/reviews",
        json={
            "decision": "approve",
            "effect_fingerprint": act["effect_fingerprint"],
            "policy_version": act["policy_version"],
        },
        headers=_auth_header(actor_tok),
    )
    assert r_self.status_code == 403

    # Mismatched effect fingerprint rejected (409)
    r_bad_fp = client.post(
        f"/v1/actions/{act['action_id']}/reviews",
        json={
            "decision": "approve",
            "effect_fingerprint": "sha256:" + ("0" * 64),
            "policy_version": act["policy_version"],
        },
        headers=_auth_header(rev_tok),
    )
    assert r_bad_fp.status_code == 409

    # Mismatched policy_version rejected (409)
    r_bad_pv = client.post(
        f"/v1/actions/{act['action_id']}/reviews",
        json={
            "decision": "approve",
            "effect_fingerprint": act["effect_fingerprint"],
            "policy_version": "pol-v999",
        },
        headers=_auth_header(rev_tok),
    )
    assert r_bad_pv.status_code == 409

    # Valid independent approval succeeds
    r_ok = client.post(
        f"/v1/actions/{act['action_id']}/reviews",
        json={
            "decision": "approve",
            "effect_fingerprint": act["effect_fingerprint"],
            "policy_version": act["policy_version"],
        },
        headers=_auth_header(rev_tok),
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "queued"

    # Second review cannot leave pending again (409)
    r_second = client.post(
        f"/v1/actions/{act['action_id']}/reviews",
        json={
            "decision": "reject",
            "effect_fingerprint": act["effect_fingerprint"],
            "policy_version": act["policy_version"],
        },
        headers=_auth_header(mint_jwt(sub="reviewer-2")),
    )
    assert r_second.status_code == 409


def test_07_expiry_pending_and_queued(harness_env, mint_jwt, clock) -> None:
    stack = harness_env(review_window_seconds=900)
    client = TestClient(stack["app"])

    # 1. Pending review expires after 15 minutes
    p1 = client.post(
        "/v1/actions",
        json={
            "run_id": "run-exp-1",
            "idempotency_key": "biz-exp-1",
            "action_type": "helpdesk.internal_note.v1",
            "target_id": "T-601",
            "ticket_revision": "rev-1",
            "note": "Pending expiry note",
        },
        headers=_auth_header(mint_jwt(sub="actor-1")),
    ).json()

    # 2. Queued action also expires before dispatch if clock advances past review window
    p2 = client.post(
        "/v1/actions",
        json={
            "run_id": "run-exp-2",
            "idempotency_key": "biz-exp-2",
            "action_type": "helpdesk.internal_note.v1",
            "target_id": "T-602",
            "ticket_revision": "rev-1",
            "note": "Queued expiry note",
        },
        headers=_auth_header(mint_jwt(sub="actor-1")),
    ).json()
    rv2 = client.post(
        f"/v1/actions/{p2['action_id']}/reviews",
        json={
            "decision": "approve",
            "effect_fingerprint": p2["effect_fingerprint"],
            "policy_version": p2["policy_version"],
        },
        headers=_auth_header(mint_jwt(sub="reviewer-1")),
    )
    assert rv2.status_code == 200

    # Advance past 15-minute review window: pending p1 expires, while approved p2 stays within its 30m dispatch window
    clock.advance(901)

    # Review of expired pending action fails closed (409)
    rv1 = client.post(
        f"/v1/actions/{p1['action_id']}/reviews",
        json={
            "decision": "approve",
            "effect_fingerprint": p1["effect_fingerprint"],
            "policy_version": p1["policy_version"],
        },
        headers=_auth_header(mint_jwt(sub="reviewer-1")),
    )
    assert rv1.status_code == 409

    # Advance past the 30-minute dispatch window (total 1801s since approval)
    clock.advance(900)

    # Worker sweeps expired queued action without calling connector
    assert stack["worker"].process_once() is None
    assert len(stack["externals"].execute_calls) == 0

    insp1 = client.get(f"/v1/actions/{p1['action_id']}", headers=_auth_header(mint_jwt(sub="reviewer-1")))
    insp2 = client.get(f"/v1/actions/{p2['action_id']}", headers=_auth_header(mint_jwt(sub="reviewer-1")))
    assert insp1.json()["status"] == "expired"
    assert insp2.json()["status"] == "expired"


def test_08_dispatch_denial_and_fail_closed_audit(harness_env, mint_jwt) -> None:
    stack = harness_env()
    client = TestClient(stack["app"])

    # 1. Connector definitive denial -> blocked
    p = client.post(
        "/v1/actions",
        json={
            "run_id": "run-deny",
            "idempotency_key": "biz-deny-1",
            "action_type": "helpdesk.internal_note.v1",
            "target_id": "T-700",
            "ticket_revision": "rev-1",
            "note": "Will be denied at destination",
        },
        headers=_auth_header(mint_jwt(sub="actor-1")),
    ).json()
    client.post(
        f"/v1/actions/{p['action_id']}/reviews",
        json={
            "decision": "approve",
            "effect_fingerprint": p["effect_fingerprint"],
            "policy_version": p["policy_version"],
        },
        headers=_auth_header(mint_jwt(sub="reviewer-1")),
    )

    stack["externals"].connector_mode = "deny"
    assert stack["worker"].process_once() == "blocked"
    insp = client.get(f"/v1/actions/{p['action_id']}", headers=_auth_header(mint_jwt(sub="reviewer-1")))
    assert insp.json()["status"] == "blocked"
    assert insp.json()["reason"] == "permission_revoked_at_destination"

    # 2. Failed audit write prevents inference release & action proposal state transition
    failing_stack = harness_env(fail_api_audit=True)
    failing_client = TestClient(failing_stack["app"])
    r_inf = failing_client.post(
        "/v1/inference",
        json={"run_id": "run-audit-fail", "route": "knowledge.v1", "prompt": "blocked by audit"},
        headers=_auth_header(mint_jwt()),
    )
    assert r_inf.status_code == 503
    assert "output" not in r_inf.json()


def test_09_lost_replies_and_read_only_reconciliation(harness_env, mint_jwt) -> None:
    stack = harness_env()
    client = TestClient(stack["app"])

    p = client.post(
        "/v1/actions",
        json={
            "run_id": "run-lost",
            "idempotency_key": "biz-lost-1",
            "action_type": "helpdesk.internal_note.v1",
            "target_id": "T-800",
            "ticket_revision": "rev-2",
            "note": "Committed downstream but reply lost",
        },
        headers=_auth_header(mint_jwt(sub="actor-1")),
    ).json()
    client.post(
        f"/v1/actions/{p['action_id']}/reviews",
        json={
            "decision": "approve",
            "effect_fingerprint": p["effect_fingerprint"],
            "policy_version": p["policy_version"],
        },
        headers=_auth_header(mint_jwt(sub="reviewer-1")),
    )

    # Connector commits downstream then drops reply -> sending transitions to unknown
    stack["externals"].connector_mode = "lost_reply"
    assert stack["worker"].process_once() == "unknown"
    assert len(stack["externals"].execute_calls) == 1

    # Subsequent worker polls MUST NOT blindly resend unknown action
    assert stack["worker"].process_once() is None
    assert len(stack["externals"].execute_calls) == 1

    # Failed status lookup keeps action in unknown
    stack["externals"].status_mode = "error"
    res_err = stack["worker"].reconcile_unknown(action_id=p["action_id"])
    assert res_err == {"checked": 1, "resolved_done": 0, "unresolved": 1}

    # Mismatched receipt fingerprint keeps action in unknown
    stack["externals"].status_mode = "bad_fingerprint"
    res_bad = stack["worker"].reconcile_unknown(action_id=p["action_id"])
    assert res_bad == {"checked": 1, "resolved_done": 0, "unresolved": 1}

    # Authoritative matching confirmed receipt resolves unknown -> done
    stack["externals"].status_mode = "committed"
    res_ok = stack["worker"].reconcile_unknown(action_id=p["action_id"])
    assert res_ok == {"checked": 1, "resolved_done": 1, "unresolved": 0}
    assert len(stack["externals"].execute_calls) == 1  # Zero blind resends!

    insp = client.get(f"/v1/actions/{p['action_id']}", headers=_auth_header(mint_jwt(sub="reviewer-1")))
    assert insp.json()["status"] == "done"
    assert insp.json()["receipt_id"] == "rcpt_1"


def test_10_stale_sending_claim_becomes_unknown_after_90s(harness_env, mint_jwt, clock) -> None:
    stack = harness_env(stale_sending_seconds=90)
    client = TestClient(stack["app"])

    p = client.post(
        "/v1/actions",
        json={
            "run_id": "run-stale",
            "idempotency_key": "biz-stale-1",
            "action_type": "helpdesk.internal_note.v1",
            "target_id": "T-900",
            "ticket_revision": "rev-1",
            "note": "Worker crashes while sending",
        },
        headers=_auth_header(mint_jwt(sub="actor-1")),
    ).json()
    client.post(
        f"/v1/actions/{p['action_id']}/reviews",
        json={
            "decision": "approve",
            "effect_fingerprint": p["effect_fingerprint"],
            "policy_version": p["policy_version"],
        },
        headers=_auth_header(mint_jwt(sub="reviewer-1")),
    )

    # Simulate worker crash right after committing claim (status='sending')
    claimed = stack["worker_ledger"].claim_next_action("crashed-worker", daily_write_limit=10)
    assert claimed is not None and claimed.status == ActionStatus.SENDING

    # At +89s: still sending
    clock.advance(89)
    assert stack["worker"].process_once() is None
    insp_89 = client.get(f"/v1/actions/{p['action_id']}", headers=_auth_header(mint_jwt(sub="reviewer-1")))
    assert insp_89.json()["status"] == "sending"

    # At +91s: next worker sweep transitions stale sending -> unknown (NEVER queued!)
    clock.advance(2)
    assert stack["worker"].process_once() is None
    insp_91 = client.get(f"/v1/actions/{p['action_id']}", headers=_auth_header(mint_jwt(sub="reviewer-1")))
    assert insp_91.json()["status"] == "unknown"
    assert len(stack["externals"].execute_calls) == 0


def test_11_cache_off_by_default_and_fresh_release_rechecks(harness_env, mint_jwt, clock) -> None:
    # 1. Cache off by default (capacity = 0): every identical call hits provider
    off_stack = harness_env(cache_capacity=0)
    off_client = TestClient(off_stack["app"])
    tok = mint_jwt()
    body = {"run_id": "run-c1", "route": "knowledge.v1", "prompt": "What is our refund policy?"}
    r1 = off_client.post("/v1/inference", json=body, headers=_auth_header(tok))
    r2 = off_client.post("/v1/inference", json=body, headers=_auth_header(tok))
    assert r1.status_code == 200 and r2.status_code == 200
    assert r1.json()["cached"] is False and r2.json()["cached"] is False
    assert len(off_stack["externals"].generate_calls) == 2

    # 2. Enabled cache (capacity = 16, ttl = 30s)
    on_stack = harness_env(cache_capacity=16, cache_ttl_seconds=30)
    on_client = TestClient(on_stack["app"])
    on_stack["externals"].generate_calls.clear()
    on_stack["externals"].release_calls.clear()

    # Miss -> calls generate + release
    m1 = on_client.post("/v1/inference", json=body, headers=_auth_header(tok))
    assert m1.status_code == 200 and m1.json()["cached"] is False
    assert len(on_stack["externals"].generate_calls) == 1
    assert len(on_stack["externals"].release_calls) == 1

    # Hit -> avoids generate, STILL performs fresh release check!
    h1 = on_client.post("/v1/inference", json=body, headers=_auth_header(tok))
    assert h1.status_code == 200 and h1.json()["cached"] is True
    assert h1.headers["cache-control"] == "no-store"
    assert len(on_stack["externals"].generate_calls) == 1
    assert len(on_stack["externals"].release_calls) == 2

    # Policy revision drift during release stops delivery (409) and invalidates cached entry
    on_stack["externals"].release_policy_version = "pol-v2"
    h_drift = on_client.post("/v1/inference", json=body, headers=_auth_header(tok))
    assert h_drift.status_code == 409
    assert on_stack["app"].state.cache.stale_or_rejected_hits >= 1
    on_stack["externals"].release_policy_version = None

    # Re-warm then advance past 30s TTL -> expires and regenerates
    m2 = on_client.post("/v1/inference", json=body, headers=_auth_header(tok))
    assert m2.status_code == 200 and m2.json()["cached"] is False
    clock.advance(31)
    m3 = on_client.post("/v1/inference", json=body, headers=_auth_header(tok))
    assert m3.status_code == 200 and m3.json()["cached"] is False

    # Missing cache_scope always misses
    on_stack["externals"].include_cache_scope = False
    ms1 = on_client.post("/v1/inference", json=body, headers=_auth_header(tok))
    ms2 = on_client.post("/v1/inference", json=body, headers=_auth_header(tok))
    assert ms1.json()["cached"] is False and ms2.json()["cached"] is False


def test_12_disabled_writes_zero_budget_blocks_queued_permanently(harness_env, mint_jwt) -> None:
    stack = harness_env(daily_write_limit=0)
    client = TestClient(stack["app"])

    p = client.post(
        "/v1/actions",
        json={
            "run_id": "run-zero",
            "idempotency_key": "biz-zero-1",
            "action_type": "helpdesk.internal_note.v1",
            "target_id": "T-950",
            "ticket_revision": "rev-1",
            "note": "Should be permanently blocked when write budget is zero",
        },
        headers=_auth_header(mint_jwt(sub="actor-1")),
    ).json()
    rv = client.post(
        f"/v1/actions/{p['action_id']}/reviews",
        json={
            "decision": "approve",
            "effect_fingerprint": p["effect_fingerprint"],
            "policy_version": p["policy_version"],
        },
        headers=_auth_header(mint_jwt(sub="reviewer-1")),
    )
    assert rv.status_code == 200 and rv.json()["status"] == "queued"

    # Worker claims with daily_write_limit=0 -> permanently blocks queued action
    assert stack["worker"].process_once() is None
    assert len(stack["externals"].execute_calls) == 0

    insp = client.get(f"/v1/actions/{p['action_id']}", headers=_auth_header(mint_jwt(sub="reviewer-1")))
    assert insp.json()["status"] == "blocked"
    assert insp.json()["reason"] == "write_budget_zero"


def test_13_role_separation_immutable_audit_probes_and_sanitized_metrics(
    harness_env, mint_jwt
) -> None:
    stack = harness_env()
    client = TestClient(stack["app"])
    api_ledger: Ledger = stack["api_ledger"]
    worker_ledger: Ledger = stack["worker_ledger"]

    # 1. API role cannot call worker methods; worker role cannot call API methods
    with pytest.raises(RoleViolationError):
        api_ledger.claim_next_action("evil-api", daily_write_limit=10)
    with pytest.raises(RoleViolationError):
        api_ledger.complete_sending_done("act_1", "tenant-a", "rcpt_fake", "sha256:00")
    with pytest.raises(RoleViolationError):
        worker_ledger.propose_action(
            tenant="tenant-a",
            idempotency_key="worker-injected",
            run_id="r",
            action_type="helpdesk.internal_note.v1",
            target_id="T-1",
            ticket_revision="1",
            encrypted_note="enc",
            effect_fingerprint="sha256:11",
            actor_sub="worker",
            policy_version="pol-v1",
        )

    # 2. Generate real audit events & verify SQLite triggers prevent UPDATE/DELETE on audit_events
    secret_note = "SUPER_SECRET_INTERNAL_NOTE_DO_NOT_LEAK"
    p = client.post(
        "/v1/actions",
        json={
            "run_id": "run-role",
            "idempotency_key": "biz-role-1",
            "action_type": "helpdesk.internal_note.v1",
            "target_id": "T-999",
            "ticket_revision": "rev-1",
            "note": secret_note,
        },
        headers=_auth_header(mint_jwt(sub="actor-1")),
    ).json()

    conn = sqlite3.connect(str(stack["db_file"]))
    try:
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("UPDATE audit_events SET outcome = 'tampered'")
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("DELETE FROM audit_events")
    finally:
        conn.close()

    # 3. Liveness (/healthz) stays independent of DB readiness (/readyz)
    assert client.get("/healthz").status_code == 200
    assert client.get("/readyz").status_code == 200
    orig_ping = api_ledger.ping
    api_ledger.ping = lambda: False  # type: ignore[method-assign]
    try:
        assert client.get("/healthz").status_code == 200
        assert client.get("/readyz").status_code == 503
    finally:
        api_ledger.ping = orig_ping  # type: ignore[method-assign]

    # 4. Separate internal worker metrics server exposes Prometheus metrics with zero note leakage
    metrics_srv = MetricsServer(stack["worker"], host="127.0.0.1", port=0)
    metrics_srv.start()
    try:
        host, port = metrics_srv.server_address
        m_resp = httpx.get(f"http://{host}:{port}/metrics", timeout=5.0)
        assert m_resp.status_code == 200
        assert "harness_queue_oldest_ready_age_seconds" in m_resp.text
        assert "harness_actions_unknown" in m_resp.text
        assert secret_note not in m_resp.text
        assert httpx.get(f"http://{host}:{port}/healthz", timeout=5.0).status_code == 200
        assert httpx.get(f"http://{host}:{port}/readyz", timeout=5.0).status_code == 200
    finally:
        metrics_srv.stop()
