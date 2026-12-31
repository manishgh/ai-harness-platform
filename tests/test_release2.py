"""Comprehensive Release 2 test suite covering P0, P1, and P2 capabilities.

P0 Core Safety Pack:
  - Ed25519 approval signing in API + mandatory signature verification in Worker (tampered signature blocked)
  - Runtime pause/resume controls (intake_enabled=False -> 429 + Retry-After, dispatch_enabled=False -> safe pause)
  - Automatic scheduled read-only reconciliation (10s / 30s / 120s / 300s -> manual) + dual-control resolution

P1 Pilot & Agent Ergonomics Pack:
  - Paginated Reviewer Inbox (GET /v1/actions?status=pending, zero note in list view) + Reviewer UI proxy
  - Paged Audit Events API (GET /v1/audit-events)
  - Stateless HTTP MCP facade (POST /mcp: initialize, tools/list, propose_private_note, get_action_status)
    + RFC 9728 GET /.well-known/oauth-protected-resource
  - Packaged pilot drills (scripts/pilot_drills.py: Drills A, B, C)

P2 Scale Pack:
  - Bounded worker concurrency (run_concurrent_cycle) & per-second token-bucket rate limiter
  - Read-only metrics DB role (role='metrics') enforcement
  - CLI pause/resume subcommands
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
import sys
import time
from typing import Any

from fastapi.testclient import TestClient
import pytest

from harness.api import create_app
from harness.cli import main as cli_main
from harness.config import APIConfig, DatabaseConfig, JWTConfig, WorkerConfig
from harness.crypto import (
    Ed25519ApprovalSigner,
    Ed25519ApprovalVerifier,
    generate_ed25519_keypair_b64,
    generate_encryption_key_b64,
)
from harness.ledger import Ledger, LedgerError
from harness.migrate import apply_migrations
from harness.reviewer import ReviewerAPIClient
from harness.transport import ConnectorClient, PolicyInferenceClient
from harness.worker import ActionWorker, _TokenBucketRateLimiter


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _build_signed_stack(
    tmp_path: Path,
    rsa_keys: Any,
    clock: Any,
    externals: Any,
    *,
    worker_concurrency: int = 4,
    connector_max_wps: float = 0.0,
) -> dict[str, Any]:
    db_file = tmp_path / "r2.sqlite3"
    dsn = f"sqlite:///{db_file.as_posix()}"
    mig_cfg = DatabaseConfig(dsn=dsn, role="migration", require_tls=False, allow_sqlite=True)
    assert apply_migrations(mig_cfg) == ["v1", "v2"]

    enc_key_b64 = generate_encryption_key_b64()
    priv_b64, pub_b64 = generate_ed25519_keypair_b64()
    mock_transport = externals.make_transport()

    api_cfg = APIConfig(
        db=DatabaseConfig(dsn=dsn, role="api", require_tls=False, allow_sqlite=True),
        jwt=JWTConfig(
            issuer="https://idp.corp.internal",
            audience="ai-harness-api",
            trusted_public_keys={rsa_keys.kid: rsa_keys.public_pem},
        ),
        policy_base_url="https://policy.corp.internal",
        inference_base_url="https://inference.corp.internal",
        encryption_key_id="enc-r2",
        encryption_key_b64=enc_key_b64,
        approval_signing_key_id="ed-r2",
        approval_signing_key_b64=priv_b64,
        public_base_url="https://harness.corp.internal",
        mcp_enabled=True,
    )
    worker_cfg = WorkerConfig(
        worker_id="worker-r2",
        db=DatabaseConfig(dsn=dsn, role="worker", require_tls=False, allow_sqlite=True),
        connector_base_url="https://connector.corp.internal",
        encryption_key_id="enc-r2",
        encryption_key_b64=enc_key_b64,
        approval_verify_keys={"ed-r2": pub_b64},
        require_approval_signature=True,
        daily_write_limit=100,
        worker_concurrency=worker_concurrency,
        connector_max_writes_per_second=connector_max_wps,
    )

    mig_ledger = Ledger(mig_cfg, clock=clock.now)
    api_ledger = Ledger(api_cfg.db, clock=clock.now)
    worker_ledger = Ledger(worker_cfg.db, clock=clock.now)
    metrics_ledger = Ledger(
        DatabaseConfig(dsn=dsn, role="metrics", require_tls=False, allow_sqlite=True),
        clock=clock.now,
    )

    policy_client = PolicyInferenceClient.from_config(
        api_cfg,
        policy_transport=mock_transport,
        inference_transport=mock_transport,
    )
    connector_client = ConnectorClient.from_config(
        worker_cfg,
        transport=mock_transport,
    )
    app = create_app(
        api_cfg,
        ledger=api_ledger,
        policy_client=policy_client,
        clock=clock.now,
    )
    worker = ActionWorker(
        worker_cfg,
        worker_ledger,
        connector_client,
        metrics_ledger=metrics_ledger,
        clock=clock.now,
    )
    return {
        "db_file": db_file,
        "dsn": dsn,
        "app": app,
        "worker": worker,
        "mig_ledger": mig_ledger,
        "api_ledger": api_ledger,
        "worker_ledger": worker_ledger,
        "metrics_ledger": metrics_ledger,
        "externals": externals,
        "priv_b64": priv_b64,
        "pub_b64": pub_b64,
    }


def test_p0_ed25519_approval_signing_and_rogue_dba_tamper_detection(
    tmp_path: Path, rsa_keys, clock, mint_jwt
) -> None:
    from tests.conftest import SimulatedExternalServices

    externals = SimulatedExternalServices()
    stack = _build_signed_stack(tmp_path, rsa_keys, clock, externals)
    client = TestClient(stack["app"])

    # 1. Valid Ed25519-signed approval executes end-to-end
    p1 = client.post(
        "/v1/actions",
        json={
            "run_id": "run-sig-1",
            "idempotency_key": "idem-sig-1",
            "action_type": "helpdesk.internal_note.v1",
            "target_id": "T-100",
            "ticket_revision": "rev-1",
            "note": "Signed approval valid note",
        },
        headers=_auth(mint_jwt(sub="actor-1")),
    ).json()
    rv1 = client.post(
        f"/v1/actions/{p1['action_id']}/reviews",
        json={
            "decision": "approve",
            "effect_fingerprint": p1["effect_fingerprint"],
            "policy_version": p1["policy_version"],
        },
        headers=_auth(mint_jwt(sub="reviewer-1")),
    )
    assert rv1.status_code == 200
    assert stack["worker"].process_once() == "done"
    assert len(externals.execute_calls) == 1

    # 2. Rogue DBA forges a queued action with a bad approval_signature -> Worker MUST block without calling connector
    p2 = client.post(
        "/v1/actions",
        json={
            "run_id": "run-sig-2",
            "idempotency_key": "idem-sig-2",
            "action_type": "helpdesk.internal_note.v1",
            "target_id": "T-101",
            "ticket_revision": "rev-1",
            "note": "Tampered approval note",
        },
        headers=_auth(mint_jwt(sub="actor-1")),
    ).json()

    from datetime import timedelta

    now_iso = clock.now().strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    disp_iso = (clock.now() + timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    conn = sqlite3.connect(stack["db_file"])
    try:
        conn.execute(
            "UPDATE actions SET status = 'queued', reviewer_sub = 'rogue-dba', "
            "reviewed_at = ?, dispatch_expires_at = ?, approval_key_id = 'ed-r2', "
            "approval_signature = ? WHERE action_id = ?",
            (now_iso, disp_iso, "AAAA" * 22, p2["action_id"]),
        )
        conn.commit()
    finally:
        conn.close()

    assert stack["worker"].process_once() == "blocked"
    # Connector was NOT invoked for the tampered approval!
    assert len(externals.execute_calls) == 1
    insp = client.get(f"/v1/actions/{p2['action_id']}", headers=_auth(mint_jwt(sub="reviewer-1"))).json()
    assert insp["status"] == "blocked"
    assert insp["reason"] == "invalid_approval_signature"
    assert "harness_unauthorized_write_attempts_total 1" in stack["worker"].render_metrics_text()


def test_p0_runtime_pause_resume_intake_and_dispatch(
    tmp_path: Path, rsa_keys, clock, mint_jwt
) -> None:
    from tests.conftest import SimulatedExternalServices

    externals = SimulatedExternalServices()
    stack = _build_signed_stack(tmp_path, rsa_keys, clock, externals)
    client = TestClient(stack["app"])

    # 1. Pause intake -> POST /v1/actions returns 429 + Retry-After: 60
    stack["mig_ledger"].set_runtime_controls(
        intake_enabled=False, reason="incident-101", updated_by="oncall-sre"
    )
    r_paused = client.post(
        "/v1/actions",
        json={
            "run_id": "run-p1",
            "idempotency_key": "idem-p1",
            "action_type": "helpdesk.internal_note.v1",
            "target_id": "T-200",
            "ticket_revision": "rev-1",
            "note": "Should be paused",
        },
        headers=_auth(mint_jwt(sub="actor-1")),
    )
    assert r_paused.status_code == 429
    assert r_paused.headers.get("Retry-After") == "60"
    assert r_paused.json()["error"] == "intake_paused"

    # Resume intake, propose and approve an action
    stack["mig_ledger"].set_runtime_controls(intake_enabled=True, reason="resumed", updated_by="oncall-sre")
    prop = client.post(
        "/v1/actions",
        json={
            "run_id": "run-p2",
            "idempotency_key": "idem-p2",
            "action_type": "helpdesk.internal_note.v1",
            "target_id": "T-200",
            "ticket_revision": "rev-1",
            "note": "Queued during dispatch pause",
        },
        headers=_auth(mint_jwt(sub="actor-1")),
    ).json()
    client.post(
        f"/v1/actions/{prop['action_id']}/reviews",
        json={
            "decision": "approve",
            "effect_fingerprint": prop["effect_fingerprint"],
            "policy_version": prop["policy_version"],
        },
        headers=_auth(mint_jwt(sub="reviewer-1")),
    )

    # 2. Pause dispatch -> worker skips claiming without blocking queued action, ready_age == 0
    stack["mig_ledger"].set_runtime_controls(
        dispatch_enabled=False, reason="connector-maintenance", updated_by="oncall-sre"
    )
    clock.advance(45)
    assert stack["worker"].process_once() is None
    assert len(externals.execute_calls) == 0
    snap = stack["metrics_ledger"].get_metrics_snapshot(daily_write_limit=100)
    assert snap.queued_count == 1
    assert snap.oldest_ready_age_seconds == 0.0

    # Resume dispatch -> queued action dispatches cleanly
    stack["mig_ledger"].set_runtime_controls(dispatch_enabled=True, reason="maintenance-done", updated_by="oncall-sre")
    assert stack["worker"].process_once() == "done"
    assert len(externals.execute_calls) == 1

    # CLI pause/resume commands work directly against SQLite DSN
    assert cli_main(["pause-intake", "--dsn", stack["dsn"], "--no-tls", "--reason", "cli-test"]) == 0
    assert stack["mig_ledger"].get_runtime_controls().intake_enabled is False
    assert cli_main(["resume-intake", "--dsn", stack["dsn"], "--no-tls"]) == 0
    assert stack["mig_ledger"].get_runtime_controls().intake_enabled is True
    assert cli_main(["pause-dispatch", "--dsn", stack["dsn"], "--no-tls", "--reason", "cli-test"]) == 0
    assert stack["mig_ledger"].get_runtime_controls().dispatch_enabled is False
    assert cli_main(["resume-dispatch", "--dsn", stack["dsn"], "--no-tls"]) == 0
    assert stack["mig_ledger"].get_runtime_controls().dispatch_enabled is True


def test_p0_scheduled_reconciliation_escalation_and_dual_control_resolution(
    tmp_path: Path, rsa_keys, clock, mint_jwt
) -> None:
    from tests.conftest import SimulatedExternalServices

    externals = SimulatedExternalServices()
    stack = _build_signed_stack(tmp_path, rsa_keys, clock, externals)
    client = TestClient(stack["app"])

    # Create and approve action, then simulate connector timeout -> unknown
    prop = client.post(
        "/v1/actions",
        json={
            "run_id": "run-rec-1",
            "idempotency_key": "idem-rec-1",
            "action_type": "helpdesk.internal_note.v1",
            "target_id": "T-300",
            "ticket_revision": "rev-1",
            "note": "Reconcile escalation note",
        },
        headers=_auth(mint_jwt(sub="actor-1")),
    ).json()
    client.post(
        f"/v1/actions/{prop['action_id']}/reviews",
        json={
            "decision": "approve",
            "effect_fingerprint": prop["effect_fingerprint"],
            "policy_version": prop["policy_version"],
        },
        headers=_auth(mint_jwt(sub="reviewer-1")),
    )

    externals.connector_mode = "lost_reply"
    assert stack["worker"].process_once() == "unknown"

    # Keep status inconclusive ("not_found") across 4 scheduled checks (10s, 30s, 120s, 300s)
    externals.status_mode = "not_found"
    for delay in (11, 31, 121, 301):
        clock.advance(delay)
        stack["worker"].reconcile_due_unknown()

    insp_manual = client.get(f"/v1/actions/{prop['action_id']}", headers=_auth(mint_jwt(sub="op-1"))).json()
    assert insp_manual["status"] == "manual"
    assert stack["metrics_ledger"].get_metrics_snapshot().manual_count == 1

    # Actor cannot participate in dual-control manual resolution (403)
    r_actor = client.post(
        f"/v1/actions/{prop['action_id']}/resolve",
        json={
            "outcome": "confirmed_not_applied",
            "effect_fingerprint": prop["effect_fingerprint"],
            "resolution_note": "Actor trying to self-resolve",
        },
        headers=_auth(mint_jwt(sub="actor-1")),
    )
    assert r_actor.status_code == 403

    # Operator 1 submits first confirmation -> awaiting_second_operator=True, stays manual
    r_op1 = client.post(
        f"/v1/actions/{prop['action_id']}/resolve",
        json={
            "outcome": "confirmed_not_applied",
            "effect_fingerprint": prop["effect_fingerprint"],
            "resolution_note": "Checked helpdesk audit log; note absent",
        },
        headers=_auth(mint_jwt(sub="op-1")),
    )
    assert r_op1.status_code == 200
    assert r_op1.json()["awaiting_second_operator"] is True
    assert r_op1.json()["status"] == "manual"

    # Same operator 1 cannot confirm a second time (403)
    r_op1_dup = client.post(
        f"/v1/actions/{prop['action_id']}/resolve",
        json={
            "outcome": "confirmed_not_applied",
            "effect_fingerprint": prop["effect_fingerprint"],
            "resolution_note": "Trying to double-sign",
        },
        headers=_auth(mint_jwt(sub="op-1")),
    )
    assert r_op1_dup.status_code == 403

    # Independent operator 2 confirms -> finalized to resolved_not_applied
    r_op2 = client.post(
        f"/v1/actions/{prop['action_id']}/resolve",
        json={
            "outcome": "confirmed_not_applied",
            "effect_fingerprint": prop["effect_fingerprint"],
            "resolution_note": "Independently verified note absent in ticket T-300",
        },
        headers=_auth(mint_jwt(sub="op-2")),
    )
    assert r_op2.status_code == 200
    body_op2 = r_op2.json()
    assert body_op2["awaiting_second_operator"] is False
    assert body_op2["status"] == "resolved_not_applied"
    assert body_op2["manual_resolver_1"] == "op-1"
    assert body_op2["manual_resolver_2"] == "op-2"


def test_p1_inbox_pagination_audit_api_mcp_and_reviewer_ui(
    tmp_path: Path, rsa_keys, clock, mint_jwt
) -> None:
    from tests.conftest import SimulatedExternalServices

    externals = SimulatedExternalServices()
    stack = _build_signed_stack(tmp_path, rsa_keys, clock, externals)
    client = TestClient(stack["app"])

    # 1. RFC 9728 OAuth Protected Resource Metadata
    meta_resp = client.get("/.well-known/oauth-protected-resource")
    assert meta_resp.status_code == 200
    meta = meta_resp.json()
    assert meta["resource"] == "https://harness.corp.internal"
    assert meta["authorization_servers"] == ["https://idp.corp.internal"]

    # 2. Stateless HTTP MCP facade: initialize, tools/list, propose_private_note, get_action_status
    actor_hdr = _auth(mint_jwt(sub="mcp-agent"))
    r_init = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        headers=actor_hdr,
    )
    assert r_init.status_code == 200
    assert r_init.json()["result"]["protocolVersion"] == "2026-07-28"

    r_list = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        headers=actor_hdr,
    )
    tool_names = [t["name"] for t in r_list.json()["result"]["tools"]]
    assert tool_names == ["propose_private_note", "get_action_status"]

    secret_note = "CONFIDENTIAL_MCP_INTERNAL_NOTE_4920"
    r_call = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "propose_private_note",
                "arguments": {
                    "run_id": "mcp-run-1",
                    "idempotency_key": "mcp-idem-1",
                    "target_id": "T-401",
                    "ticket_revision": "rev-1",
                    "note": secret_note,
                },
            },
        },
        headers=actor_hdr,
    )
    assert r_call.status_code == 200
    mcp_proposal = r_call.json()["result"]["structuredContent"]
    assert mcp_proposal["status"] == "pending"
    mcp_action_id = mcp_proposal["action_id"]

    # MCP get_action_status NEVER returns decrypted note text
    r_stat = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "get_action_status", "arguments": {"action_id": mcp_action_id}},
        },
        headers=actor_hdr,
    )
    assert r_stat.status_code == 200
    assert secret_note not in r_stat.text
    assert r_stat.json()["result"]["structuredContent"]["action_id"] == mcp_action_id

    # Create two more pending actions to test keyset pagination on GET /v1/actions
    for i in range(2):
        clock.advance(1)
        client.post(
            "/v1/actions",
            json={
                "run_id": f"run-page-{i}",
                "idempotency_key": f"idem-page-{i}",
                "action_type": "helpdesk.internal_note.v1",
                "target_id": f"T-41{i}",
                "ticket_revision": "rev-1",
                "note": f"SECRET_PAGE_NOTE_{i}",
            },
            headers=actor_hdr,
        )

    page1 = client.get("/v1/actions?status=pending&limit=2", headers=_auth(mint_jwt(sub="reviewer-1")))
    assert page1.status_code == 200
    assert "SECRET_PAGE_NOTE" not in page1.text
    assert secret_note not in page1.text
    p1_data = page1.json()
    assert len(p1_data["items"]) == 2
    assert p1_data["next_cursor"] is not None
    assert all("note" not in item for item in p1_data["items"])

    page2 = client.get(
        f"/v1/actions?status=pending&limit=2&cursor={p1_data['next_cursor']}",
        headers=_auth(mint_jwt(sub="reviewer-1")),
    )
    assert page2.status_code == 200
    assert len(page2.json()["items"]) == 1
    assert page2.json()["next_cursor"] is None

    # 3. Paged audit events API (never leaks notes)
    aud_resp = client.get("/v1/audit-events?limit=2", headers=_auth(mint_jwt(sub="reviewer-1")))
    assert aud_resp.status_code == 200
    assert secret_note not in aud_resp.text
    assert len(aud_resp.json()["items"]) == 2
    assert aud_resp.json()["next_since_event_id"] is not None

    # 4. Reviewer API client list_actions method (used by LocalReviewerUIServer /proxy/list)
    rev_client = ReviewerAPIClient(
        "https://harness.corp.internal",
        transport=client._transport,
    )
    try:
        code, ui_list = rev_client.list_actions(mint_jwt(sub="reviewer-1"), status="pending")
        assert code == 200
        assert len(ui_list["items"]) == 3
    finally:
        rev_client.close()


def test_p2_bounded_concurrency_rate_limiter_metrics_role_and_pilot_drills(
    tmp_path: Path, rsa_keys, clock, mint_jwt
) -> None:
    from tests.conftest import SimulatedExternalServices

    # 1. Read-only metrics role refuses writes
    externals = SimulatedExternalServices()
    stack = _build_signed_stack(
        tmp_path, rsa_keys, clock, externals, worker_concurrency=4, connector_max_wps=0.0
    )
    with pytest.raises(LedgerError):
        stack["metrics_ledger"].record_api_audit(
            tenant="t1", event_type="forged", outcome="denied"
        )

    # 2. Bounded concurrent worker loop dispatches 4 queued actions cleanly
    import threading

    client = TestClient(stack["app"])
    for i in range(4):
        p = client.post(
            "/v1/actions",
            json={
                "run_id": f"run-conc-{i}",
                "idempotency_key": f"idem-conc-{i}",
                "action_type": "helpdesk.internal_note.v1",
                "target_id": f"T-50{i}",
                "ticket_revision": "rev-1",
                "note": f"Concurrent batch note {i}",
            },
            headers=_auth(mint_jwt(sub="actor-1")),
        ).json()
        client.post(
            f"/v1/actions/{p['action_id']}/reviews",
            json={
                "decision": "approve",
                "effect_fingerprint": p["effect_fingerprint"],
                "policy_version": p["policy_version"],
            },
            headers=_auth(mint_jwt(sub="reviewer-1")),
        )

    stop_evt = threading.Event()
    t = threading.Thread(target=stack["worker"].run_forever, args=(stop_evt,), daemon=True)
    t.start()
    deadline = time.monotonic() + 5.0
    while len(externals.execute_calls) < 4 and time.monotonic() < deadline:
        time.sleep(0.05)
    stop_evt.set()
    t.join(timeout=5.0)
    assert len(externals.execute_calls) == 4
    assert 'harness_worker_dispatches_total{outcome="done"} 4' in stack["worker"].render_metrics_text()

    # 3. Token bucket rate limiter enforces per-second cap via try_acquire()
    limiter = _TokenBucketRateLimiter(rate_per_second=2.0)
    assert limiter.try_acquire() is True
    assert limiter.try_acquire() is True
    assert limiter.try_acquire() is False

    # 4. Packaged pilot drills (Drills A, B, C)
    scripts_dir = Path(__file__).resolve().parents[1] / "scripts"
    if str(scripts_dir) not in sys.path:
        sys.path.insert(0, str(scripts_dir))
    import pilot_drills

    report = pilot_drills.run_pilot_drills()
    assert report["all_drills_passed"] is True
    assert report["drill_a_revoked_after_approval"] is True
    assert report["drill_b_lost_ack_get_only_recovery"] is True
    assert report["drill_c_altered_fingerprint_and_forged_sig"] is True
