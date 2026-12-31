"""Packaged One-Day Enterprise Pilot Drills (A, B, C) for AI Harness Platform.

Exercises the three canonical customer sign-off drills end-to-end with zero secrets logged:
  - Drill A: Authorization revoked after human approval -> blocked with 0 downstream receipts
  - Drill B: Lost acknowledgment after downstream commit -> unknown -> automatic GET-only
             scheduled receipt recovery -> done with exactly 1 receipt and 0 duplicate writes
  - Drill C: Altered review fingerprint rejected (409) AND tampered DB Ed25519 approval
             signature blocked at worker dispatch with 0 downstream writes
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import tempfile
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import httpx
import jwt

from harness.adapters.connector_helpdesk import (
    DurableReceiptStore,
    InMemoryHelpdeskBackend,
    create_connector_app,
)
from harness.adapters.policy_opa import StaticRulePolicyEvaluator, create_policy_inference_app
from harness.api import create_app
from harness.config import APIConfig, DatabaseConfig, JWTConfig, WorkerConfig
from harness.crypto import generate_ed25519_keypair_b64, generate_encryption_key_b64
from harness.ledger import Ledger
from harness.migrate import apply_migrations
from harness.transport import ConnectorClient, PolicyInferenceClient
from harness.worker import ActionWorker


class _PilotClock:
    def __init__(self) -> None:
        self._now = datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc)

    def now(self) -> datetime:
        return self._now

    def advance(self, seconds: int) -> None:
        self._now = self._now + timedelta(seconds=seconds)


def _dispatch_asgi(tc: TestClient, req: httpx.Request) -> httpx.Response:
    r = tc.request(
        method=req.method,
        url=str(req.url.raw_path.decode("ascii")),
        content=req.content,
        headers=dict(req.headers),
    )
    return httpx.Response(status_code=r.status_code, content=r.content, headers=dict(r.headers))


def run_pilot_drills() -> dict[str, Any]:
    clock = _PilotClock()
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_priv_pem = rsa_priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    rsa_pub_pem = rsa_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")

    def mint(sub: str, tenant: str = "tenant-pilot") -> str:
        iat = int(clock.now().timestamp())
        return jwt.encode(
            {
                "iss": "https://idp.pilot.internal",
                "aud": "ai-harness-api",
                "tenant": tenant,
                "app": "pilot-agent",
                "sub": sub,
                "iat": iat,
                "exp": iat + 300,
            },
            rsa_priv_pem,
            algorithm="RS256",
            headers={"kid": "pilot-kid-1", "typ": "at+jwt"},
        )

    enc_key = generate_encryption_key_b64()
    ed_priv, ed_pub = generate_ed25519_keypair_b64()

    with tempfile.TemporaryDirectory(prefix="harness_pilot_") as td:
        tmp = Path(td)
        dsn = f"sqlite:///{(tmp / 'pilot.sqlite3').as_posix()}"
        apply_migrations(DatabaseConfig(dsn=dsn, role="migration", require_tls=False, allow_sqlite=True))

        policy_app = create_policy_inference_app(evaluator=StaticRulePolicyEvaluator())
        helpdesk = InMemoryHelpdeskBackend(
            ticket_revisions={"TICKET-A": "rev-1", "TICKET-B": "rev-1", "TICKET-C": "rev-1"}
        )
        receipt_store = DurableReceiptStore(tmp / "connector_receipts.sqlite3")
        connector_app = create_connector_app(
            backend=helpdesk,
            receipt_store=receipt_store,
            clock=clock.now,
        )

        drop_next_execute_ack = {"active": False}
        recovery_methods: list[str] = []

        policy_tc = TestClient(policy_app)
        connector_tc = TestClient(connector_app)

        def conn_handler(req: httpx.Request) -> httpx.Response:
            resp = _dispatch_asgi(connector_tc, req)
            if req.url.path == "/v1/connector/execute" and drop_next_execute_ack["active"]:
                drop_next_execute_ack["active"] = False
                raise httpx.ReadTimeout("Simulated connection drop after helpdesk commit")
            if req.url.path == "/v1/connector/status":
                recovery_methods.append(req.method)
            return resp

        pol_transport = httpx.MockTransport(lambda req: _dispatch_asgi(policy_tc, req))
        conn_transport = httpx.MockTransport(conn_handler)

        api_cfg = APIConfig(
            db=DatabaseConfig(dsn=dsn, role="api", require_tls=False, allow_sqlite=True),
            jwt=JWTConfig(
                issuer="https://idp.pilot.internal",
                audience="ai-harness-api",
                trusted_public_keys={"pilot-kid-1": rsa_pub_pem},
            ),
            policy_base_url="https://policy.pilot.internal",
            inference_base_url="https://inference.pilot.internal",
            encryption_key_id="pilot-enc-1",
            encryption_key_b64=enc_key,
            approval_signing_key_id="pilot-ed-1",
            approval_signing_key_b64=ed_priv,
        )
        api_ledger = Ledger(api_cfg.db, clock=clock.now)
        app = create_app(
            api_cfg,
            ledger=api_ledger,
            policy_client=PolicyInferenceClient.from_config(
                api_cfg, policy_transport=pol_transport, inference_transport=pol_transport
            ),
            clock=clock.now,
        )
        tc = TestClient(app)

        w_cfg = WorkerConfig(
            worker_id="pilot-worker-1",
            db=DatabaseConfig(dsn=dsn, role="worker", require_tls=False, allow_sqlite=True),
            connector_base_url="https://connector.pilot.internal",
            encryption_key_id="pilot-enc-1",
            encryption_key_b64=enc_key,
            approval_verify_keys={"pilot-ed-1": ed_pub},
            require_approval_signature=True,
            daily_write_limit=100,
        )
        worker_ledger = Ledger(w_cfg.db, clock=clock.now)
        worker = ActionWorker(
            w_cfg,
            worker_ledger,
            ConnectorClient.from_config(w_cfg, transport=conn_transport),
            clock=clock.now,
        )

        try:
            # --- Drill A: Authorization revoked after approval ---
            p_a = tc.post(
                "/v1/actions",
                json={
                    "run_id": "drill-a",
                    "idempotency_key": "pilot-revoke-1",
                    "action_type": "helpdesk.internal_note.v1",
                    "target_id": "TICKET-A",
                    "ticket_revision": "rev-1",
                    "note": "Drill A synthetic internal note",
                },
                headers={"Authorization": f"Bearer {mint('actor-a')}"},
            ).json()
            assert tc.post(
                f"/v1/actions/{p_a['action_id']}/reviews",
                json={
                    "decision": "approve",
                    "effect_fingerprint": p_a["effect_fingerprint"],
                    "policy_version": p_a["policy_version"],
                },
                headers={"Authorization": f"Bearer {mint('reviewer-1')}"},
            ).status_code == 200
            helpdesk.revoked_subjects.add("actor-a")
            assert worker.process_once() == "blocked"
            drill_a_ok = len(helpdesk.posted_notes) == 0

            # --- Drill B: Lost acknowledgment after commit -> auto GET-only recovery ---
            p_b = tc.post(
                "/v1/actions",
                json={
                    "run_id": "drill-b",
                    "idempotency_key": "pilot-lost-1",
                    "action_type": "helpdesk.internal_note.v1",
                    "target_id": "TICKET-B",
                    "ticket_revision": "rev-1",
                    "note": "Drill B synthetic internal note",
                },
                headers={"Authorization": f"Bearer {mint('actor-b')}"},
            ).json()
            assert tc.post(
                f"/v1/actions/{p_b['action_id']}/reviews",
                json={
                    "decision": "approve",
                    "effect_fingerprint": p_b["effect_fingerprint"],
                    "policy_version": p_b["policy_version"],
                },
                headers={"Authorization": f"Bearer {mint('reviewer-1')}"},
            ).status_code == 200
            drop_next_execute_ack["active"] = True
            assert worker.process_once() == "unknown"
            # Advance 11s -> scheduled read-only GET reconciliation resolves unknown -> done
            clock.advance(11)
            assert worker.process_once() is None
            insp_b = tc.get(
                f"/v1/actions/{p_b['action_id']}",
                headers={"Authorization": f"Bearer {mint('reviewer-1')}"},
            ).json()
            drill_b_ok = (
                insp_b["status"] == "done"
                and bool(insp_b["receipt_id"])
                and len(helpdesk.posted_notes) == 1
                and recovery_methods == ["GET"]
            )

            # --- Drill C: Altered review fingerprint rejected + tampered DB signature blocked ---
            p_c = tc.post(
                "/v1/actions",
                json={
                    "run_id": "drill-c",
                    "idempotency_key": "pilot-changed-1",
                    "action_type": "helpdesk.internal_note.v1",
                    "target_id": "TICKET-C",
                    "ticket_revision": "rev-1",
                    "note": "Drill C synthetic internal note",
                },
                headers={"Authorization": f"Bearer {mint('actor-c')}"},
            ).json()
            bad_rev = tc.post(
                f"/v1/actions/{p_c['action_id']}/reviews",
                json={
                    "decision": "approve",
                    "effect_fingerprint": "sha256:" + ("0" * 64),
                    "policy_version": p_c["policy_version"],
                },
                headers={"Authorization": f"Bearer {mint('reviewer-1')}"},
            )
            # Now simulate a rogue DBA forging status='queued' with an invalid Ed25519 signature
            raw_conn = sqlite3.connect((tmp / "pilot.sqlite3").as_posix())
            try:
                raw_conn.execute(
                    "UPDATE actions SET status = 'queued', reviewer_sub = 'rogue-dba', "
                    "reviewed_at = ?, dispatch_expires_at = ?, approval_key_id = 'pilot-ed-1', "
                    "approval_signature = 'AAAA' WHERE action_id = ?",
                    (
                        clock.now().strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                        (clock.now() + timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                        p_c["action_id"],
                    ),
                )
                raw_conn.commit()
            finally:
                raw_conn.close()

            assert worker.process_once() == "blocked"
            insp_c = tc.get(
                f"/v1/actions/{p_c['action_id']}",
                headers={"Authorization": f"Bearer {mint('reviewer-1')}"},
            ).json()
            drill_c_ok = (
                bad_rev.status_code == 409
                and insp_c["status"] == "blocked"
                and insp_c["reason"] == "invalid_approval_signature"
                and len(helpdesk.posted_notes) == 1
            )

            return {
                "drill_a_revoked_after_approval": drill_a_ok,
                "drill_b_lost_ack_get_only_recovery": drill_b_ok,
                "drill_c_altered_fingerprint_and_forged_sig": drill_c_ok,
                "total_downstream_writes": len(helpdesk.posted_notes),
                "all_drills_passed": drill_a_ok and drill_b_ok and drill_c_ok,
            }
        finally:
            tc.close()
            policy_tc.close()
            connector_tc.close()
            receipt_store.close()
            api_ledger.close()
            worker_ledger.close()


if __name__ == "__main__":
    result = run_pilot_drills()
    print(json.dumps(result, indent=2, sort_keys=True))
    raise SystemExit(0 if result["all_drills_passed"] else 1)
