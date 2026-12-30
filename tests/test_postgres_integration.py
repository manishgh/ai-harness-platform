"""PostgreSQL integration test suite (skipped cleanly when HARNESS_PG_DSN is unset).

Exercises the live PostgreSQL promotion gate from Release 1 (Page 7):
  - Applying schema/v1.sql twice idempotently
  - Concurrent worker claims using FOR UPDATE SKIP LOCKED
  - Runtime role grants and trigger enforcement (API cannot mark receipt done or
    insert queued; Worker cannot insert proposals; neither can alter audit history)

Set environment variables to execute against a live PostgreSQL instance:
  HARNESS_PG_DSN         (migration/owner DSN with sslmode=verify-full or verify-ca)
  HARNESS_PG_API_DSN     (optional runtime DSN for role harness_api)
  HARNESS_PG_WORKER_DSN  (optional runtime DSN for role harness_worker)
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import os
import uuid

import pytest

from harness.config import DatabaseConfig
from harness.crypto import NoteCipher, build_note_aad, compute_effect_fingerprint, generate_encryption_key_b64
from harness.ledger import Ledger
from harness.migrate import apply_migrations

PG_DSN = os.environ.get("HARNESS_PG_DSN", "").strip()
PG_API_DSN = os.environ.get("HARNESS_PG_API_DSN", "").strip() or PG_DSN
PG_WORKER_DSN = os.environ.get("HARNESS_PG_WORKER_DSN", "").strip() or PG_DSN

pytestmark = pytest.mark.skipif(
    not PG_DSN,
    reason="PostgreSQL integration tests require HARNESS_PG_DSN to be configured",
)


def test_postgres_idempotent_migration_and_concurrent_skip_locked() -> None:
    mig_cfg = DatabaseConfig(dsn=PG_DSN, role="migration", require_tls=True, allow_sqlite=False)
    assert apply_migrations(mig_cfg) == ["v1"]
    assert apply_migrations(mig_cfg) == ["v1"]

    api_ledger = Ledger(DatabaseConfig(dsn=PG_API_DSN, role="api", require_tls=True, allow_sqlite=False))
    key_b64 = generate_encryption_key_b64()
    cipher = NoteCipher("pg-k1", key_b64)
    tenant = f"pg-tenant-{uuid.uuid4().hex[:8]}"
    idem = f"pg-idem-{uuid.uuid4().hex}"
    action_id = f"act_{uuid.uuid4().hex}"
    note = "PostgreSQL SKIP LOCKED concurrency test note"
    fp = compute_effect_fingerprint(
        tenant=tenant,
        action_type="helpdesk.internal_note.v1",
        target_id="PG-1",
        ticket_revision="rev-1",
        note=note,
        idempotency_key=idem,
    )
    enc = cipher.encrypt(note, build_note_aad(tenant, action_id=action_id, idempotency_key=idem))

    try:
        rec, created = api_ledger.propose_action(
            tenant=tenant,
            idempotency_key=idem,
            run_id="pg-run-1",
            action_type="helpdesk.internal_note.v1",
            target_id="PG-1",
            ticket_revision="rev-1",
            encrypted_note=enc,
            effect_fingerprint=fp,
            actor_sub="pg-actor",
            policy_version="pol-v1",
            action_id=action_id,
        )
        assert created is True
        api_ledger.review_action(
            tenant=tenant,
            action_id=rec.action_id,
            reviewer_sub="pg-reviewer",
            decision="approve",
            effect_fingerprint=fp,
            policy_version="pol-v1",
        )
    finally:
        api_ledger.close()

    def _claim(idx: int) -> str | None:
        w_ledger = Ledger(
            DatabaseConfig(dsn=PG_WORKER_DSN, role="worker", require_tls=True, allow_sqlite=False)
        )
        try:
            claimed = w_ledger.claim_next_action(f"pg-worker-{idx}", daily_write_limit=100)
            return claimed.action_id if claimed else None
        finally:
            w_ledger.close()

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_claim, range(4)))

    assert results.count(action_id) == 1


def test_postgres_runtime_role_grants_and_audit_immutability() -> None:
    if not (os.environ.get("HARNESS_PG_API_DSN") and os.environ.get("HARNESS_PG_WORKER_DSN")):
        pytest.skip("Set HARNESS_PG_API_DSN and HARNESS_PG_WORKER_DSN to verify distinct DB role grants")

    import psycopg

    # API role cannot alter audit_events or mark an action done
    with psycopg.connect(PG_API_DSN) as conn:
        with conn.cursor() as cur:
            with pytest.raises(psycopg.Error):
                cur.execute("DELETE FROM audit_events")
            conn.rollback()
            with pytest.raises(psycopg.Error):
                cur.execute("UPDATE actions SET status = 'done', receipt_id = 'forged'")
            conn.rollback()

    # Worker role cannot insert into actions or alter audit_events
    with psycopg.connect(PG_WORKER_DSN) as conn:
        with conn.cursor() as cur:
            with pytest.raises(psycopg.Error):
                cur.execute("DELETE FROM audit_events")
            conn.rollback()
            with pytest.raises(psycopg.Error):
                cur.execute(
                    "INSERT INTO actions (action_id, tenant, idempotency_key, run_id, action_type, "
                    "target_id, ticket_revision, encrypted_note, effect_fingerprint, actor_sub, "
                    "policy_version, status, expires_at) VALUES "
                    "('forged','t','i','r','helpdesk.internal_note.v1','1','1','e','f','a','p','pending',now())"
                )
            conn.rollback()
