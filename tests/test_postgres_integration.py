"""PostgreSQL integration test suite (skipped cleanly when HARNESS_PG_DSN is unset).

Exercises the live PostgreSQL promotion gates (Release 1 + Release 2):
  - Applying schema/v1.sql + schema/v2.sql twice idempotently
  - Concurrent worker claims using FOR UPDATE SKIP LOCKED
  - Out-of-order concurrent audit_events WORM export safety via
    commit_xid < pg_snapshot_xmin(pg_current_snapshot())
  - Dedicated non-pooled PostgreSQL LISTEN/NOTIFY wakeup on approval
  - Least-privilege role enforcement across harness_api, harness_worker,
    and read-only harness_metrics (including runtime_controls & audit_events)

Set environment variables to execute against a live PostgreSQL instance:
  HARNESS_PG_DSN          (migration/owner DSN with sslmode=verify-full or verify-ca)
  HARNESS_PG_API_DSN      (optional runtime DSN for role harness_api)
  HARNESS_PG_WORKER_DSN   (optional runtime DSN for role harness_worker)
  HARNESS_PG_METRICS_DSN  (optional runtime DSN for role harness_metrics)
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import os
import select
import uuid

import pytest

from harness.audit_ops import LocalWormDirectorySink, export_audit_batch
from harness.config import DatabaseConfig
from harness.crypto import (
    Ed25519ApprovalSigner,
    NoteCipher,
    build_note_aad,
    compute_effect_fingerprint,
    generate_ed25519_keypair_b64,
    generate_encryption_key_b64,
)
from harness.ledger import Ledger
from harness.migrate import apply_migrations

PG_DSN = os.environ.get("HARNESS_PG_DSN", "").strip()
PG_API_DSN = os.environ.get("HARNESS_PG_API_DSN", "").strip() or PG_DSN
PG_WORKER_DSN = os.environ.get("HARNESS_PG_WORKER_DSN", "").strip() or PG_DSN
PG_METRICS_DSN = os.environ.get("HARNESS_PG_METRICS_DSN", "").strip()

pytestmark = pytest.mark.skipif(
    not PG_DSN,
    reason="PostgreSQL integration tests require HARNESS_PG_DSN to be configured",
)


def test_postgres_idempotent_migration_and_concurrent_skip_locked() -> None:
    mig_cfg = DatabaseConfig(dsn=PG_DSN, role="migration", require_tls=True, allow_sqlite=False)
    assert apply_migrations(mig_cfg) == ["v1", "v2"]
    assert apply_migrations(mig_cfg) == ["v1", "v2"]

    api_ledger = Ledger(DatabaseConfig(dsn=PG_API_DSN, role="api", require_tls=True, allow_sqlite=False))
    key_b64 = generate_encryption_key_b64()
    cipher = NoteCipher("pg-k1", key_b64)
    priv_b64, _ = generate_ed25519_keypair_b64()
    signer = Ed25519ApprovalSigner("pg-ed1", priv_b64)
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
        approved = api_ledger.review_action(
            tenant=tenant,
            action_id=rec.action_id,
            reviewer_sub="pg-reviewer",
            decision="approve",
            effect_fingerprint=fp,
            policy_version="pol-v1",
            approval_signer=signer,
        )
        assert approved.approval_key_id == "pg-ed1"
        assert approved.approval_signature is not None
        assert approved.dispatch_expires_at is not None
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


def test_postgres_worm_export_never_skips_out_of_order_commits(tmp_path) -> None:
    """Verify commit_xid < pg_snapshot_xmin(pg_current_snapshot()) prevents skipping slow Tx A."""
    import psycopg

    mig_cfg = DatabaseConfig(dsn=PG_DSN, role="migration", require_tls=True, allow_sqlite=False)
    apply_migrations(mig_cfg)

    tenant = f"worm-race-{uuid.uuid4().hex[:8]}"
    archive = LocalWormDirectorySink(tmp_path / "worm")

    # Baseline watermark before our concurrent transactions
    api_ledger = Ledger(DatabaseConfig(dsn=PG_API_DSN, role="api", require_tls=True, allow_sqlite=False))
    try:
        # Tx A allocates lower event_id first, stays uncommitted
        conn_a = psycopg.connect(PG_API_DSN, autocommit=False)
        conn_b = psycopg.connect(PG_API_DSN, autocommit=False)
        try:
            with conn_a.cursor() as cur_a:
                cur_a.execute(
                    "INSERT INTO audit_events "
                    "(event_uuid, tenant, actor_role, event_type, outcome, metadata_json) "
                    "VALUES (%s, %s, 'api', 'race.tx_a', 'ok', '{}') RETURNING event_id",
                    (f"evt-{uuid.uuid4().hex}", tenant),
                )
                id_a = int(cur_a.fetchone()[0])

            # Tx B allocates HIGHER event_id and COMMITS before Tx A
            with conn_b.cursor() as cur_b:
                cur_b.execute(
                    "INSERT INTO audit_events "
                    "(event_uuid, tenant, actor_role, event_type, outcome, metadata_json) "
                    "VALUES (%s, %s, 'api', 'race.tx_b', 'ok', '{}') RETURNING event_id",
                    (f"evt-{uuid.uuid4().hex}", tenant),
                )
                id_b = int(cur_b.fetchone()[0])
            conn_b.commit()
            assert id_b > id_a

            # Export while Tx A is still open MUST NOT advance past id_a by exporting id_b!
            visible_before = api_ledger.list_audit_events(
                tenant=tenant, since_event_id=0, limit=100, committed_only=True
            )
            assert [ev.event_id for ev in visible_before] == []

            # Commit Tx A; now BOTH id_a and id_b become safely visible in order
            conn_a.commit()
            visible_after = api_ledger.list_audit_events(
                tenant=tenant, since_event_id=0, limit=100, committed_only=True
            )
            assert [ev.event_id for ev in visible_after] == [id_a, id_b]

            manifest = export_audit_batch(api_ledger, archive, since_event_id=id_a - 1, limit=500)
            assert manifest is not None
            assert manifest.max_event_id >= id_b
        finally:
            conn_a.close()
            conn_b.close()
    finally:
        api_ledger.close()


def test_postgres_listen_notify_on_action_approval() -> None:
    """Verify PostgreSQL trigger trg_actions_notify_queued notifies LISTEN harness_actions_queued."""
    import psycopg

    mig_cfg = DatabaseConfig(dsn=PG_DSN, role="migration", require_tls=True, allow_sqlite=False)
    apply_migrations(mig_cfg)

    listener = psycopg.connect(PG_WORKER_DSN, autocommit=True)
    api_ledger = Ledger(DatabaseConfig(dsn=PG_API_DSN, role="api", require_tls=True, allow_sqlite=False))
    try:
        with listener.cursor() as cur:
            cur.execute("LISTEN harness_actions_queued")

        tenant = f"notify-{uuid.uuid4().hex[:8]}"
        idem = f"idem-{uuid.uuid4().hex}"
        action_id = f"act_{uuid.uuid4().hex}"
        cipher = NoteCipher("k1", generate_encryption_key_b64())
        fp = compute_effect_fingerprint(
            tenant=tenant,
            action_type="helpdesk.internal_note.v1",
            target_id="N-1",
            ticket_revision="rev-1",
            note="Notify test note",
            idempotency_key=idem,
        )
        enc = cipher.encrypt("Notify test note", build_note_aad(tenant, action_id=action_id, idempotency_key=idem))
        api_ledger.propose_action(
            tenant=tenant,
            idempotency_key=idem,
            run_id="run-notify",
            action_type="helpdesk.internal_note.v1",
            target_id="N-1",
            ticket_revision="rev-1",
            encrypted_note=enc,
            effect_fingerprint=fp,
            actor_sub="actor-n",
            policy_version="pol-v1",
            action_id=action_id,
        )
        api_ledger.review_action(
            tenant=tenant,
            action_id=action_id,
            reviewer_sub="reviewer-n",
            decision="approve",
            effect_fingerprint=fp,
            policy_version="pol-v1",
        )

        # Wait up to 3 seconds for notification
        ready, _, _ = select.select([listener.fileno()], [], [], 3.0)
        assert ready, "Expected PostgreSQL LISTEN notification on harness_actions_queued"
        payloads = [n.payload for n in listener.notifies(timeout=0.5)]
        assert action_id in payloads
    finally:
        listener.close()
        api_ledger.close()


def test_postgres_runtime_role_grants_and_audit_immutability() -> None:
    if not (os.environ.get("HARNESS_PG_API_DSN") and os.environ.get("HARNESS_PG_WORKER_DSN")):
        pytest.skip("Set HARNESS_PG_API_DSN and HARNESS_PG_WORKER_DSN to verify distinct DB role grants")

    import psycopg

    # API role cannot alter audit_events, mark an action done, or mutate runtime_controls
    with psycopg.connect(PG_API_DSN) as conn:
        with conn.cursor() as cur:
            with pytest.raises(psycopg.Error):
                cur.execute("DELETE FROM audit_events")
            conn.rollback()
            with pytest.raises(psycopg.Error):
                cur.execute("UPDATE actions SET status = 'done', receipt_id = 'forged'")
            conn.rollback()
            with pytest.raises(psycopg.Error):
                cur.execute("UPDATE runtime_controls SET intake_enabled = FALSE WHERE singleton_id = 1")
            conn.rollback()

    # Worker role cannot insert into actions, alter audit_events, or mutate runtime_controls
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
            with pytest.raises(psycopg.Error):
                cur.execute("UPDATE runtime_controls SET dispatch_enabled = FALSE WHERE singleton_id = 1")
            conn.rollback()

    # Migration role CAN toggle runtime_controls cleanly and restore defaults
    mig_ledger = Ledger(DatabaseConfig(dsn=PG_DSN, role="migration", require_tls=True, allow_sqlite=False))
    try:
        paused = mig_ledger.set_runtime_controls(dispatch_enabled=False, reason="ci-test", updated_by="ci")
        assert paused.dispatch_enabled is False
        resumed = mig_ledger.set_runtime_controls(dispatch_enabled=True, reason="ci-restore", updated_by="ci")
        assert resumed.dispatch_enabled is True
    finally:
        mig_ledger.close()

    # Read-only harness_metrics role can read metrics snapshot, CANNOT read audit_events or mutate actions
    if PG_METRICS_DSN:
        metrics_ledger = Ledger(
            DatabaseConfig(dsn=PG_METRICS_DSN, role="metrics", require_tls=True, allow_sqlite=False)
        )
        try:
            snap = metrics_ledger.get_metrics_snapshot(daily_write_limit=100)
            assert snap.queued_count >= 0
            assert snap.manual_count >= 0
        finally:
            metrics_ledger.close()

        with psycopg.connect(PG_METRICS_DSN) as conn:
            with conn.cursor() as cur:
                with pytest.raises(psycopg.Error):
                    cur.execute("SELECT event_id FROM audit_events LIMIT 1")
                conn.rollback()
                with pytest.raises(psycopg.Error):
                    cur.execute("UPDATE actions SET status = 'blocked'")
                conn.rollback()
