"""Automated Database Loss / PITR Restore & Resurrected-Work Quarantine Drill.

Exercises the exact Release 1 Disaster Recovery playbook (Page 6 & docs/runbook.md):
  1. Propose, approve, and snapshot the ledger BEFORE dispatch completes (simulating
     a 5-minute RPO WAL/base-backup cutoff where an action appears 'queued').
  2. Dispatch the action live so the destination connector commits receipt rcpt_1.
  3. Simulate database loss: fence workers, restore the pre-commit PITR snapshot
     in isolation (resurrecting the already-committed action as 'queued'!).
  4. Quarantine all resurrected in-window 'queued'/'sending' rows to 'unknown'
     (with audit event 'dr.pitr_quarantined') before un-fencing workers.
  5. Run read-only reconciliation (`worker.reconcile_unknown()`) against the
     connector's authoritative `/v1/connector/status` endpoint.
  6. Prove the resurrected action resolves cleanly `unknown -> done` with the
     original receipt and ZERO duplicate downstream writes!
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
from typing import Any
import uuid

from fastapi.testclient import TestClient
import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from harness.adapters.connector_helpdesk import DurableReceiptStore, InMemoryHelpdeskBackend, create_connector_app
from harness.config import DatabaseConfig, WorkerConfig
from harness.crypto import NoteCipher, build_note_aad, compute_effect_fingerprint, generate_encryption_key_b64
from harness.ledger import Ledger, format_utc_timestamp
from harness.migrate import apply_migrations
from harness.models import ActionStatus
from harness.strict_json import canonical_json
from harness.transport import ConnectorClient
from harness.worker import ActionWorker


def quarantine_resurrected_work_sqlite(db_path: Path) -> int:
    """Quarantine all queued/sending rows after a PITR restore into 'unknown' before un-fencing."""
    now_iso = format_utc_timestamp(datetime.now(timezone.utc))
    conn = sqlite3.connect(str(db_path), timeout=5.0, isolation_level=None)
    quarantined = 0
    try:
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute(
            "SELECT action_id, tenant, status, effect_fingerprint FROM actions "
            "WHERE status IN ('queued', 'sending')"
        ).fetchall()
        # Temporarily relax queued->unknown guard during isolated DR quarantine (migration owner)
        conn.execute("DROP TRIGGER IF EXISTS trg_actions_queued_guard")
        try:
            for action_id, tenant, prev_status, fp in rows:
                conn.execute(
                    "UPDATE actions SET status = 'unknown', reason = 'pitr_quarantined', updated_at = ? "
                    "WHERE action_id = ?",
                    (now_iso, action_id),
                )
                conn.execute(
                    "INSERT INTO audit_events "
                    "(event_uuid, occurred_at, tenant, actor_role, event_type, action_id, effect_fingerprint, outcome, metadata_json) "
                    "VALUES (?, ?, ?, 'migration', 'dr.pitr_quarantined', ?, ?, 'quarantined', ?)",
                    (
                        str(uuid.uuid4()),
                        now_iso,
                        tenant,
                        action_id,
                        fp,
                        canonical_json({"previous_status": prev_status}),
                    ),
                )
                quarantined += 1
        finally:
            conn.execute(
                """
                CREATE TRIGGER trg_actions_queued_guard
                BEFORE UPDATE ON actions
                FOR EACH ROW
                WHEN OLD.status = 'queued'
                 AND NEW.status NOT IN ('queued', 'sending', 'blocked', 'expired')
                BEGIN
                    SELECT RAISE(ABORT, 'invalid state transition from queued status');
                END
                """
            )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()
    return quarantined


def _dispatch_connector(asgi_app: Any, req: httpx.Request) -> httpx.Response:
    tc = TestClient(asgi_app)
    r = tc.request(
        method=req.method,
        url=str(req.url.raw_path.decode("ascii")),
        content=req.content,
        headers=dict(req.headers),
    )
    return httpx.Response(status_code=r.status_code, content=r.content, headers=dict(r.headers))


def run_dr_pitr_drill() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="harness_dr_pitr_") as tmp:
        root = Path(tmp)
        primary_db = root / "primary.sqlite3"
        pitr_backup_db = root / "pitr_backup.sqlite3"
        restored_db = root / "restored.sqlite3"

        primary_dsn = f"sqlite:///{primary_db.as_posix()}"
        apply_migrations(DatabaseConfig(dsn=primary_dsn, role="migration", require_tls=False, allow_sqlite=True))

        enc_key = generate_encryption_key_b64()
        cipher = NoteCipher("dr-k1", enc_key)
        action_id = f"act_{uuid.uuid4().hex}"
        idem_key = "dr-ticket-777"
        tenant = "tenant-dr"
        note = "Post-incident verified internal note"
        fp = compute_effect_fingerprint(
            tenant=tenant,
            action_type="helpdesk.internal_note.v1",
            target_id="TICKET-777",
            ticket_revision="rev-4",
            note=note,
            idempotency_key=idem_key,
        )
        enc_note = cipher.encrypt(note, build_note_aad(tenant, action_id=action_id, idempotency_key=idem_key))

        # Step 1: Propose & approve -> queued
        api_ledger = Ledger(DatabaseConfig(dsn=primary_dsn, role="api", require_tls=False, allow_sqlite=True))
        api_ledger.propose_action(
            tenant=tenant,
            idempotency_key=idem_key,
            run_id="dr-run-1",
            action_type="helpdesk.internal_note.v1",
            target_id="TICKET-777",
            ticket_revision="rev-4",
            encrypted_note=enc_note,
            effect_fingerprint=fp,
            actor_sub="actor-dr",
            policy_version="ref-pol-v1",
            action_id=action_id,
        )
        api_ledger.review_action(
            tenant=tenant,
            action_id=action_id,
            reviewer_sub="reviewer-dr",
            decision="approve",
            effect_fingerprint=fp,
            policy_version="ref-pol-v1",
        )
        api_ledger.close()

        # Take PITR snapshot while action is still 'queued' (simulating 5-min RPO loss of commit!)
        shutil.copy2(primary_db, pitr_backup_db)

        # Step 2: Live worker dispatches action -> destination commits note once
        helpdesk = InMemoryHelpdeskBackend()
        receipt_store = DurableReceiptStore(root / "connector_receipts.sqlite3")
        connector_app = create_connector_app(
            backend=helpdesk,
            receipt_store=receipt_store,
        )
        connector_transport = httpx.MockTransport(lambda req: _dispatch_connector(connector_app, req))

        w_cfg = WorkerConfig(
            worker_id="dr-worker-primary",
            db=DatabaseConfig(dsn=primary_dsn, role="worker", require_tls=False, allow_sqlite=True),
            connector_base_url="https://connector.dr.internal",
            encryption_key_id="dr-k1",
            encryption_key_b64=enc_key,
            daily_write_limit=100,
        )
        w_ledger = Ledger(w_cfg.db)
        w_conn = ConnectorClient.from_config(w_cfg, transport=connector_transport)
        worker = ActionWorker(w_cfg, w_ledger, w_conn)
        assert worker.process_once() == "done"
        w_conn.close()
        w_ledger.close()
        assert len(helpdesk.posted_notes) == 1
        original_receipt = helpdesk.posted_notes[0]["receipt_id"]

        # Step 3: Simulate DB loss & isolated PITR restore (resurrects action as 'queued')
        shutil.copy2(pitr_backup_db, restored_db)
        restored_dsn = f"sqlite:///{restored_db.as_posix()}"

        # Step 4: Quarantine resurrected queued/sending rows to 'unknown' before un-fencing workers
        quarantined_count = quarantine_resurrected_work_sqlite(restored_db)
        assert quarantined_count == 1

        # Step 5: Reconcile read-only against connector status endpoint under worker identity
        r_cfg = WorkerConfig(
            worker_id="dr-worker-recovery",
            db=DatabaseConfig(dsn=restored_dsn, role="worker", require_tls=False, allow_sqlite=True),
            connector_base_url="https://connector.dr.internal",
            encryption_key_id="dr-k1",
            encryption_key_b64=enc_key,
            daily_write_limit=100,
        )
        r_ledger = Ledger(r_cfg.db)
        r_conn = ConnectorClient.from_config(r_cfg, transport=connector_transport)
        r_worker = ActionWorker(r_cfg, r_ledger, r_conn)

        # Even if worker polls before reconciliation, quarantined unknown action is NOT resent
        assert r_worker.process_once() is None
        assert len(helpdesk.posted_notes) == 1

        reconcile_summary = r_worker.reconcile_unknown()
        r_conn.close()
        r_ledger.close()

        # Verify restored ledger state and zero duplicate downstream writes
        verify_ledger = Ledger(
            DatabaseConfig(dsn=restored_dsn, role="api", require_tls=False, allow_sqlite=True)
        )
        final_rec = verify_ledger.get_action(tenant, action_id)
        verify_ledger.close()
        receipt_store.close()

        passed = (
            final_rec.status == ActionStatus.DONE
            and final_rec.receipt_id == original_receipt
            and len(helpdesk.posted_notes) == 1
            and r_worker.metrics.reconciliations_by_outcome["done"] == 1
        )
        return {
            "action_id": action_id,
            "quarantined_rows": quarantined_count,
            "reconcile_summary": reconcile_summary,
            "final_status": final_rec.status.value,
            "receipt_id": final_rec.receipt_id,
            "destination_writes_total": len(helpdesk.posted_notes),
            "duplicate_writes": len(helpdesk.posted_notes) - 1,
            "drill_passed": passed,
        }


def main() -> int:
    report = run_dr_pitr_drill()
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["drill_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
