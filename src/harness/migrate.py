"""Idempotent database schema migration runner enforcing strict migration-role isolation.

Applies ``schema/v1.sql`` on PostgreSQL via ``psycopg`` and bootstraps the
equivalent relational schema, partial indexes, append-only ``audit_events``
triggers, and ``actions`` state-machine triggers on SQLite.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from typing import Any

from harness.config import ConfigError, DatabaseConfig
from harness.ledger import (
    LedgerError,
    RoleViolationError,
    format_utc_timestamp,
    normalize_postgres_dsn,
)

_SQLITE_SCHEMA_V1: str = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS actions (
    action_id TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    run_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    ticket_revision TEXT NOT NULL,
    encrypted_note TEXT NOT NULL,
    effect_fingerprint TEXT NOT NULL,
    actor_sub TEXT NOT NULL,
    reviewer_sub TEXT,
    policy_version TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN (
            'pending',
            'rejected',
            'expired',
            'queued',
            'sending',
            'done',
            'blocked',
            'unknown'
        )
    ),
    receipt_id TEXT,
    reason TEXT,
    claimed_by TEXT,
    claimed_at TEXT,
    reviewed_at TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (tenant, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_actions_queued
    ON actions (created_at, action_id)
    WHERE status = 'queued';

CREATE INDEX IF NOT EXISTS idx_actions_sending
    ON actions (claimed_at, action_id)
    WHERE status = 'sending';

CREATE INDEX IF NOT EXISTS idx_actions_unknown
    ON actions (updated_at, action_id)
    WHERE status = 'unknown';

CREATE INDEX IF NOT EXISTS idx_actions_pending_expires
    ON actions (expires_at, action_id)
    WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS idx_actions_tenant_created
    ON actions (tenant, created_at DESC);

CREATE TABLE IF NOT EXISTS daily_reservations (
    tenant TEXT NOT NULL,
    quota_date TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('inference', 'write')),
    used_count INTEGER NOT NULL DEFAULT 0 CHECK (used_count >= 0),
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant, quota_date, kind)
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_uuid TEXT NOT NULL UNIQUE,
    occurred_at TEXT NOT NULL,
    tenant TEXT NOT NULL,
    actor_role TEXT NOT NULL CHECK (actor_role IN ('api', 'worker', 'migration')),
    event_type TEXT NOT NULL,
    run_id TEXT,
    action_id TEXT,
    subject TEXT,
    policy_version TEXT,
    effect_fingerprint TEXT,
    outcome TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_occurred
    ON audit_events (tenant, occurred_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_events_action_id
    ON audit_events (action_id)
    WHERE action_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_audit_events_run_id
    ON audit_events (run_id)
    WHERE run_id IS NOT NULL;

DROP TRIGGER IF EXISTS trg_audit_events_no_update;
CREATE TRIGGER trg_audit_events_no_update
BEFORE UPDATE ON audit_events
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only; UPDATE operations are prohibited');
END;

DROP TRIGGER IF EXISTS trg_audit_events_no_delete;
CREATE TRIGGER trg_audit_events_no_delete
BEFORE DELETE ON audit_events
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only; DELETE operations are prohibited');
END;

DROP TRIGGER IF EXISTS trg_actions_no_delete;
CREATE TRIGGER trg_actions_no_delete
BEFORE DELETE ON actions
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'actions records cannot be deleted');
END;

DROP TRIGGER IF EXISTS trg_actions_terminal_immutable;
CREATE TRIGGER trg_actions_terminal_immutable
BEFORE UPDATE ON actions
FOR EACH ROW
WHEN OLD.status IN ('done', 'rejected', 'expired', 'blocked')
 AND NEW.status != OLD.status
BEGIN
    SELECT RAISE(ABORT, 'cannot transition action out of terminal status');
END;

DROP TRIGGER IF EXISTS trg_actions_unknown_guard;
CREATE TRIGGER trg_actions_unknown_guard
BEFORE UPDATE ON actions
FOR EACH ROW
WHEN OLD.status = 'unknown'
 AND NEW.status NOT IN ('unknown', 'done')
BEGIN
    SELECT RAISE(ABORT, 'action in unknown status may only transition to done');
END;

DROP TRIGGER IF EXISTS trg_actions_sending_guard;
CREATE TRIGGER trg_actions_sending_guard
BEFORE UPDATE ON actions
FOR EACH ROW
WHEN OLD.status = 'sending'
 AND NEW.status NOT IN ('sending', 'done', 'blocked', 'unknown')
BEGIN
    SELECT RAISE(ABORT, 'action in sending status cannot transition back to queued or pending');
END;

DROP TRIGGER IF EXISTS trg_actions_queued_guard;
CREATE TRIGGER trg_actions_queued_guard
BEFORE UPDATE ON actions
FOR EACH ROW
WHEN OLD.status = 'queued'
 AND NEW.status NOT IN ('queued', 'sending', 'blocked', 'expired')
BEGIN
    SELECT RAISE(ABORT, 'invalid state transition from queued status');
END;

DROP TRIGGER IF EXISTS trg_actions_pending_guard;
CREATE TRIGGER trg_actions_pending_guard
BEFORE UPDATE ON actions
FOR EACH ROW
WHEN OLD.status = 'pending'
 AND NEW.status NOT IN ('pending', 'queued', 'rejected', 'expired')
BEGIN
    SELECT RAISE(ABORT, 'invalid state transition from pending status');
END;

DROP TRIGGER IF EXISTS trg_actions_done_requires_receipt;
CREATE TRIGGER trg_actions_done_requires_receipt
BEFORE UPDATE ON actions
FOR EACH ROW
WHEN NEW.status = 'done'
 AND (NEW.receipt_id IS NULL OR trim(NEW.receipt_id) = '')
BEGIN
    SELECT RAISE(ABORT, 'done status requires a non-empty receipt_id');
END;

DROP TRIGGER IF EXISTS trg_actions_immutable_fields;
CREATE TRIGGER trg_actions_immutable_fields
BEFORE UPDATE ON actions
FOR EACH ROW
WHEN NEW.tenant != OLD.tenant
  OR NEW.idempotency_key != OLD.idempotency_key
  OR NEW.effect_fingerprint != OLD.effect_fingerprint
  OR NEW.encrypted_note != OLD.encrypted_note
  OR NEW.actor_sub != OLD.actor_sub
BEGIN
    SELECT RAISE(ABORT, 'immutable action proposal fields cannot be modified');
END;
"""


def default_schema_path() -> Path:
    """Resolve the repository/container ``schema/v1.sql`` path."""
    repo_candidate = Path(__file__).resolve().parents[2] / "schema" / "v1.sql"
    if repo_candidate.is_file():
        return repo_candidate
    container_candidate = Path("/app/schema/v1.sql")
    if container_candidate.is_file():
        return container_candidate
    return repo_candidate


def apply_migrations(
    db_config: DatabaseConfig,
    schema_path: Path | None = None,
    *,
    pg_connect: Callable[..., Any] | None = None,
) -> list[str]:
    """Apply Release 1 database migrations idempotently under ``migration`` role."""
    if not isinstance(db_config, DatabaseConfig):
        raise ConfigError("apply_migrations requires a DatabaseConfig instance")
    if db_config.role != "migration":
        raise RoleViolationError(
            f"Database migrations require db.role == 'migration' (got {db_config.role!r})"
        )

    if schema_path is not None:
        resolved_schema = Path(schema_path)
        if not resolved_schema.is_file():
            raise ConfigError(f"Migration schema file does not exist: {resolved_schema}")
    else:
        resolved_schema = default_schema_path()

    if db_config.is_sqlite:
        target = db_config.dsn[len("sqlite:///") :]
        is_uri = target.startswith("file:")
        is_memory = target == ":memory:" or "mode=memory" in target
        if not is_memory and not is_uri:
            parent = Path(target).parent
            if str(parent) and not parent.exists():
                parent.mkdir(parents=True, exist_ok=True)

        conn = sqlite3.connect(
            target,
            timeout=max(5.0, float(db_config.connect_timeout_seconds)),
            isolation_level=None,
            uri=is_uri,
        )
        try:
            conn.execute("PRAGMA busy_timeout = 5000")
            conn.execute("PRAGMA foreign_keys = ON")
            if not is_memory:
                conn.execute("PRAGMA journal_mode = WAL")
                conn.execute("PRAGMA synchronous = FULL")
            conn.executescript(_SQLITE_SCHEMA_V1)
            now_iso = format_utc_timestamp(datetime.now(timezone.utc))
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                ("v1", now_iso),
            )
        except sqlite3.Error as exc:
            raise LedgerError(f"Failed to apply SQLite schema migration v1: {exc}") from exc
        finally:
            conn.close()
        return ["v1"]

    if not resolved_schema.is_file():
        raise ConfigError(f"PostgreSQL schema file not found: {resolved_schema}")
    try:
        sql_script = resolved_schema.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"Unable to read PostgreSQL schema file {resolved_schema}: {exc}") from exc

    connect_fn = pg_connect
    if connect_fn is None:
        try:
            import psycopg
        except ImportError as exc:
            raise LedgerError(
                "psycopg is required for PostgreSQL migrations; install ai-harness-platform[postgres]"
            ) from exc
        connect_fn = psycopg.connect

    pg_dsn = normalize_postgres_dsn(db_config.dsn)
    try:
        conn = connect_fn(
            pg_dsn,
            connect_timeout=db_config.connect_timeout_seconds,
            options=f"-c statement_timeout={db_config.statement_timeout_ms}",
            autocommit=False,
        )
    except Exception as exc:
        raise LedgerError("Failed to connect to PostgreSQL for schema migration") from exc

    try:
        cur = conn.cursor()
        try:
            cur.execute(sql_script)
            conn.commit()
        except Exception as exc:
            try:
                conn.rollback()
            except Exception:
                pass
            raise LedgerError("Failed to execute PostgreSQL v1 migration script") from exc
        finally:
            cur.close()
    finally:
        conn.close()

    return ["v1"]


__all__ = [
    "apply_migrations",
    "default_schema_path",
]
