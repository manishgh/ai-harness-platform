"""Idempotent database schema migration runner enforcing strict migration-role isolation.

Applies ``schema/v1.sql`` and additive ``schema/v2.sql`` on PostgreSQL via ``psycopg``,
and bootstraps the equivalent relational schema, partial indexes, append-only
``audit_events`` triggers, ``runtime_controls`` table, and ``actions`` v2 state-machine
triggers on SQLite.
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

_SQLITE_SCHEMA_V1_V2: str = """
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
            'unknown',
            'manual',
            'resolved_not_applied'
        )
    ),
    receipt_id TEXT,
    reason TEXT,
    claimed_by TEXT,
    claimed_at TEXT,
    reviewed_at TEXT,
    expires_at TEXT NOT NULL,
    dispatch_expires_at TEXT,
    approval_key_id TEXT,
    approval_signature TEXT,
    reconcile_attempts INTEGER NOT NULL DEFAULT 0,
    next_reconcile_at TEXT,
    manual_resolver_1 TEXT,
    manual_resolver_2 TEXT,
    manual_resolution_note TEXT,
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

CREATE INDEX IF NOT EXISTS idx_actions_unknown_reconcile
    ON actions (next_reconcile_at, action_id)
    WHERE status = 'unknown';

CREATE INDEX IF NOT EXISTS idx_actions_manual
    ON actions (updated_at, action_id)
    WHERE status = 'manual';

CREATE INDEX IF NOT EXISTS idx_actions_pending_expires
    ON actions (expires_at, action_id)
    WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS idx_actions_tenant_created
    ON actions (tenant, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_actions_tenant_status_created
    ON actions (tenant, status, created_at DESC, action_id DESC);

CREATE TABLE IF NOT EXISTS daily_reservations (
    tenant TEXT NOT NULL,
    quota_date TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('inference', 'write')),
    used_count INTEGER NOT NULL DEFAULT 0 CHECK (used_count >= 0),
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant, quota_date, kind)
);

CREATE TABLE IF NOT EXISTS runtime_controls (
    scope TEXT PRIMARY KEY CHECK (scope = 'global'),
    intake_enabled INTEGER NOT NULL DEFAULT 1 CHECK (intake_enabled IN (0, 1)),
    dispatch_enabled INTEGER NOT NULL DEFAULT 1 CHECK (dispatch_enabled IN (0, 1)),
    reason TEXT,
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TEXT NOT NULL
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
WHEN OLD.status IN ('done', 'rejected', 'expired', 'blocked', 'resolved_not_applied')
 AND NEW.status != OLD.status
BEGIN
    SELECT RAISE(ABORT, 'cannot transition action out of terminal status');
END;

DROP TRIGGER IF EXISTS trg_actions_unknown_guard;
CREATE TRIGGER trg_actions_unknown_guard
BEFORE UPDATE ON actions
FOR EACH ROW
WHEN OLD.status = 'unknown'
 AND NEW.status NOT IN ('unknown', 'done', 'manual')
BEGIN
    SELECT RAISE(ABORT, 'action in unknown status may only transition to done or manual');
END;

DROP TRIGGER IF EXISTS trg_actions_manual_guard;
CREATE TRIGGER trg_actions_manual_guard
BEFORE UPDATE ON actions
FOR EACH ROW
WHEN OLD.status = 'manual'
 AND NEW.status NOT IN ('manual', 'done', 'resolved_not_applied')
BEGIN
    SELECT RAISE(ABORT, 'action in manual status may only transition to done or resolved_not_applied');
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
  OR (OLD.approval_signature IS NOT NULL AND NEW.approval_signature != OLD.approval_signature)
  OR (OLD.approval_key_id IS NOT NULL AND NEW.approval_key_id != OLD.approval_key_id)
  OR (OLD.dispatch_expires_at IS NOT NULL AND NEW.dispatch_expires_at != OLD.dispatch_expires_at)
  OR (OLD.manual_resolver_1 IS NOT NULL AND NEW.manual_resolver_1 != OLD.manual_resolver_1)
BEGIN
    SELECT RAISE(ABORT, 'immutable action proposal fields cannot be modified');
END;
"""


def default_schema_dir() -> Path:
    repo_candidate = Path(__file__).resolve().parents[2] / "schema"
    if repo_candidate.is_dir():
        return repo_candidate
    container_candidate = Path("/app/schema")
    if container_candidate.is_dir():
        return container_candidate
    return repo_candidate


def default_schema_path() -> Path:
    """Resolve the repository/container ``schema/v1.sql`` path."""
    return default_schema_dir() / "v1.sql"


def _resolve_pg_schema_files(schema_path: Path | None) -> list[tuple[str, Path]]:
    if schema_path is not None:
        resolved = Path(schema_path)
        if not resolved.is_file():
            raise ConfigError(f"Migration schema file does not exist: {resolved}")
        return [(resolved.stem, resolved)]

    schema_dir = default_schema_dir()
    files: list[tuple[str, Path]] = []
    for version in ("v1", "v2"):
        candidate = schema_dir / f"{version}.sql"
        if candidate.is_file():
            files.append((version, candidate))
    if not files:
        raise ConfigError(f"PostgreSQL schema files not found in {schema_dir}")
    return files


def _ensure_sqlite_v2_columns(conn: sqlite3.Connection) -> None:
    existing = {row[1] for row in conn.execute("PRAGMA table_info(actions)").fetchall()}
    additions = (
        ("dispatch_expires_at", "TEXT"),
        ("approval_key_id", "TEXT"),
        ("approval_signature", "TEXT"),
        ("reconcile_attempts", "INTEGER NOT NULL DEFAULT 0"),
        ("next_reconcile_at", "TEXT"),
        ("manual_resolver_1", "TEXT"),
        ("manual_resolver_2", "TEXT"),
        ("manual_resolution_note", "TEXT"),
    )
    for col_name, col_def in additions:
        if col_name not in existing:
            conn.execute(f"ALTER TABLE actions ADD COLUMN {col_name} {col_def}")


def apply_migrations(
    db_config: DatabaseConfig,
    schema_path: Path | None = None,
    *,
    pg_connect: Callable[..., Any] | None = None,
) -> list[str]:
    """Apply database migrations (v1 + additive v2) idempotently under ``migration`` role."""
    if not isinstance(db_config, DatabaseConfig):
        raise ConfigError("apply_migrations requires a DatabaseConfig instance")
    if db_config.role != "migration":
        raise RoleViolationError(
            f"Database migrations require db.role == 'migration' (got {db_config.role!r})"
        )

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
            conn.executescript(_SQLITE_SCHEMA_V1_V2)
            _ensure_sqlite_v2_columns(conn)
            now_iso = format_utc_timestamp(datetime.now(timezone.utc))
            conn.execute(
                "INSERT OR IGNORE INTO runtime_controls "
                "(scope, intake_enabled, dispatch_enabled, updated_by, updated_at) "
                "VALUES ('global', 1, 1, 'migration', ?)",
                (now_iso,),
            )
            for ver in ("v1", "v2"):
                conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (ver, now_iso),
                )
        except sqlite3.Error as exc:
            raise LedgerError(f"Failed to apply SQLite schema migrations: {exc}") from exc
        finally:
            conn.close()
        return ["v1", "v2"]

    schema_files = _resolve_pg_schema_files(schema_path)
    scripts: list[tuple[str, str]] = []
    for ver, path in schema_files:
        try:
            scripts.append((ver, path.read_text(encoding="utf-8")))
        except OSError as exc:
            raise ConfigError(f"Unable to read PostgreSQL schema file {path}: {exc}") from exc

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

    applied: list[str] = []
    try:
        cur = conn.cursor()
        try:
            for ver, sql_script in scripts:
                cur.execute(sql_script)
                applied.append(ver)
            conn.commit()
        except Exception as exc:
            try:
                conn.rollback()
            except Exception:
                pass
            raise LedgerError(f"Failed to execute PostgreSQL migration script: {exc}") from exc
        finally:
            cur.close()
    finally:
        conn.close()

    return applied


__all__ = [
    "apply_migrations",
    "default_schema_dir",
    "default_schema_path",
]
