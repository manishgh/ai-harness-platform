"""Durable transactional ledger with strict role separation and append-only auditing.

Supports both SQLite (WAL mode, ``busy_timeout=5000``, ``BEGIN IMMEDIATE`` write
serialization, immutability and state-machine triggers) and PostgreSQL (via
``psycopg`` with ``connect_timeout``, ``statement_timeout``, TLS verification,
and ``FOR UPDATE SKIP LOCKED`` worker claiming).

Invariants enforced:
- Failed audit writes roll back the enclosing transaction and prevent state transitions.
- Strict runtime role separation between ``api``, ``worker``, and ``migration``.
- Ambiguous ``unknown`` action outcomes never transition back to ``queued`` or ``sending``.
- Zero daily write budget permanently transitions ``queued`` actions to ``blocked``.
- Prompts, raw notes, ciphertexts, outputs, and credentials are never stored in ``audit_events``.
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hmac
from pathlib import Path
import sqlite3
import threading
from typing import Any, Literal
import uuid

from harness.config import ConfigError, DatabaseConfig, DatabaseRole
from harness.crypto import ApprovalSigner, build_approval_envelope_bytes
from harness.models import ActionStatus
from harness.strict_json import StrictJSONError, canonical_json, loads_strict_object

_FORBIDDEN_AUDIT_METADATA_KEYS: frozenset[str] = frozenset(
    {
        "authorization",
        "bearer",
        "ciphertext",
        "encrypted_note",
        "encryption_key",
        "jwt",
        "key",
        "note",
        "output",
        "password",
        "plaintext",
        "prompt",
        "secret",
        "token",
    }
)

_ACTION_COLUMNS_SQL: str = """
    action_id,
    tenant,
    idempotency_key,
    run_id,
    action_type,
    target_id,
    ticket_revision,
    encrypted_note,
    effect_fingerprint,
    actor_sub,
    reviewer_sub,
    policy_version,
    status,
    receipt_id,
    reason,
    claimed_by,
    claimed_at,
    reviewed_at,
    expires_at,
    created_at,
    updated_at,
    dispatch_expires_at,
    approval_key_id,
    approval_signature,
    reconcile_attempts,
    next_reconcile_at,
    manual_resolver_1,
    manual_resolver_2,
    manual_resolution_note
"""

_AUDIT_COLUMNS_SQL: str = """
    event_id,
    event_uuid,
    occurred_at,
    tenant,
    actor_role,
    event_type,
    run_id,
    action_id,
    subject,
    policy_version,
    effect_fingerprint,
    outcome,
    metadata_json
"""


class LedgerError(Exception):
    """Base exception for transactional ledger failures."""


class RoleViolationError(LedgerError):
    """Raised when a caller attempts an operation prohibited for its database role."""


class QuotaExceededError(LedgerError):
    """Raised when a tenant's daily inference or write budget is exhausted."""


class ConflictError(LedgerError):
    """Raised on idempotency mismatch, expired proposal, or invalid state transition."""


class SelfReviewError(ConflictError, PermissionError):
    """Raised when the proposing actor attempts to approve or reject their own action."""


class NotFoundError(LedgerError):
    """Raised when an action does not exist or belongs to a different tenant."""


class AuditWriteError(LedgerError):
    """Raised when an audit event cannot be written, aborting any state transition."""


def new_action_id() -> str:
    """Generate a cryptographically random URL-safe action identifier."""
    return f"act_{uuid.uuid4().hex}"


def format_utc_timestamp(dt: datetime) -> str:
    """Format a datetime as fixed-width microsecond UTC ISO-8601 (``YYYY-MM-DDTHH:MM:SS.ffffffZ``)."""
    utc_dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_utc_timestamp(value: datetime | str) -> datetime:
    """Parse an ISO-8601 string or datetime into a timezone-aware UTC ``datetime``."""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if not isinstance(value, str) or not value.strip():
        raise LedgerError("Invalid timestamp value in ledger record")
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def normalize_postgres_dsn(dsn: str) -> str:
    """Normalize SQLAlchemy-style ``postgresql+psycopg://`` prefixes for libpq / psycopg."""
    if dsn.startswith("postgresql+psycopg://"):
        return "postgresql://" + dsn[len("postgresql+psycopg://") :]
    return dsn


def _require_identifier(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise LedgerError(f"{name} must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise LedgerError(f"{name} must not contain control characters")
    return value


def _sanitize_audit_metadata(metadata: dict[str, Any] | None) -> str:
    if metadata is None:
        return "{}"
    if not isinstance(metadata, dict):
        raise AuditWriteError("Audit metadata must be a JSON-serializable dictionary")
    for key in metadata:
        if not isinstance(key, str):
            raise AuditWriteError("Audit metadata keys must be strings")
        if key.strip().lower() in _FORBIDDEN_AUDIT_METADATA_KEYS:
            raise AuditWriteError(f"Forbidden sensitive key {key!r} rejected from audit_events")
    try:
        return canonical_json(metadata)
    except StrictJSONError as exc:
        raise AuditWriteError("Audit metadata cannot be serialized as strict canonical JSON") from exc


@dataclass(frozen=True)
class ActionRecord:
    """Immutable snapshot of a governed action row in ``actions``."""

    action_id: str
    tenant: str
    idempotency_key: str
    run_id: str
    action_type: str
    target_id: str
    ticket_revision: str
    encrypted_note: str
    effect_fingerprint: str
    actor_sub: str
    reviewer_sub: str | None
    policy_version: str
    status: ActionStatus
    receipt_id: str | None
    reason: str | None
    claimed_by: str | None
    claimed_at: datetime | None
    reviewed_at: datetime | None
    expires_at: datetime
    created_at: datetime
    updated_at: datetime
    dispatch_expires_at: datetime | None = None
    approval_key_id: str | None = None
    approval_signature: str | None = None
    reconcile_attempts: int = 0
    next_reconcile_at: datetime | None = None
    manual_resolver_1: str | None = None
    manual_resolver_2: str | None = None
    manual_resolution_note: str | None = None

    @property
    def effective_dispatch_expires_at(self) -> datetime:
        return self.dispatch_expires_at or self.expires_at


@dataclass(frozen=True)
class RuntimeControls:
    """Global operational kill-switch / pause flags (intake and dispatch)."""

    intake_enabled: bool
    dispatch_enabled: bool
    reason: str | None
    updated_by: str
    updated_at: datetime


@dataclass(frozen=True)
class AuditEventRecord:
    """Immutable snapshot of an append-only row in ``audit_events``."""

    event_id: int
    event_uuid: str
    occurred_at: datetime
    tenant: str
    actor_role: str
    event_type: str
    run_id: str | None
    action_id: str | None
    subject: str | None
    policy_version: str | None
    effect_fingerprint: str | None
    outcome: str
    metadata: dict[str, Any]

    @property
    def metadata_json(self) -> str:
        return canonical_json(self.metadata)

    def as_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_uuid": self.event_uuid,
            "occurred_at": format_utc_timestamp(self.occurred_at),
            "tenant": self.tenant,
            "actor_role": self.actor_role,
            "event_type": self.event_type,
            "run_id": self.run_id,
            "action_id": self.action_id,
            "subject": self.subject,
            "policy_version": self.policy_version,
            "effect_fingerprint": self.effect_fingerprint,
            "outcome": self.outcome,
            "metadata": dict(self.metadata),
            "metadata_json": self.metadata_json,
        }

    def __getitem__(self, key: str) -> Any:
        return self.as_dict()[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self.as_dict().get(key, default)


@dataclass(frozen=True)
class QueueMetricsSnapshot:
    """Point-in-time action queue telemetry without tenant or payload data."""

    counts_by_status: dict[str, int]
    oldest_ready_age_seconds: float = 0.0
    oldest_unknown_age_seconds: float = 0.0

    @property
    def unknown_count(self) -> int:
        return self.counts_by_status.get(ActionStatus.UNKNOWN.value, 0)

    @property
    def manual_count(self) -> int:
        return self.counts_by_status.get(ActionStatus.MANUAL.value, 0)

    @property
    def queued_count(self) -> int:
        return self.counts_by_status.get(ActionStatus.QUEUED.value, 0)


def _row_to_action_record(row: tuple[Any, ...]) -> ActionRecord:
    return ActionRecord(
        action_id=str(row[0]),
        tenant=str(row[1]),
        idempotency_key=str(row[2]),
        run_id=str(row[3]),
        action_type=str(row[4]),
        target_id=str(row[5]),
        ticket_revision=str(row[6]),
        encrypted_note=str(row[7]),
        effect_fingerprint=str(row[8]),
        actor_sub=str(row[9]),
        reviewer_sub=str(row[10]) if row[10] is not None else None,
        policy_version=str(row[11]),
        status=ActionStatus(str(row[12])),
        receipt_id=str(row[13]) if row[13] is not None else None,
        reason=str(row[14]) if row[14] is not None else None,
        claimed_by=str(row[15]) if row[15] is not None else None,
        claimed_at=parse_utc_timestamp(row[16]) if row[16] is not None else None,
        reviewed_at=parse_utc_timestamp(row[17]) if row[17] is not None else None,
        expires_at=parse_utc_timestamp(row[18]),
        created_at=parse_utc_timestamp(row[19]),
        updated_at=parse_utc_timestamp(row[20]),
        dispatch_expires_at=parse_utc_timestamp(row[21]) if len(row) > 21 and row[21] is not None else None,
        approval_key_id=str(row[22]) if len(row) > 22 and row[22] is not None else None,
        approval_signature=str(row[23]) if len(row) > 23 and row[23] is not None else None,
        reconcile_attempts=int(row[24]) if len(row) > 24 and row[24] is not None else 0,
        next_reconcile_at=parse_utc_timestamp(row[25]) if len(row) > 25 and row[25] is not None else None,
        manual_resolver_1=str(row[26]) if len(row) > 26 and row[26] is not None else None,
        manual_resolver_2=str(row[27]) if len(row) > 27 and row[27] is not None else None,
        manual_resolution_note=str(row[28]) if len(row) > 28 and row[28] is not None else None,
    )


def _row_to_audit_record(row: tuple[Any, ...]) -> AuditEventRecord:
    raw_meta = row[12]
    if isinstance(raw_meta, dict):
        parsed_meta = dict(raw_meta)
    elif isinstance(raw_meta, (str, bytes)):
        parsed_meta = loads_strict_object(raw_meta, max_bytes=None)
    else:
        parsed_meta = {}
    return AuditEventRecord(
        event_id=int(row[0]),
        event_uuid=str(row[1]),
        occurred_at=parse_utc_timestamp(row[2]),
        tenant=str(row[3]),
        actor_role=str(row[4]),
        event_type=str(row[5]),
        run_id=str(row[6]) if row[6] is not None else None,
        action_id=str(row[7]) if row[7] is not None else None,
        subject=str(row[8]) if row[8] is not None else None,
        policy_version=str(row[9]) if row[9] is not None else None,
        effect_fingerprint=str(row[10]) if row[10] is not None else None,
        outcome=str(row[11]),
        metadata=parsed_meta,
    )


def _install_sqlite_role_temp_triggers(conn: sqlite3.Connection, role: DatabaseRole) -> None:
    """Install connection-scoped SQLite temp triggers enforcing DB-level role separation."""
    has_actions = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'actions'"
    ).fetchone()
    if has_actions is None:
        return

    if role == "api":
        conn.executescript(
            """
            CREATE TEMP TRIGGER IF NOT EXISTS trg_role_api_insert_guard
            BEFORE INSERT ON main.actions
            WHEN NEW.status IN ('sending', 'done', 'unknown', 'blocked', 'manual', 'resolved_not_applied')
              OR NEW.receipt_id IS NOT NULL
              OR NEW.claimed_by IS NOT NULL
              OR NEW.claimed_at IS NOT NULL
            BEGIN
                SELECT RAISE(ABORT, 'role_violation: api cannot write worker-owned action fields');
            END;

            CREATE TEMP TRIGGER IF NOT EXISTS trg_role_api_update_guard
            BEFORE UPDATE ON main.actions
            WHEN NEW.status IN ('sending', 'unknown', 'blocked')
              OR (NEW.status = 'done' AND OLD.status != 'manual')
              OR (NEW.receipt_id IS NOT OLD.receipt_id AND NOT (OLD.status = 'manual' AND NEW.status = 'done'))
              OR NEW.claimed_by IS NOT OLD.claimed_by
              OR NEW.claimed_at IS NOT OLD.claimed_at
            BEGIN
                SELECT RAISE(ABORT, 'role_violation: api cannot transition to worker-owned action states');
            END;
            """
        )
    elif role == "worker":
        conn.executescript(
            """
            CREATE TEMP TRIGGER IF NOT EXISTS trg_role_worker_no_insert
            BEFORE INSERT ON main.actions
            BEGIN
                SELECT RAISE(ABORT, 'role_violation: worker cannot insert into actions');
            END;

            CREATE TEMP TRIGGER IF NOT EXISTS trg_role_worker_update_guard
            BEFORE UPDATE ON main.actions
            WHEN NEW.status IN ('pending', 'queued', 'rejected', 'resolved_not_applied')
              OR NEW.reviewer_sub IS NOT OLD.reviewer_sub
              OR NEW.reviewed_at IS NOT OLD.reviewed_at
              OR NEW.approval_key_id IS NOT OLD.approval_key_id
              OR NEW.approval_signature IS NOT OLD.approval_signature
              OR NEW.dispatch_expires_at IS NOT OLD.dispatch_expires_at
              OR NEW.manual_resolver_1 IS NOT OLD.manual_resolver_1
              OR NEW.manual_resolver_2 IS NOT OLD.manual_resolver_2
            BEGIN
                SELECT RAISE(ABORT, 'role_violation: worker cannot set api-owned action states');
            END;
            """
        )
    elif role == "metrics":
        conn.executescript(
            """
            CREATE TEMP TRIGGER IF NOT EXISTS trg_role_metrics_no_insert
            BEFORE INSERT ON main.actions
            BEGIN
                SELECT RAISE(ABORT, 'role_violation: metrics role is strictly read-only');
            END;

            CREATE TEMP TRIGGER IF NOT EXISTS trg_role_metrics_no_update
            BEFORE UPDATE ON main.actions
            BEGIN
                SELECT RAISE(ABORT, 'role_violation: metrics role is strictly read-only');
            END;
            """
        )


class Ledger:
    """Transactional state and append-only audit ledger enforcing strict role separation."""

    def __init__(
        self,
        db_config: DatabaseConfig,
        clock: Callable[[], datetime] | None = None,
        *,
        fail_audit_writes: bool = False,
        pg_connect: Callable[..., Any] | None = None,
    ) -> None:
        if not isinstance(db_config, DatabaseConfig):
            raise ConfigError("Ledger requires a DatabaseConfig instance")
        self._db_config = db_config
        self._clock: Callable[[], datetime] = clock or (lambda: datetime.now(timezone.utc))
        self.fail_audit_writes: bool = bool(fail_audit_writes)
        self._pg_connect = pg_connect

        self._metrics_lock = threading.Lock()
        self._audit_write_failures: int = 0

        self._sqlite_is_memory = False
        self._sqlite_target = ""
        self._sqlite_uri = False
        self._memory_lock = threading.RLock()
        self._memory_conn: sqlite3.Connection | None = None
        self._pg_pool: Any | None = None
        self._pg_pool_lock = threading.Lock()

        if db_config.is_sqlite:
            target = db_config.dsn[len("sqlite:///") :]
            self._sqlite_target = target
            self._sqlite_uri = target.startswith("file:")
            self._sqlite_is_memory = target == ":memory:" or "mode=memory" in target
            if not self._sqlite_is_memory and not self._sqlite_uri:
                parent = Path(target).parent
                if str(parent) and not parent.exists():
                    parent.mkdir(parents=True, exist_ok=True)
            if self._sqlite_is_memory:
                self._memory_conn = self._create_raw_sqlite_connection()

    @property
    def role(self) -> DatabaseRole:
        return self._db_config.role

    @property
    def is_sqlite(self) -> bool:
        return self._db_config.is_sqlite

    @property
    def audit_write_failures(self) -> int:
        with self._metrics_lock:
            return self._audit_write_failures

    def _record_audit_failure(self) -> None:
        with self._metrics_lock:
            self._audit_write_failures += 1

    def _now(self) -> datetime:
        dt = self._clock()
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    def _require_role(self, expected: DatabaseRole) -> None:
        if self._db_config.role != expected:
            raise RoleViolationError(
                f"Operation requires database role {expected!r}, but Ledger is configured as {self._db_config.role!r}"
            )

    def _create_raw_sqlite_connection(self) -> sqlite3.Connection:
        timeout_sec = max(5.0, float(self._db_config.connect_timeout_seconds))
        conn = sqlite3.connect(
            self._sqlite_target,
            timeout=timeout_sec,
            isolation_level=None,
            check_same_thread=False,
            uri=self._sqlite_uri,
        )
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _postgres_session_options(self) -> str:
        return (
            f"-c statement_timeout={self._db_config.statement_timeout_ms} "
            f"-c lock_timeout={self._db_config.lock_timeout_ms} "
            f"-c idle_in_transaction_session_timeout={self._db_config.idle_in_transaction_session_timeout_ms}"
        )

    def _get_or_init_pg_pool(self) -> Any | None:
        if self._pg_connect is not None:
            return None
        if self._pg_pool is not None:
            return self._pg_pool
        with self._pg_pool_lock:
            if self._pg_pool is not None:
                return self._pg_pool
            try:
                from psycopg_pool import ConnectionPool
            except ImportError:
                return None

            pg_dsn = normalize_postgres_dsn(self._db_config.dsn)
            try:
                self._pg_pool = ConnectionPool(
                    conninfo=pg_dsn,
                    min_size=self._db_config.pool_min_size,
                    max_size=self._db_config.pool_max_size,
                    timeout=float(self._db_config.connect_timeout_seconds),
                    kwargs={
                        "connect_timeout": self._db_config.connect_timeout_seconds,
                        "options": self._postgres_session_options(),
                        "autocommit": False,
                    },
                    open=True,
                )
            except Exception as exc:
                raise LedgerError("Failed to initialize bounded PostgreSQL connection pool") from exc
            return self._pg_pool

    def _open_postgres_connection(self) -> Any:
        connect_fn = self._pg_connect
        if connect_fn is None:
            try:
                import psycopg
            except ImportError as exc:
                raise LedgerError(
                    "psycopg is required for PostgreSQL DSNs; install ai-harness-platform[postgres]"
                ) from exc
            connect_fn = psycopg.connect

        pg_dsn = normalize_postgres_dsn(self._db_config.dsn)
        try:
            return connect_fn(
                pg_dsn,
                connect_timeout=self._db_config.connect_timeout_seconds,
                options=self._postgres_session_options(),
                autocommit=False,
            )
        except Exception as exc:
            raise LedgerError("Failed to establish PostgreSQL connection") from exc

    def close(self) -> None:
        """Close any persistent in-memory SQLite connection or PostgreSQL pool."""
        with self._memory_lock:
            if self._memory_conn is not None:
                try:
                    self._memory_conn.close()
                finally:
                    self._memory_conn = None
        with self._pg_pool_lock:
            if self._pg_pool is not None:
                try:
                    self._pg_pool.close()
                finally:
                    self._pg_pool = None

    def __enter__(self) -> Ledger:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    @contextmanager
    def _transaction(self, *, write: bool, install_guards: bool = True) -> Iterator[Any]:
        """Execute an atomic DB transaction (`BEGIN IMMEDIATE` on SQLite for writes)."""
        if self.is_sqlite:
            if self._sqlite_is_memory:
                with self._memory_lock:
                    if self._memory_conn is None:
                        self._memory_conn = self._create_raw_sqlite_connection()
                    conn = self._memory_conn
                    if install_guards:
                        _install_sqlite_role_temp_triggers(conn, self.role)
                    cur = conn.cursor()
                    cur.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                    try:
                        yield cur
                        conn.execute("COMMIT")
                    except Exception:
                        try:
                            conn.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
                        raise
                    finally:
                        cur.close()
            else:
                conn = self._create_raw_sqlite_connection()
                try:
                    if install_guards:
                        _install_sqlite_role_temp_triggers(conn, self.role)
                    cur = conn.cursor()
                    cur.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                    try:
                        yield cur
                        conn.execute("COMMIT")
                    except Exception:
                        try:
                            conn.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
                        raise
                    finally:
                        cur.close()
                finally:
                    conn.close()
        else:
            pool = self._get_or_init_pg_pool()
            if pool is not None:
                with pool.connection() as conn:
                    cur = conn.cursor()
                    try:
                        yield cur
                        conn.commit()
                    except Exception:
                        try:
                            conn.rollback()
                        except Exception:
                            pass
                        raise
                    finally:
                        cur.close()
            else:
                conn = self._open_postgres_connection()
                try:
                    cur = conn.cursor()
                    try:
                        yield cur
                        conn.commit()
                    except Exception:
                        try:
                            conn.rollback()
                        except Exception:
                            pass
                        raise
                    finally:
                        cur.close()
                finally:
                    conn.close()

    def _sql(self, query_with_qmarks: str) -> str:
        """Translate ``?`` parameter placeholders to ``%s`` when running on PostgreSQL."""
        if self.is_sqlite:
            return query_with_qmarks
        return query_with_qmarks.replace("?", "%s")

    def _ts_param(self, dt: datetime) -> datetime | str:
        if self.is_sqlite:
            return format_utc_timestamp(dt)
        return dt

    def _insert_audit_event(
        self,
        cur: Any,
        *,
        occurred_at: datetime,
        tenant: str,
        event_type: str,
        outcome: str,
        run_id: str | None = None,
        action_id: str | None = None,
        subject: str | None = None,
        policy_version: str | None = None,
        effect_fingerprint: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Insert an append-only row into ``audit_events`` inside the caller's transaction."""
        try:
            if self.fail_audit_writes:
                raise AuditWriteError("Fault-injected audit_events write failure")

            _require_identifier(tenant, "audit.tenant")
            _require_identifier(event_type, "audit.event_type")
            _require_identifier(outcome, "audit.outcome")
            metadata_str = _sanitize_audit_metadata(metadata)
            event_uuid = str(uuid.uuid4())

            if self.is_sqlite:
                cur.execute(
                    """
                    INSERT INTO audit_events (
                        event_uuid,
                        occurred_at,
                        tenant,
                        actor_role,
                        event_type,
                        run_id,
                        action_id,
                        subject,
                        policy_version,
                        effect_fingerprint,
                        outcome,
                        metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event_uuid,
                        format_utc_timestamp(occurred_at),
                        tenant,
                        self.role,
                        event_type,
                        run_id,
                        action_id,
                        subject,
                        policy_version,
                        effect_fingerprint,
                        outcome,
                        metadata_str,
                    ),
                )
            else:
                cur.execute(
                    """
                    INSERT INTO audit_events (
                        event_uuid,
                        occurred_at,
                        tenant,
                        actor_role,
                        event_type,
                        run_id,
                        action_id,
                        subject,
                        policy_version,
                        effect_fingerprint,
                        outcome,
                        metadata_json
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                    """,
                    (
                        event_uuid,
                        occurred_at,
                        tenant,
                        self.role,
                        event_type,
                        run_id,
                        action_id,
                        subject,
                        policy_version,
                        effect_fingerprint,
                        outcome,
                        metadata_str,
                    ),
                )
        except AuditWriteError:
            self._record_audit_failure()
            raise
        except Exception as exc:
            self._record_audit_failure()
            raise AuditWriteError("Transactional audit_events write failed") from exc

    # -----------------------------------------------------------------------
    # Shared health & read-only audit verification
    # -----------------------------------------------------------------------

    def ping(self) -> bool:
        """Verify database reachability and ``v1`` schema migration presence."""
        if self.is_sqlite and not self._sqlite_is_memory and not self._sqlite_uri:
            if not Path(self._sqlite_target).exists():
                return False
        try:
            with self._transaction(write=False, install_guards=False) as cur:
                cur.execute(
                    self._sql("SELECT 1 FROM schema_migrations WHERE version = ? LIMIT 1"),
                    ("v1",),
                )
                row = cur.fetchone()
                return row is not None and int(row[0]) == 1
        except Exception:
            return False

    def list_audit_events(
        self,
        tenant: str | None = None,
        *,
        action_id: str | None = None,
        run_id: str | None = None,
        since_event_id: int | None = None,
        limit: int | None = None,
        committed_only: bool = False,
    ) -> list[AuditEventRecord]:
        """Read-only helper returning ordered audit events (never mutates ``audit_events``).

        When ``committed_only=True`` on PostgreSQL, excludes events whose ``commit_xid`` is
        at or above ``pg_snapshot_xmin(pg_current_snapshot())`` so out-of-order concurrent
        transactions can never cause a sequence ID to be skipped during WORM export.
        """
        clauses: list[str] = []
        params: list[Any] = []
        if tenant is not None:
            clauses.append("tenant = ?")
            params.append(_require_identifier(tenant, "tenant"))
        if action_id is not None:
            clauses.append("action_id = ?")
            params.append(_require_identifier(action_id, "action_id"))
        if run_id is not None:
            clauses.append("run_id = ?")
            params.append(_require_identifier(run_id, "run_id"))
        if since_event_id is not None:
            clauses.append("event_id > ?")
            params.append(int(since_event_id))
        if committed_only and not self.is_sqlite:
            clauses.append("commit_xid < pg_snapshot_xmin(pg_current_snapshot())")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        limit_sql = ""
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
                raise LedgerError("limit must be a positive integer")
            limit_sql = " LIMIT ?"
            params.append(limit)
        query = f"SELECT {_AUDIT_COLUMNS_SQL} FROM audit_events {where_sql} ORDER BY event_id ASC{limit_sql}"

        with self._transaction(write=False) as cur:
            cur.execute(self._sql(query), tuple(params))
            rows = cur.fetchall()
        return [_row_to_audit_record(r) for r in rows]

    def get_runtime_controls(self) -> RuntimeControls:
        """Read global operational pause switches (``intake_enabled``, ``dispatch_enabled``)."""
        now = self._now()
        try:
            with self._transaction(write=False) as cur:
                cur.execute(
                    "SELECT intake_enabled, dispatch_enabled, reason, updated_by, updated_at "
                    "FROM runtime_controls WHERE scope = 'global'"
                )
                row = cur.fetchone()
        except LedgerError:
            # Backward-compatibility if an unmigrated v1 SQLite database is queried
            return RuntimeControls(
                intake_enabled=True,
                dispatch_enabled=True,
                reason=None,
                updated_by="default",
                updated_at=now,
            )
        if row is None:
            return RuntimeControls(
                intake_enabled=True,
                dispatch_enabled=True,
                reason=None,
                updated_by="default",
                updated_at=now,
            )
        return RuntimeControls(
            intake_enabled=bool(row[0]),
            dispatch_enabled=bool(row[1]),
            reason=str(row[2]) if row[2] is not None else None,
            updated_by=str(row[3]),
            updated_at=parse_utc_timestamp(row[4]),
        )

    def set_runtime_controls(
        self,
        *,
        intake_enabled: bool | None = None,
        dispatch_enabled: bool | None = None,
        reason: str | None = None,
        updated_by: str = "operator",
    ) -> RuntimeControls:
        """Atomically update global pause controls and write an immutable audit record (migration role)."""
        self._require_role("migration")
        _require_identifier(updated_by, "updated_by")
        if intake_enabled is not None and not isinstance(intake_enabled, bool):
            raise LedgerError("intake_enabled must be a boolean")
        if dispatch_enabled is not None and not isinstance(dispatch_enabled, bool):
            raise LedgerError("dispatch_enabled must be a boolean")
        if reason is not None and (not isinstance(reason, str) or not reason.strip() or "\x00" in reason):
            raise LedgerError("reason must be a non-blank string without NUL bytes")

        now = self._now()
        lock_clause = "" if self.is_sqlite else " FOR UPDATE"
        with self._transaction(write=True) as cur:
            cur.execute(
                f"SELECT intake_enabled, dispatch_enabled, reason FROM runtime_controls WHERE scope = 'global'{lock_clause}"
            )
            row = cur.fetchone()
            cur_intake = bool(row[0]) if row is not None else True
            cur_dispatch = bool(row[1]) if row is not None else True
            new_intake = cur_intake if intake_enabled is None else intake_enabled
            new_dispatch = cur_dispatch if dispatch_enabled is None else dispatch_enabled

            intake_param: Any = (1 if new_intake else 0) if self.is_sqlite else new_intake
            dispatch_param: Any = (1 if new_dispatch else 0) if self.is_sqlite else new_dispatch

            if row is None:
                cur.execute(
                    self._sql(
                        "INSERT INTO runtime_controls (scope, intake_enabled, dispatch_enabled, reason, updated_by, updated_at) "
                        "VALUES ('global', ?, ?, ?, ?, ?)"
                    ),
                    (intake_param, dispatch_param, reason, updated_by, self._ts_param(now)),
                )
            else:
                cur.execute(
                    self._sql(
                        "UPDATE runtime_controls "
                        "SET intake_enabled = ?, dispatch_enabled = ?, reason = ?, updated_by = ?, updated_at = ? "
                        "WHERE scope = 'global'"
                    ),
                    (intake_param, dispatch_param, reason, updated_by, self._ts_param(now)),
                )

            self._insert_audit_event(
                cur,
                occurred_at=now,
                tenant="_platform",
                event_type="runtime_controls.updated",
                outcome="updated",
                subject=updated_by,
                metadata={
                    "dispatch_enabled": new_dispatch,
                    "intake_enabled": new_intake,
                    "reason": reason or "",
                },
            )
        return RuntimeControls(
            intake_enabled=new_intake,
            dispatch_enabled=new_dispatch,
            reason=reason,
            updated_by=updated_by,
            updated_at=now,
        )

    # -----------------------------------------------------------------------
    # API-Role Operations
    # -----------------------------------------------------------------------

    def reserve_inference_slot(
        self,
        tenant: str,
        daily_limit: int,
        run_id: str,
        subject: str,
        policy_version: str,
    ) -> int:
        """Atomically reserve one daily inference slot and append ``inference.reserved``."""
        self._require_role("api")
        _require_identifier(tenant, "tenant")
        _require_identifier(run_id, "run_id")
        _require_identifier(subject, "subject")
        _require_identifier(policy_version, "policy_version")
        if isinstance(daily_limit, bool) or not isinstance(daily_limit, int):
            raise LedgerError("daily_limit must be an integer")
        if daily_limit <= 0:
            raise QuotaExceededError("Daily inference budget is zero")

        now = self._now()
        quota_date = now.strftime("%Y-%m-%d")

        with self._transaction(write=True) as cur:
            cur.execute(
                self._sql(
                    """
                    INSERT INTO daily_reservations (tenant, quota_date, kind, used_count, updated_at)
                    VALUES (?, ?, 'inference', 1, ?)
                    ON CONFLICT (tenant, quota_date, kind) DO UPDATE
                        SET used_count = daily_reservations.used_count + 1,
                            updated_at = EXCLUDED.updated_at
                    WHERE daily_reservations.used_count < ?
                    RETURNING used_count
                    """
                ),
                (tenant, quota_date, self._ts_param(now), daily_limit),
            )
            row = cur.fetchone()
            if row is None:
                raise QuotaExceededError(
                    f"Daily inference quota ({daily_limit}) exhausted for tenant"
                )
            used_count = int(row[0])

            self._insert_audit_event(
                cur,
                occurred_at=now,
                tenant=tenant,
                event_type="inference.reserved",
                outcome="reserved",
                run_id=run_id,
                subject=subject,
                policy_version=policy_version,
                metadata={
                    "daily_limit": daily_limit,
                    "quota_date": quota_date,
                    "used_count": used_count,
                },
            )
            return used_count

    def record_inference_release(
        self,
        tenant: str,
        run_id: str,
        subject: str,
        policy_version: str,
        cached: bool,
        provider: str,
        model: str,
        region: str,
    ) -> None:
        """Append ``inference.released`` audit event without prompt or output text."""
        self._require_role("api")
        _require_identifier(tenant, "tenant")
        _require_identifier(run_id, "run_id")
        _require_identifier(subject, "subject")
        _require_identifier(policy_version, "policy_version")
        _require_identifier(provider, "provider")
        _require_identifier(model, "model")
        _require_identifier(region, "region")
        if not isinstance(cached, bool):
            raise LedgerError("cached must be a boolean")

        now = self._now()
        with self._transaction(write=True) as cur:
            self._insert_audit_event(
                cur,
                occurred_at=now,
                tenant=tenant,
                event_type="inference.released",
                outcome="released",
                run_id=run_id,
                subject=subject,
                policy_version=policy_version,
                metadata={
                    "cached": cached,
                    "model": model,
                    "provider": provider,
                    "region": region,
                },
            )

    def record_api_audit(
        self,
        tenant: str,
        event_type: str,
        outcome: str,
        run_id: str | None = None,
        action_id: str | None = None,
        subject: str | None = None,
        policy_version: str | None = None,
        effect_fingerprint: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Append an operational governance audit event under ``api`` role."""
        self._require_role("api")
        now = self._now()
        with self._transaction(write=True) as cur:
            self._insert_audit_event(
                cur,
                occurred_at=now,
                tenant=tenant,
                event_type=event_type,
                outcome=outcome,
                run_id=run_id,
                action_id=action_id,
                subject=subject,
                policy_version=policy_version,
                effect_fingerprint=effect_fingerprint,
                metadata=metadata,
            )

    def _expire_if_elapsed_in_tx(
        self,
        cur: Any,
        record: ActionRecord,
        now: datetime,
        *,
        expiry_reason: str,
    ) -> ActionRecord:
        """Transition an elapsed ``pending`` or ``queued`` action to ``expired`` in-transaction."""
        if record.status == ActionStatus.PENDING:
            deadline = record.expires_at
        elif record.status == ActionStatus.QUEUED:
            deadline = record.effective_dispatch_expires_at
        else:
            return record
        if now < deadline:
            return record

        reason_val = record.reason or expiry_reason
        cur.execute(
            self._sql(
                f"""
                UPDATE actions
                SET status = 'expired',
                    reason = ?,
                    updated_at = ?
                WHERE action_id = ?
                  AND tenant = ?
                  AND status IN ('pending', 'queued')
                RETURNING {_ACTION_COLUMNS_SQL}
                """
            ),
            (reason_val, self._ts_param(now), record.action_id, record.tenant),
        )
        updated_row = cur.fetchone()
        if updated_row is None:
            return record

        expired_rec = _row_to_action_record(updated_row)
        self._insert_audit_event(
            cur,
            occurred_at=now,
            tenant=expired_rec.tenant,
            event_type="action.expired",
            outcome="expired",
            run_id=expired_rec.run_id,
            action_id=expired_rec.action_id,
            policy_version=expired_rec.policy_version,
            effect_fingerprint=expired_rec.effect_fingerprint,
            metadata={"previous_status": record.status.value, "reason": reason_val},
        )
        return expired_rec

    def propose_action(
        self,
        tenant: str,
        idempotency_key: str,
        run_id: str,
        action_type: str,
        target_id: str,
        ticket_revision: str,
        encrypted_note: str,
        effect_fingerprint: str,
        actor_sub: str,
        policy_version: str,
        review_window_seconds: int = 900,
        action_id: str | None = None,
    ) -> tuple[ActionRecord, bool]:
        """Atomically persist a ``pending`` action proposal and ``action.proposed`` audit event.

        Returns ``(record, True)`` on new creation, ``(existing, False)`` on idempotent replay
        with identical ``effect_fingerprint``, or raises :class:`ConflictError` on mismatch.
        """
        self._require_role("api")
        _require_identifier(tenant, "tenant")
        _require_identifier(idempotency_key, "idempotency_key")
        _require_identifier(run_id, "run_id")
        _require_identifier(action_type, "action_type")
        _require_identifier(target_id, "target_id")
        _require_identifier(ticket_revision, "ticket_revision")
        _require_identifier(encrypted_note, "encrypted_note")
        _require_identifier(effect_fingerprint, "effect_fingerprint")
        _require_identifier(actor_sub, "actor_sub")
        _require_identifier(policy_version, "policy_version")
        if isinstance(review_window_seconds, bool) or not isinstance(review_window_seconds, int) or review_window_seconds < 1:
            raise LedgerError("review_window_seconds must be a positive integer")

        act_id = _require_identifier(action_id, "action_id") if action_id is not None else new_action_id()
        now = self._now()
        expires_at = now + timedelta(seconds=review_window_seconds)
        lock_clause = "" if self.is_sqlite else " FOR UPDATE"

        with self._transaction(write=True) as cur:
            cur.execute(
                self._sql(
                    f"SELECT {_ACTION_COLUMNS_SQL} FROM actions WHERE tenant = ? AND idempotency_key = ?{lock_clause}"
                ),
                (tenant, idempotency_key),
            )
            existing_row = cur.fetchone()
            if existing_row is not None:
                existing = _row_to_action_record(existing_row)
                if not hmac.compare_digest(existing.effect_fingerprint, effect_fingerprint):
                    raise ConflictError(
                        "Idempotency key already bound to a different action effect fingerprint"
                    )
                existing = self._expire_if_elapsed_in_tx(
                    cur,
                    existing,
                    now,
                    expiry_reason="review_window_expired",
                )
                return existing, False

            cur.execute(
                self._sql(
                    f"""
                    INSERT INTO actions (
                        action_id,
                        tenant,
                        idempotency_key,
                        run_id,
                        action_type,
                        target_id,
                        ticket_revision,
                        encrypted_note,
                        effect_fingerprint,
                        actor_sub,
                        reviewer_sub,
                        policy_version,
                        status,
                        receipt_id,
                        reason,
                        claimed_by,
                        claimed_at,
                        reviewed_at,
                        expires_at,
                        created_at,
                        updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, 'pending', NULL, NULL, NULL, NULL, NULL, ?, ?, ?)
                    ON CONFLICT (tenant, idempotency_key) DO NOTHING
                    RETURNING {_ACTION_COLUMNS_SQL}
                    """
                ),
                (
                    act_id,
                    tenant,
                    idempotency_key,
                    run_id,
                    action_type,
                    target_id,
                    ticket_revision,
                    encrypted_note,
                    effect_fingerprint,
                    actor_sub,
                    policy_version,
                    self._ts_param(expires_at),
                    self._ts_param(now),
                    self._ts_param(now),
                ),
            )
            inserted_row = cur.fetchone()
            if inserted_row is None:
                # Concurrent PostgreSQL insert won the unique constraint race
                cur.execute(
                    self._sql(
                        f"SELECT {_ACTION_COLUMNS_SQL} FROM actions WHERE tenant = ? AND idempotency_key = ?{lock_clause}"
                    ),
                    (tenant, idempotency_key),
                )
                raced_row = cur.fetchone()
                if raced_row is None:
                    raise ConflictError("Action proposal conflicted concurrently")
                raced = _row_to_action_record(raced_row)
                if not hmac.compare_digest(raced.effect_fingerprint, effect_fingerprint):
                    raise ConflictError(
                        "Idempotency key already bound to a different action effect fingerprint"
                    )
                return raced, False

            created_record = _row_to_action_record(inserted_row)
            self._insert_audit_event(
                cur,
                occurred_at=now,
                tenant=tenant,
                event_type="action.proposed",
                outcome="pending",
                run_id=run_id,
                action_id=created_record.action_id,
                subject=actor_sub,
                policy_version=policy_version,
                effect_fingerprint=effect_fingerprint,
                metadata={
                    "action_type": action_type,
                    "expires_at": format_utc_timestamp(expires_at),
                    "idempotency_key": idempotency_key,
                    "target_id": target_id,
                    "ticket_revision": ticket_revision,
                },
            )
            return created_record, True

    def get_action(self, tenant: str, action_id: str) -> ActionRecord:
        """Fetch an action strictly scoped to ``tenant``, expiring elapsed proposals atomically."""
        self._require_role("api")
        _require_identifier(tenant, "tenant")
        _require_identifier(action_id, "action_id")
        now = self._now()

        with self._transaction(write=False) as cur:
            cur.execute(
                self._sql(
                    f"SELECT {_ACTION_COLUMNS_SQL} FROM actions WHERE action_id = ? AND tenant = ?"
                ),
                (action_id, tenant),
            )
            row = cur.fetchone()
            if row is None:
                raise NotFoundError("Action not found")
            record = _row_to_action_record(row)

        if (record.status == ActionStatus.PENDING and now >= record.expires_at) or (
            record.status == ActionStatus.QUEUED and now >= record.effective_dispatch_expires_at
        ):
            lock_clause = "" if self.is_sqlite else " FOR UPDATE"
            with self._transaction(write=True) as cur:
                cur.execute(
                    self._sql(
                        f"SELECT {_ACTION_COLUMNS_SQL} FROM actions WHERE action_id = ? AND tenant = ?{lock_clause}"
                    ),
                    (action_id, tenant),
                )
                fresh_row = cur.fetchone()
                if fresh_row is None:
                    raise NotFoundError("Action not found")
                fresh = _row_to_action_record(fresh_row)
                return self._expire_if_elapsed_in_tx(
                    cur,
                    fresh,
                    now,
                    expiry_reason="action_window_expired",
                )

        return record

    def list_actions(
        self,
        tenant: str,
        *,
        status: ActionStatus | str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> tuple[list[ActionRecord], str | None]:
        """Tenant-scoped keyset-paginated listing of actions (newest first) for Reviewer Inbox."""
        self._require_role("api")
        _require_identifier(tenant, "tenant")
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 200):
            raise LedgerError("limit must be an integer between 1 and 200")

        clauses: list[str] = ["tenant = ?"]
        params: list[Any] = [tenant]

        if status is not None:
            status_val = status.value if isinstance(status, ActionStatus) else ActionStatus(str(status)).value
            clauses.append("status = ?")
            params.append(status_val)

        if cursor is not None:
            try:
                decoded = base64.urlsafe_b64decode(cursor.encode("ascii")).decode("utf-8")
                ts_str, act_id = decoded.split("|", 1)
                cursor_dt = parse_utc_timestamp(ts_str)
                _require_identifier(act_id, "cursor.action_id")
            except Exception as exc:
                raise LedgerError("Invalid pagination cursor") from exc
            ts_param = self._ts_param(cursor_dt)
            clauses.append("(created_at < ? OR (created_at = ? AND action_id < ?))")
            params.extend([ts_param, ts_param, act_id])

        params.append(limit + 1)
        query = (
            f"SELECT {_ACTION_COLUMNS_SQL} FROM actions "
            f"WHERE {' AND '.join(clauses)} "
            f"ORDER BY created_at DESC, action_id DESC LIMIT ?"
        )
        with self._transaction(write=False) as cur:
            cur.execute(self._sql(query), tuple(params))
            rows = [_row_to_action_record(r) for r in cur.fetchall()]

        next_cursor: str | None = None
        if len(rows) > limit:
            rows = rows[:limit]
            last = rows[-1]
            raw_cur = f"{format_utc_timestamp(last.created_at)}|{last.action_id}".encode("utf-8")
            next_cursor = base64.urlsafe_b64encode(raw_cur).decode("ascii")
        return rows, next_cursor

    def review_action(
        self,
        tenant: str,
        action_id: str,
        reviewer_sub: str,
        decision: Literal["approve", "reject"],
        effect_fingerprint: str,
        policy_version: str,
        reason: str | None = None,
        *,
        dispatch_window_seconds: int = 1800,
        approval_signer: ApprovalSigner | None = None,
    ) -> ActionRecord:
        """Atomically review a ``pending`` action under independent-reviewer, fingerprint, and signing checks."""
        self._require_role("api")
        _require_identifier(tenant, "tenant")
        _require_identifier(action_id, "action_id")
        _require_identifier(reviewer_sub, "reviewer_sub")
        _require_identifier(effect_fingerprint, "effect_fingerprint")
        _require_identifier(policy_version, "policy_version")
        if decision not in ("approve", "reject"):
            raise LedgerError("decision must be 'approve' or 'reject'")
        if isinstance(dispatch_window_seconds, bool) or not isinstance(dispatch_window_seconds, int) or dispatch_window_seconds < 1:
            raise LedgerError("dispatch_window_seconds must be a positive integer")
        if reason is not None and (not isinstance(reason, str) or not reason.strip() or "\x00" in reason):
            raise LedgerError("reason must be a non-blank string without NUL bytes when provided")

        now = self._now()
        lock_clause = "" if self.is_sqlite else " FOR UPDATE"
        expired_during_review = False

        with self._transaction(write=True) as cur:
            cur.execute(
                self._sql(
                    f"SELECT {_ACTION_COLUMNS_SQL} FROM actions WHERE action_id = ? AND tenant = ?{lock_clause}"
                ),
                (action_id, tenant),
            )
            row = cur.fetchone()
            if row is None:
                raise NotFoundError("Action not found")
            action = _row_to_action_record(row)

            if action.status == ActionStatus.PENDING and now >= action.expires_at:
                self._expire_if_elapsed_in_tx(
                    cur,
                    action,
                    now,
                    expiry_reason="review_window_expired",
                )
                expired_during_review = True
            else:
                if action.status != ActionStatus.PENDING:
                    raise ConflictError(
                        f"Action cannot be reviewed because status is '{action.status.value}'"
                    )
                if reviewer_sub == action.actor_sub:
                    raise SelfReviewError("Independent review required: proposing actor cannot review own action")
                if not hmac.compare_digest(effect_fingerprint, action.effect_fingerprint):
                    raise ConflictError("Effect fingerprint mismatch on action review")
                if policy_version != action.policy_version:
                    raise ConflictError("Policy version mismatch on action review")

                new_status = "queued" if decision == "approve" else "rejected"
                event_type = "action.approved" if decision == "approve" else "action.rejected"

                dispatch_expires_at: datetime | None = None
                approval_key_id: str | None = None
                approval_signature: str | None = None
                if decision == "approve":
                    dispatch_expires_at = now + timedelta(seconds=dispatch_window_seconds)
                    if approval_signer is not None:
                        envelope = build_approval_envelope_bytes(
                            key_id=approval_signer.key_id,
                            action_id=action.action_id,
                            tenant=tenant,
                            actor_sub=action.actor_sub,
                            reviewer_sub=reviewer_sub,
                            reviewed_at_iso=format_utc_timestamp(now),
                            decision=decision,
                            effect_fingerprint=effect_fingerprint,
                            policy_version=policy_version,
                            dispatch_expires_at_iso=format_utc_timestamp(dispatch_expires_at),
                        )
                        approval_key_id = approval_signer.key_id
                        approval_signature = approval_signer.sign_approval(envelope)

                cur.execute(
                    self._sql(
                        f"""
                        UPDATE actions
                        SET status = ?,
                            reviewer_sub = ?,
                            reviewed_at = ?,
                            dispatch_expires_at = ?,
                            approval_key_id = ?,
                            approval_signature = ?,
                            reason = ?,
                            updated_at = ?
                        WHERE action_id = ?
                          AND tenant = ?
                          AND status = 'pending'
                        RETURNING {_ACTION_COLUMNS_SQL}
                        """
                    ),
                    (
                        new_status,
                        reviewer_sub,
                        self._ts_param(now),
                        self._ts_param(dispatch_expires_at) if dispatch_expires_at is not None else None,
                        approval_key_id,
                        approval_signature,
                        reason,
                        self._ts_param(now),
                        action_id,
                        tenant,
                    ),
                )
                updated_row = cur.fetchone()
                if updated_row is None:
                    raise ConflictError("Action is no longer pending")
                updated = _row_to_action_record(updated_row)

                meta: dict[str, Any] = {
                    "actor_sub": action.actor_sub,
                    "approval_signed": approval_signature is not None,
                    "decision": decision,
                    "has_reason": reason is not None,
                }
                if dispatch_expires_at is not None:
                    meta["dispatch_expires_at"] = format_utc_timestamp(dispatch_expires_at)
                if approval_key_id is not None:
                    meta["approval_key_id"] = approval_key_id

                self._insert_audit_event(
                    cur,
                    occurred_at=now,
                    tenant=tenant,
                    event_type=event_type,
                    outcome=new_status,
                    run_id=action.run_id,
                    action_id=action_id,
                    subject=reviewer_sub,
                    policy_version=policy_version,
                    effect_fingerprint=effect_fingerprint,
                    metadata=meta,
                )

        if expired_during_review:
            raise ConflictError("Action proposal has expired")

        return updated

    def resolve_manual_action(
        self,
        *,
        tenant: str,
        action_id: str,
        operator_sub: str,
        outcome: Literal["confirmed_applied", "confirmed_not_applied"],
        effect_fingerprint: str,
        resolution_note: str,
        receipt_id: str | None = None,
    ) -> tuple[ActionRecord, bool]:
        """Dual-control audited resolution for an action in ``manual`` status.

        Returns ``(record, awaiting_second_operator)``. First distinct operator records
        ``manual_resolver_1``; second distinct operator finalizes to ``done`` (with verified
        ``receipt_id``) or ``resolved_not_applied`` (never back to ``queued``).
        """
        self._require_role("api")
        _require_identifier(tenant, "tenant")
        _require_identifier(action_id, "action_id")
        _require_identifier(operator_sub, "operator_sub")
        _require_identifier(effect_fingerprint, "effect_fingerprint")
        if outcome not in ("confirmed_applied", "confirmed_not_applied"):
            raise LedgerError("outcome must be 'confirmed_applied' or 'confirmed_not_applied'")
        if not isinstance(resolution_note, str) or not resolution_note.strip() or "\x00" in resolution_note:
            raise LedgerError("resolution_note must be a non-blank string without NUL bytes")
        if outcome == "confirmed_applied":
            _require_identifier(receipt_id, "receipt_id")
        elif receipt_id is not None:
            raise LedgerError("receipt_id must be omitted when outcome is 'confirmed_not_applied'")

        now = self._now()
        lock_clause = "" if self.is_sqlite else " FOR UPDATE"
        endorsement_tag = f"pending_dual_control:{outcome}:{receipt_id or ''}"

        with self._transaction(write=True) as cur:
            cur.execute(
                self._sql(
                    f"SELECT {_ACTION_COLUMNS_SQL} FROM actions WHERE action_id = ? AND tenant = ?{lock_clause}"
                ),
                (action_id, tenant),
            )
            row = cur.fetchone()
            if row is None:
                raise NotFoundError("Action not found")
            current = _row_to_action_record(row)
            if current.status != ActionStatus.MANUAL:
                raise ConflictError(
                    f"Manual resolution requires status 'manual' (got '{current.status.value}')"
                )
            if not hmac.compare_digest(effect_fingerprint, current.effect_fingerprint):
                raise ConflictError("Effect fingerprint mismatch on manual resolution")
            if operator_sub == current.actor_sub:
                raise SelfReviewError("Proposing actor cannot resolve their own manual case")

            if current.manual_resolver_1 is None:
                cur.execute(
                    self._sql(
                        f"""
                        UPDATE actions
                        SET manual_resolver_1 = ?,
                            manual_resolution_note = ?,
                            reason = ?,
                            updated_at = ?
                        WHERE action_id = ?
                          AND tenant = ?
                          AND status = 'manual'
                          AND manual_resolver_1 IS NULL
                        RETURNING {_ACTION_COLUMNS_SQL}
                        """
                    ),
                    (
                        operator_sub,
                        resolution_note,
                        endorsement_tag,
                        self._ts_param(now),
                        action_id,
                        tenant,
                    ),
                )
                updated_row = cur.fetchone()
                if updated_row is None:
                    raise ConflictError("Concurrent manual resolution update detected")
                updated = _row_to_action_record(updated_row)
                self._insert_audit_event(
                    cur,
                    occurred_at=now,
                    tenant=tenant,
                    event_type="action.manual_endorsed",
                    outcome="manual",
                    run_id=current.run_id,
                    action_id=action_id,
                    subject=operator_sub,
                    policy_version=current.policy_version,
                    effect_fingerprint=current.effect_fingerprint,
                    metadata={
                        "proposed_outcome": outcome,
                        "receipt_id": receipt_id or "",
                    },
                )
                return updated, True

            # Second operator finalization
            if operator_sub == current.manual_resolver_1:
                raise SelfReviewError(
                    "Dual-control required: second operator must be distinct from first resolver"
                )
            if current.reason != endorsement_tag:
                raise ConflictError(
                    "Second operator outcome or receipt_id does not match first operator endorsement"
                )

            final_status = "done" if outcome == "confirmed_applied" else "resolved_not_applied"
            final_reason = f"manual_resolved:{outcome}"
            cur.execute(
                self._sql(
                    f"""
                    UPDATE actions
                    SET status = ?,
                        receipt_id = ?,
                        manual_resolver_2 = ?,
                        manual_resolution_note = ?,
                        reason = ?,
                        updated_at = ?
                    WHERE action_id = ?
                      AND tenant = ?
                      AND status = 'manual'
                      AND manual_resolver_1 IS NOT NULL
                    RETURNING {_ACTION_COLUMNS_SQL}
                    """
                ),
                (
                    final_status,
                    receipt_id if outcome == "confirmed_applied" else None,
                    operator_sub,
                    resolution_note,
                    final_reason,
                    self._ts_param(now),
                    action_id,
                    tenant,
                ),
            )
            final_row = cur.fetchone()
            if final_row is None:
                raise ConflictError("Action is no longer awaiting dual-control resolution")
            final_rec = _row_to_action_record(final_row)
            self._insert_audit_event(
                cur,
                occurred_at=now,
                tenant=tenant,
                event_type=f"action.manual_{final_status}",
                outcome=final_status,
                run_id=current.run_id,
                action_id=action_id,
                subject=operator_sub,
                policy_version=current.policy_version,
                effect_fingerprint=current.effect_fingerprint,
                metadata={
                    "manual_resolver_1": current.manual_resolver_1,
                    "manual_resolver_2": operator_sub,
                    "receipt_id": receipt_id or "",
                },
            )
            return final_rec, False

    # -----------------------------------------------------------------------
    # Worker-Role Operations
    # -----------------------------------------------------------------------

    def sweep_stale_and_expired(
        self,
        stale_sending_seconds: int = 90,
        *,
        first_reconcile_delay_seconds: int = 10,
    ) -> dict[str, int]:
        """Sweep stale ``sending`` leases to ``unknown`` and elapsed proposals/queue items to ``expired``."""
        self._require_role("worker")
        if isinstance(stale_sending_seconds, bool) or not isinstance(stale_sending_seconds, int) or stale_sending_seconds < 1:
            raise LedgerError("stale_sending_seconds must be a positive integer")

        now = self._now()
        stale_cutoff = now - timedelta(seconds=stale_sending_seconds)
        next_reconcile_at = now + timedelta(seconds=max(1, int(first_reconcile_delay_seconds)))
        skip_locked = "" if self.is_sqlite else " FOR UPDATE SKIP LOCKED"

        stale_count = 0
        expired_count = 0

        with self._transaction(write=True) as cur:
            # 1. Stale sending claims -> unknown (NEVER back to queued)
            cur.execute(
                self._sql(
                    f"""
                    SELECT {_ACTION_COLUMNS_SQL}
                    FROM actions
                    WHERE status = 'sending'
                      AND claimed_at IS NOT NULL
                      AND claimed_at <= ?
                    ORDER BY claimed_at ASC, action_id ASC{skip_locked}
                    """
                ),
                (self._ts_param(stale_cutoff),),
            )
            stale_rows = [_row_to_action_record(r) for r in cur.fetchall()]
            for rec in stale_rows:
                cur.execute(
                    self._sql(
                        """
                        UPDATE actions
                        SET status = 'unknown',
                            reason = 'stale_sending_claim',
                            next_reconcile_at = ?,
                            updated_at = ?
                        WHERE action_id = ?
                          AND tenant = ?
                          AND status = 'sending'
                        """
                    ),
                    (self._ts_param(next_reconcile_at), self._ts_param(now), rec.action_id, rec.tenant),
                )
                if cur.rowcount == 1:
                    stale_count += 1
                    self._insert_audit_event(
                        cur,
                        occurred_at=now,
                        tenant=rec.tenant,
                        event_type="action.stale_marked_unknown",
                        outcome="unknown",
                        run_id=rec.run_id,
                        action_id=rec.action_id,
                        subject=rec.claimed_by,
                        policy_version=rec.policy_version,
                        effect_fingerprint=rec.effect_fingerprint,
                        metadata={
                            "previous_claimed_by": rec.claimed_by,
                            "reason": "stale_sending_claim",
                            "stale_sending_seconds": stale_sending_seconds,
                        },
                    )

            # 2. Elapsed pending (review clock) and queued (dispatch clock) actions -> expired
            cur.execute(
                self._sql(
                    f"""
                    SELECT {_ACTION_COLUMNS_SQL}
                    FROM actions
                    WHERE (status = 'pending' AND expires_at <= ?)
                       OR (status = 'queued' AND COALESCE(dispatch_expires_at, expires_at) <= ?)
                    ORDER BY expires_at ASC, action_id ASC{skip_locked}
                    """
                ),
                (self._ts_param(now), self._ts_param(now)),
            )
            expiring_rows = [_row_to_action_record(r) for r in cur.fetchall()]
            for rec in expiring_rows:
                reason_val = rec.reason or (
                    "review_window_expired" if rec.status == ActionStatus.PENDING else "dispatch_window_expired"
                )
                cur.execute(
                    self._sql(
                        """
                        UPDATE actions
                        SET status = 'expired',
                            reason = ?,
                            updated_at = ?
                        WHERE action_id = ?
                          AND tenant = ?
                          AND status IN ('pending', 'queued')
                        """
                    ),
                    (reason_val, self._ts_param(now), rec.action_id, rec.tenant),
                )
                if cur.rowcount == 1:
                    expired_count += 1
                    self._insert_audit_event(
                        cur,
                        occurred_at=now,
                        tenant=rec.tenant,
                        event_type="action.expired",
                        outcome="expired",
                        run_id=rec.run_id,
                        action_id=rec.action_id,
                        policy_version=rec.policy_version,
                        effect_fingerprint=rec.effect_fingerprint,
                        metadata={
                            "previous_status": rec.status.value,
                            "reason": reason_val,
                        },
                    )

        return {"stale_marked_unknown": stale_count, "expired": expired_count}

    def claim_next_action(self, worker_id: str, daily_write_limit: int) -> ActionRecord | None:
        """Claim the oldest eligible ``queued`` action in a short lock transaction.

        Respects global ``runtime_controls.dispatch_enabled`` (returning ``None`` without
        blocking queued work when dispatch is paused). If ``daily_write_limit == 0`` while
        dispatch is enabled, permanently transitions the next unexpired ``queued`` action
        to ``blocked`` (``reason="write_budget_zero"``) and returns ``None``.
        """
        self._require_role("worker")
        _require_identifier(worker_id, "worker_id")
        if isinstance(daily_write_limit, bool) or not isinstance(daily_write_limit, int) or daily_write_limit < 0:
            raise LedgerError("daily_write_limit must be a non-negative integer")

        now = self._now()
        quota_date = now.strftime("%Y-%m-%d")
        skip_locked_a = "" if self.is_sqlite else " FOR UPDATE OF a SKIP LOCKED"

        with self._transaction(write=True) as cur:
            # Safe runtime dispatch pause check — leaves queued work untouched until resumed or expired
            cur.execute("SELECT dispatch_enabled FROM runtime_controls WHERE scope = 'global'")
            ctrl_row = cur.fetchone()
            if ctrl_row is not None and not bool(ctrl_row[0]):
                return None

            if daily_write_limit == 0:
                cur.execute(
                    self._sql(
                        f"""
                        SELECT {_ACTION_COLUMNS_SQL}
                        FROM actions a
                        WHERE a.status = 'queued'
                          AND COALESCE(a.dispatch_expires_at, a.expires_at) > ?
                        ORDER BY a.created_at ASC, a.action_id ASC
                        LIMIT 1{skip_locked_a}
                        """
                    ),
                    (self._ts_param(now),),
                )
                row = cur.fetchone()
                if row is None:
                    return None
                candidate = _row_to_action_record(row)
                cur.execute(
                    self._sql(
                        """
                        UPDATE actions
                        SET status = 'blocked',
                            reason = 'write_budget_zero',
                            updated_at = ?
                        WHERE action_id = ?
                          AND tenant = ?
                          AND status = 'queued'
                        """
                    ),
                    (self._ts_param(now), candidate.action_id, candidate.tenant),
                )
                self._insert_audit_event(
                    cur,
                    occurred_at=now,
                    tenant=candidate.tenant,
                    event_type="action.blocked",
                    outcome="blocked",
                    run_id=candidate.run_id,
                    action_id=candidate.action_id,
                    subject=worker_id,
                    policy_version=candidate.policy_version,
                    effect_fingerprint=candidate.effect_fingerprint,
                    metadata={
                        "daily_write_limit": 0,
                        "reason": "write_budget_zero",
                        "worker_id": worker_id,
                    },
                )
                return None

            excluded_tenants: list[str] = []
            while True:
                exclude_sql = ""
                params: list[Any] = [self._ts_param(now), quota_date, daily_write_limit]
                if excluded_tenants:
                    placeholders = ", ".join("?" for _ in excluded_tenants)
                    exclude_sql = f" AND a.tenant NOT IN ({placeholders})"
                    params.extend(excluded_tenants)

                cur.execute(
                    self._sql(
                        f"""
                        SELECT {_ACTION_COLUMNS_SQL}
                        FROM actions a
                        WHERE a.status = 'queued'
                          AND COALESCE(a.dispatch_expires_at, a.expires_at) > ?
                          AND COALESCE(
                              (
                                  SELECT dr.used_count
                                  FROM daily_reservations dr
                                  WHERE dr.tenant = a.tenant
                                    AND dr.quota_date = ?
                                    AND dr.kind = 'write'
                              ),
                              0
                          ) < ?{exclude_sql}
                        ORDER BY a.created_at ASC, a.action_id ASC
                        LIMIT 1{skip_locked_a}
                        """
                    ),
                    tuple(params),
                )
                row = cur.fetchone()
                if row is None:
                    return None
                candidate = _row_to_action_record(row)

                cur.execute(
                    self._sql(
                        """
                        INSERT INTO daily_reservations (tenant, quota_date, kind, used_count, updated_at)
                        VALUES (?, ?, 'write', 1, ?)
                        ON CONFLICT (tenant, quota_date, kind) DO UPDATE
                            SET used_count = daily_reservations.used_count + 1,
                                updated_at = EXCLUDED.updated_at
                        WHERE daily_reservations.used_count < ?
                        RETURNING used_count
                        """
                    ),
                    (candidate.tenant, quota_date, self._ts_param(now), daily_write_limit),
                )
                res_row = cur.fetchone()
                if res_row is None:
                    # Another concurrent worker consumed the tenant's last slot
                    excluded_tenants.append(candidate.tenant)
                    continue

                used_count = int(res_row[0])
                cur.execute(
                    self._sql(
                        f"""
                        UPDATE actions
                        SET status = 'sending',
                            claimed_by = ?,
                            claimed_at = ?,
                            updated_at = ?
                        WHERE action_id = ?
                          AND tenant = ?
                          AND status = 'queued'
                        RETURNING {_ACTION_COLUMNS_SQL}
                        """
                    ),
                    (
                        worker_id,
                        self._ts_param(now),
                        self._ts_param(now),
                        candidate.action_id,
                        candidate.tenant,
                    ),
                )
                claimed_row = cur.fetchone()
                if claimed_row is None:
                    raise ConflictError("Failed to claim queued action")
                claimed = _row_to_action_record(claimed_row)

                self._insert_audit_event(
                    cur,
                    occurred_at=now,
                    tenant=claimed.tenant,
                    event_type="action.claimed",
                    outcome="sending",
                    run_id=claimed.run_id,
                    action_id=claimed.action_id,
                    subject=worker_id,
                    policy_version=claimed.policy_version,
                    effect_fingerprint=claimed.effect_fingerprint,
                    metadata={
                        "daily_write_limit": daily_write_limit,
                        "quota_date": quota_date,
                        "used_count": used_count,
                        "worker_id": worker_id,
                    },
                )
                return claimed

    def complete_sending_done(
        self,
        action_id: str,
        tenant: str,
        receipt_id: str,
        effect_fingerprint: str,
    ) -> ActionRecord:
        """Atomically transition ``sending -> done`` upon verified downstream receipt."""
        self._require_role("worker")
        _require_identifier(action_id, "action_id")
        _require_identifier(tenant, "tenant")
        _require_identifier(receipt_id, "receipt_id")
        _require_identifier(effect_fingerprint, "effect_fingerprint")

        now = self._now()
        lock_clause = "" if self.is_sqlite else " FOR UPDATE"

        with self._transaction(write=True) as cur:
            cur.execute(
                self._sql(
                    f"SELECT {_ACTION_COLUMNS_SQL} FROM actions WHERE action_id = ? AND tenant = ?{lock_clause}"
                ),
                (action_id, tenant),
            )
            row = cur.fetchone()
            if row is None:
                raise NotFoundError("Action not found")
            current = _row_to_action_record(row)
            if current.status != ActionStatus.SENDING:
                raise ConflictError(
                    f"Cannot mark action done from status '{current.status.value}'"
                )
            if not hmac.compare_digest(effect_fingerprint, current.effect_fingerprint):
                raise ConflictError("Effect fingerprint mismatch when completing action")

            cur.execute(
                self._sql(
                    f"""
                    UPDATE actions
                    SET status = 'done',
                        receipt_id = ?,
                        updated_at = ?
                    WHERE action_id = ?
                      AND tenant = ?
                      AND status = 'sending'
                    RETURNING {_ACTION_COLUMNS_SQL}
                    """
                ),
                (receipt_id, self._ts_param(now), action_id, tenant),
            )
            updated_row = cur.fetchone()
            if updated_row is None:
                raise ConflictError("Action is no longer in sending status")
            updated = _row_to_action_record(updated_row)

            self._insert_audit_event(
                cur,
                occurred_at=now,
                tenant=tenant,
                event_type="action.done",
                outcome="done",
                run_id=current.run_id,
                action_id=action_id,
                subject=current.claimed_by,
                policy_version=current.policy_version,
                effect_fingerprint=current.effect_fingerprint,
                metadata={
                    "claimed_by": current.claimed_by,
                    "receipt_id": receipt_id,
                },
            )
            return updated

    def complete_sending_blocked(
        self,
        action_id: str,
        tenant: str,
        reason: str,
    ) -> ActionRecord:
        """Atomically transition ``sending -> blocked`` upon explicit downstream denial."""
        self._require_role("worker")
        _require_identifier(action_id, "action_id")
        _require_identifier(tenant, "tenant")
        if not isinstance(reason, str) or not reason.strip() or "\x00" in reason:
            raise LedgerError("reason must be a non-blank string without NUL bytes")

        now = self._now()
        lock_clause = "" if self.is_sqlite else " FOR UPDATE"

        with self._transaction(write=True) as cur:
            cur.execute(
                self._sql(
                    f"SELECT {_ACTION_COLUMNS_SQL} FROM actions WHERE action_id = ? AND tenant = ?{lock_clause}"
                ),
                (action_id, tenant),
            )
            row = cur.fetchone()
            if row is None:
                raise NotFoundError("Action not found")
            current = _row_to_action_record(row)
            if current.status != ActionStatus.SENDING:
                raise ConflictError(
                    f"Cannot mark action blocked from status '{current.status.value}'"
                )

            cur.execute(
                self._sql(
                    f"""
                    UPDATE actions
                    SET status = 'blocked',
                        reason = ?,
                        updated_at = ?
                    WHERE action_id = ?
                      AND tenant = ?
                      AND status = 'sending'
                    RETURNING {_ACTION_COLUMNS_SQL}
                    """
                ),
                (reason, self._ts_param(now), action_id, tenant),
            )
            updated_row = cur.fetchone()
            if updated_row is None:
                raise ConflictError("Action is no longer in sending status")
            updated = _row_to_action_record(updated_row)

            self._insert_audit_event(
                cur,
                occurred_at=now,
                tenant=tenant,
                event_type="action.blocked",
                outcome="blocked",
                run_id=current.run_id,
                action_id=action_id,
                subject=current.claimed_by,
                policy_version=current.policy_version,
                effect_fingerprint=current.effect_fingerprint,
                metadata={
                    "claimed_by": current.claimed_by,
                    "reason": reason,
                },
            )
            return updated

    def complete_sending_unknown(
        self,
        action_id: str,
        tenant: str,
        reason: str,
        *,
        first_reconcile_delay_seconds: int = 10,
    ) -> ActionRecord:
        """Atomically transition ``sending -> unknown`` on ambiguous downstream outcome."""
        self._require_role("worker")
        _require_identifier(action_id, "action_id")
        _require_identifier(tenant, "tenant")
        if not isinstance(reason, str) or not reason.strip() or "\x00" in reason:
            raise LedgerError("reason must be a non-blank string without NUL bytes")

        now = self._now()
        next_reconcile_at = now + timedelta(seconds=max(1, int(first_reconcile_delay_seconds)))
        lock_clause = "" if self.is_sqlite else " FOR UPDATE"

        with self._transaction(write=True) as cur:
            cur.execute(
                self._sql(
                    f"SELECT {_ACTION_COLUMNS_SQL} FROM actions WHERE action_id = ? AND tenant = ?{lock_clause}"
                ),
                (action_id, tenant),
            )
            row = cur.fetchone()
            if row is None:
                raise NotFoundError("Action not found")
            current = _row_to_action_record(row)
            if current.status != ActionStatus.SENDING:
                raise ConflictError(
                    f"Cannot mark action unknown from status '{current.status.value}'"
                )

            cur.execute(
                self._sql(
                    f"""
                    UPDATE actions
                    SET status = 'unknown',
                        reason = ?,
                        next_reconcile_at = ?,
                        updated_at = ?
                    WHERE action_id = ?
                      AND tenant = ?
                      AND status = 'sending'
                    RETURNING {_ACTION_COLUMNS_SQL}
                    """
                ),
                (reason, self._ts_param(next_reconcile_at), self._ts_param(now), action_id, tenant),
            )
            updated_row = cur.fetchone()
            if updated_row is None:
                raise ConflictError("Action is no longer in sending status")
            updated = _row_to_action_record(updated_row)

            self._insert_audit_event(
                cur,
                occurred_at=now,
                tenant=tenant,
                event_type="action.unknown",
                outcome="unknown",
                run_id=current.run_id,
                action_id=action_id,
                subject=current.claimed_by,
                policy_version=current.policy_version,
                effect_fingerprint=current.effect_fingerprint,
                metadata={
                    "claimed_by": current.claimed_by,
                    "next_reconcile_at": format_utc_timestamp(next_reconcile_at),
                    "reason": reason,
                },
            )
            return updated

    def list_due_unknown_actions(self, *, limit: int = 10) -> list[ActionRecord]:
        """List ``unknown`` actions whose scheduled read-only reconciliation check is due."""
        self._require_role("worker")
        now = self._now()
        with self._transaction(write=False) as cur:
            cur.execute(
                self._sql(
                    f"""
                    SELECT {_ACTION_COLUMNS_SQL}
                    FROM actions
                    WHERE status = 'unknown'
                      AND (next_reconcile_at IS NULL OR next_reconcile_at <= ?)
                    ORDER BY COALESCE(next_reconcile_at, updated_at) ASC, action_id ASC
                    LIMIT ?
                    """
                ),
                (self._ts_param(now), max(1, int(limit))),
            )
            rows = cur.fetchall()
        return [_row_to_action_record(r) for r in rows]

    def record_reconcile_backoff_or_escalate(
        self,
        action_id: str,
        tenant: str,
        reason: str,
        *,
        backoff_schedule: tuple[int, ...] = (10, 30, 120, 300),
    ) -> ActionRecord:
        """Schedule the next read-only check or escalate ``unknown -> manual`` after final attempt."""
        self._require_role("worker")
        _require_identifier(action_id, "action_id")
        _require_identifier(tenant, "tenant")
        if not isinstance(reason, str) or not reason.strip() or "\x00" in reason:
            raise LedgerError("reason must be a non-blank string without NUL bytes")

        now = self._now()
        lock_clause = "" if self.is_sqlite else " FOR UPDATE"

        with self._transaction(write=True) as cur:
            cur.execute(
                self._sql(
                    f"SELECT {_ACTION_COLUMNS_SQL} FROM actions WHERE action_id = ? AND tenant = ?{lock_clause}"
                ),
                (action_id, tenant),
            )
            row = cur.fetchone()
            if row is None:
                raise NotFoundError("Action not found")
            current = _row_to_action_record(row)
            if current.status != ActionStatus.UNKNOWN:
                raise ConflictError(
                    f"Action status is '{current.status.value}'; expected 'unknown'"
                )

            next_attempt = current.reconcile_attempts + 1
            if next_attempt >= len(backoff_schedule):
                cur.execute(
                    self._sql(
                        f"""
                        UPDATE actions
                        SET status = 'manual',
                            reconcile_attempts = ?,
                            next_reconcile_at = NULL,
                            reason = ?,
                            updated_at = ?
                        WHERE action_id = ?
                          AND tenant = ?
                          AND status = 'unknown'
                        RETURNING {_ACTION_COLUMNS_SQL}
                        """
                    ),
                    (
                        next_attempt,
                        f"manual_escalation:{reason}",
                        self._ts_param(now),
                        action_id,
                        tenant,
                    ),
                )
                updated_row = cur.fetchone()
                if updated_row is None:
                    raise ConflictError("Action is no longer in unknown status")
                updated = _row_to_action_record(updated_row)
                self._insert_audit_event(
                    cur,
                    occurred_at=now,
                    tenant=tenant,
                    event_type="action.escalated_manual",
                    outcome="manual",
                    run_id=current.run_id,
                    action_id=action_id,
                    subject=current.claimed_by,
                    policy_version=current.policy_version,
                    effect_fingerprint=current.effect_fingerprint,
                    metadata={
                        "reconcile_attempts": next_attempt,
                        "reason": reason,
                    },
                )
                return updated

            next_delay = backoff_schedule[next_attempt]
            next_at = now + timedelta(seconds=next_delay)
            cur.execute(
                self._sql(
                    f"""
                    UPDATE actions
                    SET reconcile_attempts = ?,
                        next_reconcile_at = ?,
                        updated_at = ?
                    WHERE action_id = ?
                      AND tenant = ?
                      AND status = 'unknown'
                    RETURNING {_ACTION_COLUMNS_SQL}
                    """
                ),
                (
                    next_attempt,
                    self._ts_param(next_at),
                    self._ts_param(now),
                    action_id,
                    tenant,
                ),
            )
            updated_row = cur.fetchone()
            if updated_row is None:
                raise ConflictError("Action is no longer in unknown status")
            updated = _row_to_action_record(updated_row)
            self._insert_audit_event(
                cur,
                occurred_at=now,
                tenant=tenant,
                event_type="action.reconcile_scheduled",
                outcome="unknown",
                run_id=current.run_id,
                action_id=action_id,
                subject=current.claimed_by,
                policy_version=current.policy_version,
                effect_fingerprint=current.effect_fingerprint,
                metadata={
                    "next_delay_seconds": next_delay,
                    "reconcile_attempts": next_attempt,
                    "reason": reason,
                },
            )
            return updated

    def list_unknown_actions(self, action_id: str | None = None) -> list[ActionRecord]:
        """List actions currently in ``unknown`` status for read-only status reconciliation."""
        self._require_role("worker")
        params: list[Any] = []
        extra_clause = ""
        if action_id is not None:
            extra_clause = " AND action_id = ?"
            params.append(_require_identifier(action_id, "action_id"))

        with self._transaction(write=False) as cur:
            cur.execute(
                self._sql(
                    f"""
                    SELECT {_ACTION_COLUMNS_SQL}
                    FROM actions
                    WHERE status = 'unknown'{extra_clause}
                    ORDER BY updated_at ASC, action_id ASC
                    """
                ),
                tuple(params),
            )
            rows = cur.fetchall()
        return [_row_to_action_record(r) for r in rows]

    def reconcile_unknown_done(
        self,
        action_id: str,
        tenant: str,
        receipt_id: str,
        effect_fingerprint: str,
    ) -> ActionRecord:
        """Atomically transition ``unknown -> done`` upon verified read-only receipt match."""
        self._require_role("worker")
        _require_identifier(action_id, "action_id")
        _require_identifier(tenant, "tenant")
        _require_identifier(receipt_id, "receipt_id")
        _require_identifier(effect_fingerprint, "effect_fingerprint")

        now = self._now()
        lock_clause = "" if self.is_sqlite else " FOR UPDATE"

        with self._transaction(write=True) as cur:
            cur.execute(
                self._sql(
                    f"SELECT {_ACTION_COLUMNS_SQL} FROM actions WHERE action_id = ? AND tenant = ?{lock_clause}"
                ),
                (action_id, tenant),
            )
            row = cur.fetchone()
            if row is None:
                raise NotFoundError("Action not found")
            current = _row_to_action_record(row)
            if current.status != ActionStatus.UNKNOWN:
                raise ConflictError(
                    f"Cannot reconcile action from status '{current.status.value}'; expected 'unknown'"
                )
            if not hmac.compare_digest(effect_fingerprint, current.effect_fingerprint):
                raise ConflictError("Effect fingerprint mismatch during unknown-action reconciliation")

            cur.execute(
                self._sql(
                    f"""
                    UPDATE actions
                    SET status = 'done',
                        receipt_id = ?,
                        updated_at = ?
                    WHERE action_id = ?
                      AND tenant = ?
                      AND status = 'unknown'
                    RETURNING {_ACTION_COLUMNS_SQL}
                    """
                ),
                (receipt_id, self._ts_param(now), action_id, tenant),
            )
            updated_row = cur.fetchone()
            if updated_row is None:
                raise ConflictError("Action is no longer in unknown status")
            updated = _row_to_action_record(updated_row)

            self._insert_audit_event(
                cur,
                occurred_at=now,
                tenant=tenant,
                event_type="action.reconciled_done",
                outcome="done",
                run_id=current.run_id,
                action_id=action_id,
                subject=current.claimed_by,
                policy_version=current.policy_version,
                effect_fingerprint=current.effect_fingerprint,
                metadata={"receipt_id": receipt_id},
            )
            return updated

    def record_reconcile_unresolved(
        self,
        action_id: str,
        tenant: str,
        reason: str,
    ) -> None:
        """Keep an action in ``unknown`` status and record ``action.reconcile_unresolved``."""
        self._require_role("worker")
        _require_identifier(action_id, "action_id")
        _require_identifier(tenant, "tenant")
        if not isinstance(reason, str) or not reason.strip() or "\x00" in reason:
            raise LedgerError("reason must be a non-blank string without NUL bytes")

        now = self._now()
        lock_clause = "" if self.is_sqlite else " FOR UPDATE"

        with self._transaction(write=True) as cur:
            cur.execute(
                self._sql(
                    f"SELECT {_ACTION_COLUMNS_SQL} FROM actions WHERE action_id = ? AND tenant = ?{lock_clause}"
                ),
                (action_id, tenant),
            )
            row = cur.fetchone()
            if row is None:
                raise NotFoundError("Action not found")
            current = _row_to_action_record(row)
            if current.status != ActionStatus.UNKNOWN:
                raise ConflictError(
                    f"Action status is '{current.status.value}'; expected 'unknown'"
                )

            self._insert_audit_event(
                cur,
                occurred_at=now,
                tenant=tenant,
                event_type="action.reconcile_unresolved",
                outcome="unknown",
                run_id=current.run_id,
                action_id=action_id,
                subject=current.claimed_by,
                policy_version=current.policy_version,
                effect_fingerprint=current.effect_fingerprint,
                metadata={"reason": reason},
            )

    def get_metrics_snapshot(self, *, daily_write_limit: int | None = None) -> QueueMetricsSnapshot:
        """Return safe aggregate queue counts and dispatchable oldest ages for Prometheus export.

        Suppresses paused queues (``dispatch_enabled=False``) and quota-exhausted tenants
        so queue-age alerts and custom-metric HPAs never false-fire on intentional holds.
        """
        if self._db_config.role not in ("worker", "metrics"):
            raise RoleViolationError(
                f"get_metrics_snapshot requires role 'worker' or 'metrics' (got {self._db_config.role!r})"
            )
        now = self._now()
        quota_date = now.strftime("%Y-%m-%d")
        counts: dict[str, int] = {
            ActionStatus.PENDING.value: 0,
            ActionStatus.REJECTED.value: 0,
            ActionStatus.EXPIRED.value: 0,
            ActionStatus.QUEUED.value: 0,
            ActionStatus.SENDING.value: 0,
            ActionStatus.DONE.value: 0,
            ActionStatus.BLOCKED.value: 0,
            ActionStatus.UNKNOWN.value: 0,
            ActionStatus.MANUAL.value: 0,
            ActionStatus.RESOLVED_NOT_APPLIED.value: 0,
        }

        with self._transaction(write=False) as cur:
            cur.execute("SELECT status, COUNT(*) FROM actions GROUP BY status")
            for status_str, cnt in cur.fetchall():
                counts[str(status_str)] = int(cnt)

            cur.execute("SELECT dispatch_enabled FROM runtime_controls WHERE scope = 'global'")
            ctrl_row = cur.fetchone()
            dispatch_enabled = True if ctrl_row is None else bool(ctrl_row[0])

            min_ready_row = None
            if dispatch_enabled and (daily_write_limit is None or daily_write_limit > 0):
                if daily_write_limit is not None:
                    cur.execute(
                        self._sql(
                            """
                            SELECT MIN(a.created_at)
                            FROM actions a
                            WHERE a.status = 'queued'
                              AND COALESCE(a.dispatch_expires_at, a.expires_at) > ?
                              AND COALESCE(
                                  (
                                      SELECT dr.used_count
                                      FROM daily_reservations dr
                                      WHERE dr.tenant = a.tenant
                                        AND dr.quota_date = ?
                                        AND dr.kind = 'write'
                                  ),
                                  0
                              ) < ?
                            """
                        ),
                        (self._ts_param(now), quota_date, daily_write_limit),
                    )
                else:
                    cur.execute(
                        self._sql(
                            "SELECT MIN(created_at) FROM actions "
                            "WHERE status = 'queued' AND COALESCE(dispatch_expires_at, expires_at) > ?"
                        ),
                        (self._ts_param(now),),
                    )
                min_ready_row = cur.fetchone()

            cur.execute("SELECT MIN(updated_at) FROM actions WHERE status = 'unknown'")
            min_unknown_row = cur.fetchone()

        oldest_ready_age = 0.0
        if min_ready_row is not None and min_ready_row[0] is not None:
            oldest_created = parse_utc_timestamp(min_ready_row[0])
            oldest_ready_age = max(0.0, (now - oldest_created).total_seconds())

        oldest_unknown_age = 0.0
        if min_unknown_row is not None and min_unknown_row[0] is not None:
            oldest_unknown = parse_utc_timestamp(min_unknown_row[0])
            oldest_unknown_age = max(0.0, (now - oldest_unknown).total_seconds())

        return QueueMetricsSnapshot(
            counts_by_status=counts,
            oldest_ready_age_seconds=oldest_ready_age,
            oldest_unknown_age_seconds=oldest_unknown_age,
        )


__all__ = [
    "ActionRecord",
    "AuditEventRecord",
    "AuditWriteError",
    "ConflictError",
    "Ledger",
    "LedgerError",
    "NotFoundError",
    "QueueMetricsSnapshot",
    "QuotaExceededError",
    "RoleViolationError",
    "RuntimeControls",
    "SelfReviewError",
    "format_utc_timestamp",
    "new_action_id",
    "normalize_postgres_dsn",
    "parse_utc_timestamp",
]
