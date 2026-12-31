"""Audit WORM exporter, hash-chain verification, tenant retention crypto-shredding,
and zero-downtime encryption key rotation for AI Harness Platform (Release 1).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Protocol
import uuid

from harness.config import ConfigError, DatabaseConfig
from harness.crypto import NoteCipher, build_note_aad
from harness.ledger import Ledger, LedgerError, RoleViolationError, format_utc_timestamp, normalize_postgres_dsn
from harness.strict_json import canonical_json

_FORBIDDEN_AUDIT_KEYS: frozenset[str] = frozenset(
    {"prompt", "note", "internal_note", "output", "encrypted_note", "token", "authorization", "api_key", "password"}
)


def _scrub_metadata(value: Any) -> Any:
    """Recursively remove forbidden sensitive keys from exported audit metadata."""
    if isinstance(value, dict):
        return {
            str(k): _scrub_metadata(v)
            for k, v in value.items()
            if str(k).lower() not in _FORBIDDEN_AUDIT_KEYS
        }
    if isinstance(value, list):
        return [_scrub_metadata(item) for item in value]
    return value


@dataclass(frozen=True)
class AuditBatchManifest:
    """Tamper-evident manifest linking exported audit NDJSON batches in a SHA-256 chain."""

    batch_id: str
    min_event_id: int
    max_event_id: int
    record_count: int
    exported_at: str
    ndjson_filename: str
    ndjson_sha256: str
    prev_manifest_sha256: str | None
    manifest_sha256: str


class AuditWormSink(Protocol):
    """Write-Once-Read-Many sink contract for exported audit batches."""

    def write_immutable_batch(
        self,
        *,
        batch_id: str,
        ndjson_bytes: bytes,
        manifest: AuditBatchManifest,
    ) -> None: ...


class LocalWormDirectorySink:
    """Append-only local directory WORM sink using O_CREAT | O_EXCL to forbid overwrites."""

    def __init__(self, base_dir: Path | str) -> None:
        self._base_dir = Path(base_dir).resolve()
        self._base_dir.mkdir(parents=True, exist_ok=True)

    @property
    def base_dir(self) -> Path:
        return self._base_dir

    def _safe_child(self, filename: str) -> Path:
        if "/" in filename or "\\" in filename or filename in ("", ".", ".."):
            raise ValueError(f"Unsafe WORM filename rejected: {filename!r}")
        resolved = (self._base_dir / filename).resolve()
        if resolved.parent != self._base_dir:
            raise ValueError(f"WORM filename escapes archive root: {filename!r}")
        return resolved

    def _write_exclusive(self, path: Path, data: bytes) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        fd = os.open(str(path), flags, 0o444)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()

    def write_immutable_batch(
        self,
        *,
        batch_id: str,
        ndjson_bytes: bytes,
        manifest: AuditBatchManifest,
    ) -> None:
        ndjson_path = self._safe_child(manifest.ndjson_filename)
        manifest_path = self._safe_child(f"{batch_id}.manifest.json")
        self._write_exclusive(ndjson_path, ndjson_bytes)
        manifest_bytes = (canonical_json(asdict(manifest)) + "\n").encode("utf-8")
        self._write_exclusive(manifest_path, manifest_bytes)


class S3ObjectLockSink:
    """S3 Object Lock (COMPLIANCE mode) WORM sink adapter using optional boto3."""

    def __init__(
        self,
        *,
        bucket: str,
        prefix: str = "audit-worm/",
        retention_days: int = 2555,
        s3_client: Any | None = None,
    ) -> None:
        if not bucket.strip():
            raise ConfigError("S3ObjectLockSink requires a non-empty bucket")
        self._bucket = bucket
        self._prefix = prefix.strip("/") + "/" if prefix.strip("/") else ""
        self._retention_days = max(1, int(retention_days))
        self._client = s3_client

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            import boto3  # type: ignore[import-not-found]
        except ImportError as exc:
            raise ConfigError("boto3 is required for S3ObjectLockSink") from exc
        self._client = boto3.client("s3")
        return self._client

    def write_immutable_batch(
        self,
        *,
        batch_id: str,
        ndjson_bytes: bytes,
        manifest: AuditBatchManifest,
    ) -> None:
        client = self._get_client()
        retain_until = datetime.now(timezone.utc) + timedelta(days=self._retention_days)
        manifest_bytes = (canonical_json(asdict(manifest)) + "\n").encode("utf-8")
        for key_suffix, body, ctype in (
            (manifest.ndjson_filename, ndjson_bytes, "application/x-ndjson"),
            (f"{batch_id}.manifest.json", manifest_bytes, "application/json"),
        ):
            client.put_object(
                Bucket=self._bucket,
                Key=f"{self._prefix}{key_suffix}",
                Body=body,
                ContentType=ctype,
                IfNoneMatch="*",
                ChecksumAlgorithm="SHA256",
                ObjectLockMode="COMPLIANCE",
                ObjectLockRetainUntilDate=retain_until,
            )


def _compute_manifest_sha256(body_without_hash: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(body_without_hash).encode("utf-8")).hexdigest()


def export_audit_batch(
    ledger: Ledger,
    sink: AuditWormSink,
    *,
    since_event_id: int = 0,
    limit: int = 10_000,
    prev_manifest_sha256: str | None = None,
    exported_at: datetime | None = None,
) -> AuditBatchManifest | None:
    """Export append-only audit_events > since_event_id into an immutable hash-chained batch."""
    batch = ledger.list_audit_events(
        since_event_id=int(since_event_id),
        limit=max(1, int(limit)),
        committed_only=True,
    )
    if not batch:
        return None

    lines: list[str] = []
    for ev in batch:
        row = {
            "event_id": ev.event_id,
            "event_uuid": ev.event_uuid,
            "occurred_at": format_utc_timestamp(ev.occurred_at),
            "tenant": ev.tenant,
            "actor_role": ev.actor_role,
            "event_type": ev.event_type,
            "run_id": ev.run_id,
            "action_id": ev.action_id,
            "subject": ev.subject,
            "policy_version": ev.policy_version,
            "effect_fingerprint": ev.effect_fingerprint,
            "outcome": ev.outcome,
            "metadata": _scrub_metadata(ev.metadata),
        }
        lines.append(canonical_json(row))

    ndjson_bytes = ("\n".join(lines) + "\n").encode("utf-8")
    ndjson_sha256 = hashlib.sha256(ndjson_bytes).hexdigest()
    ts = format_utc_timestamp(exported_at or datetime.now(timezone.utc))
    batch_id = f"audit_{batch[0].event_id:012d}_{batch[-1].event_id:012d}"
    ndjson_filename = f"{batch_id}.ndjson"

    unsigned = {
        "batch_id": batch_id,
        "min_event_id": batch[0].event_id,
        "max_event_id": batch[-1].event_id,
        "record_count": len(batch),
        "exported_at": ts,
        "ndjson_filename": ndjson_filename,
        "ndjson_sha256": ndjson_sha256,
        "prev_manifest_sha256": prev_manifest_sha256,
    }
    manifest_sha256 = _compute_manifest_sha256(unsigned)
    manifest = AuditBatchManifest(
        **unsigned,
        manifest_sha256=manifest_sha256,
    )
    sink.write_immutable_batch(batch_id=batch_id, ndjson_bytes=ndjson_bytes, manifest=manifest)
    return manifest


def verify_worm_chain(base_dir: Path | str) -> dict[str, Any]:
    """Verify every exported NDJSON file's SHA-256, line bounds, and full manifest hash chain."""
    root = Path(base_dir).resolve()
    manifest_files = sorted(root.glob("*.manifest.json"))
    prev_hash: str | None = None
    prev_max_event_id: int | None = None
    total_records = 0

    for mf in manifest_files:
        doc = json.loads(mf.read_text(encoding="utf-8"))
        filename = str(doc.get("ndjson_filename", ""))
        if "/" in filename or "\\" in filename or filename in ("", ".", ".."):
            raise ValueError(f"Unsafe ndjson_filename in manifest {mf.name}")
        ndjson_path = (root / filename).resolve()
        if ndjson_path.parent != root:
            raise ValueError(f"Manifest {mf.name} references path outside archive root")
        if not ndjson_path.is_file():
            raise ValueError(f"Missing NDJSON payload file {ndjson_path.name}")

        raw_bytes = ndjson_path.read_bytes()
        actual_ndjson_sha = hashlib.sha256(raw_bytes).hexdigest()
        if actual_ndjson_sha != doc["ndjson_sha256"]:
            raise ValueError(f"Tampered NDJSON checksum detected in {ndjson_path.name}")
        if doc["prev_manifest_sha256"] != prev_hash:
            raise ValueError(f"Broken WORM manifest chain link at {mf.name}")

        unsigned = {k: v for k, v in doc.items() if k != "manifest_sha256"}
        expected_manifest_sha = _compute_manifest_sha256(unsigned)
        if expected_manifest_sha != doc["manifest_sha256"]:
            raise ValueError(f"Tampered manifest checksum detected in {mf.name}")

        lines = [line for line in raw_bytes.decode("utf-8").splitlines() if line.strip()]
        expected_count = int(doc["record_count"])
        if len(lines) != expected_count or expected_count < 1:
            raise ValueError(f"Record count mismatch in {mf.name}")
        min_id = int(doc["min_event_id"])
        max_id = int(doc["max_event_id"])
        if min_id > max_id:
            raise ValueError(f"Invalid event_id range in {mf.name}")
        if prev_max_event_id is not None and min_id <= prev_max_event_id:
            raise ValueError(f"Overlapping or non-monotonic event_id range at {mf.name}")
        first_row = json.loads(lines[0])
        last_row = json.loads(lines[-1])
        if int(first_row["event_id"]) != min_id or int(last_row["event_id"]) != max_id:
            raise ValueError(f"NDJSON boundary event_ids do not match manifest {mf.name}")

        prev_hash = doc["manifest_sha256"]
        prev_max_event_id = max_id
        total_records += expected_count

    return {
        "batches_verified": len(manifest_files),
        "records_verified": total_records,
        "head_manifest_sha256": prev_hash,
    }


def reencrypt_active_notes(
    db_config: DatabaseConfig,
    *,
    old_cipher: NoteCipher,
    new_cipher: NoteCipher,
) -> int:
    """Re-encrypt non-terminal action notes from old_cipher to new_cipher (migration role)."""
    if db_config.role != "migration":
        raise RoleViolationError("reencrypt_active_notes requires db.role == 'migration'")

    now_iso = format_utc_timestamp(datetime.now(timezone.utc))
    rotated = 0

    if db_config.is_sqlite:
        target = db_config.dsn[len("sqlite:///") :]
        conn = sqlite3.connect(target, timeout=5.0, isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                "SELECT action_id, tenant, idempotency_key, encrypted_note FROM actions "
                "WHERE status IN ('pending', 'queued', 'sending', 'unknown')"
            ).fetchall()
            # Temporarily allow migration-role ciphertext re-encryption while preserving immutability triggers after
            conn.execute("DROP TRIGGER IF EXISTS trg_actions_immutable_fields")
            try:
                for action_id, tenant, idem_key, enc_note in rows:
                    enc_str = str(enc_note)
                    if enc_str.startswith(f"v1:{new_cipher.key_id}:") or enc_str.startswith("shredded:"):
                        continue
                    aad = build_note_aad(str(tenant), action_id=str(action_id), idempotency_key=str(idem_key))
                    plaintext = old_cipher.decrypt(enc_str, aad)
                    new_enc = new_cipher.encrypt(plaintext, aad)
                    conn.execute(
                        "UPDATE actions SET encrypted_note = ?, updated_at = ? WHERE action_id = ?",
                        (new_enc, now_iso, action_id),
                    )
                    conn.execute(
                        "INSERT INTO audit_events "
                        "(event_uuid, occurred_at, tenant, actor_role, event_type, action_id, outcome, metadata_json) "
                        "VALUES (?, ?, ?, 'migration', 'encryption.key_rotated', ?, 'rotated', ?)",
                        (
                            str(uuid.uuid4()),
                            now_iso,
                            tenant,
                            action_id,
                            canonical_json({"from_key_id": old_cipher.key_id, "to_key_id": new_cipher.key_id}),
                        ),
                    )
                    rotated += 1
            finally:
                conn.execute(
                    """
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
                    END
                    """
                )
            conn.execute("COMMIT")
        except Exception as exc:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise LedgerError(f"Failed during active note key rotation: {exc}") from exc
        finally:
            conn.close()
        return rotated

    # PostgreSQL online migration-role rotation (no table-wide trigger disable / ACCESS EXCLUSIVE lock)
    try:
        import psycopg
    except ImportError as exc:
        raise LedgerError("psycopg is required for PostgreSQL key rotation") from exc

    try:
        with psycopg.connect(normalize_postgres_dsn(db_config.dsn), autocommit=False) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT action_id, tenant, idempotency_key, encrypted_note FROM actions "
                    "WHERE status IN ('pending', 'queued', 'sending', 'unknown') FOR UPDATE"
                )
                for action_id, tenant, idem_key, enc_note in cur.fetchall():
                    enc_str = str(enc_note)
                    if enc_str.startswith(f"v1:{new_cipher.key_id}:") or enc_str.startswith("shredded:"):
                        continue
                    aad = build_note_aad(str(tenant), action_id=str(action_id), idempotency_key=str(idem_key))
                    plaintext = old_cipher.decrypt(enc_str, aad)
                    new_enc = new_cipher.encrypt(plaintext, aad)
                    cur.execute(
                        "UPDATE actions SET encrypted_note = %s, updated_at = now() WHERE action_id = %s",
                        (new_enc, action_id),
                    )
                    cur.execute(
                        "INSERT INTO audit_events "
                        "(event_uuid, tenant, actor_role, event_type, action_id, outcome, metadata_json) "
                        "VALUES (%s, %s, 'migration', 'encryption.key_rotated', %s, 'rotated', %s::jsonb)",
                        (
                            str(uuid.uuid4()),
                            tenant,
                            action_id,
                            canonical_json({"from_key_id": old_cipher.key_id, "to_key_id": new_cipher.key_id}),
                        ),
                    )
                    rotated += 1
            conn.commit()
    except Exception as exc:
        raise LedgerError(f"Failed during PostgreSQL active note key rotation: {exc}") from exc
    return rotated


def crypto_shred_expired_notes(
    db_config: DatabaseConfig,
    *,
    tenant: str,
    retention_days: int,
    now: datetime | None = None,
) -> int:
    """Crypto-shred encrypted_note on terminal actions older than retention_days (migration role)."""
    if db_config.role != "migration":
        raise RoleViolationError("crypto_shred_expired_notes requires db.role == 'migration'")
    if retention_days < 0:
        raise ConfigError("retention_days must be >= 0")

    current_dt = now or datetime.now(timezone.utc)
    cutoff_dt = current_dt - timedelta(days=retention_days)
    cutoff_iso = format_utc_timestamp(cutoff_dt)
    now_iso = format_utc_timestamp(current_dt)
    shred_marker = f"shredded:v1:{now_iso[:10]}"
    shredded = 0

    if db_config.is_sqlite:
        target = db_config.dsn[len("sqlite:///") :]
        conn = sqlite3.connect(target, timeout=5.0, isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                "SELECT action_id FROM actions "
                "WHERE tenant = ? AND status IN ('done','rejected','expired','blocked') "
                "AND updated_at <= ? AND encrypted_note NOT LIKE 'shredded:%'",
                (tenant, cutoff_iso),
            ).fetchall()
            if rows:
                conn.execute("DROP TRIGGER IF EXISTS trg_actions_immutable_fields")
                try:
                    for (action_id,) in rows:
                        conn.execute(
                            "UPDATE actions SET encrypted_note = ? WHERE action_id = ?",
                            (shred_marker, action_id),
                        )
                        conn.execute(
                            "INSERT INTO audit_events "
                            "(event_uuid, occurred_at, tenant, actor_role, event_type, action_id, outcome, metadata_json) "
                            "VALUES (?, ?, ?, 'migration', 'retention.crypto_shred', ?, 'shredded', ?)",
                            (
                                str(uuid.uuid4()),
                                now_iso,
                                tenant,
                                action_id,
                                canonical_json({"retention_days": retention_days}),
                            ),
                        )
                        shredded += 1
                finally:
                    conn.execute(
                        """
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
                        END
                        """
                    )
            conn.execute("COMMIT")
        except Exception as exc:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise LedgerError(f"Failed during tenant retention crypto-shredding: {exc}") from exc
        finally:
            conn.close()
        return shredded

    # PostgreSQL online migration-role crypto-shredding (trigger allows shredded:v1:* on terminal rows)
    try:
        import psycopg
    except ImportError as exc:
        raise LedgerError("psycopg is required for PostgreSQL retention shredding") from exc

    try:
        with psycopg.connect(normalize_postgres_dsn(db_config.dsn), autocommit=False) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT action_id FROM actions "
                    "WHERE tenant = %s AND status IN ('done','rejected','expired','blocked') "
                    "AND updated_at <= %s AND encrypted_note NOT LIKE 'shredded:%%' FOR UPDATE",
                    (tenant, cutoff_dt),
                )
                for (action_id,) in cur.fetchall():
                    cur.execute(
                        "UPDATE actions SET encrypted_note = %s WHERE action_id = %s",
                        (shred_marker, action_id),
                    )
                    cur.execute(
                        "INSERT INTO audit_events "
                        "(event_uuid, tenant, actor_role, event_type, action_id, outcome, metadata_json) "
                        "VALUES (%s, %s, 'migration', 'retention.crypto_shred', %s, 'shredded', %s::jsonb)",
                        (
                            str(uuid.uuid4()),
                            tenant,
                            action_id,
                            canonical_json({"retention_days": retention_days}),
                        ),
                    )
                    shredded += 1
            conn.commit()
    except Exception as exc:
        raise LedgerError(f"Failed during PostgreSQL tenant retention crypto-shredding: {exc}") from exc
    return shredded


__all__ = [
    "AuditBatchManifest",
    "AuditWormSink",
    "LocalWormDirectorySink",
    "S3ObjectLockSink",
    "crypto_shred_expired_notes",
    "export_audit_batch",
    "reencrypt_active_notes",
    "verify_worm_chain",
]
