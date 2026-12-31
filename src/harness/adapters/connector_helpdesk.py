"""Reference Helpdesk Connector Boundary Service (Zendesk / Jira / InMemory).

Implements the exact worker-only connector HTTPS contract from docs/integration.md:
  - POST /v1/connector/execute
  - GET  /v1/connector/status?idempotency_key=...&tenant=...
  - GET  /healthz

Enforces independent destination checks at commit time:
  1. Independent actor != reviewer (maker-checker)
  2. Valid action_type (`helpdesk.internal_note.v1`) and non-empty tenant/ids
  3. Unexpired action (`expires_at > now`)
  4. Matching cryptographic `effect_fingerprint` recomputed from payload
  5. Active ticket revision precondition (when tracked by backend)
  6. Per-(tenant, idempotency_key) serialized execution + durable WAL SQLite receipt store
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import sqlite3
import ssl
import threading
from typing import Any, Protocol
from urllib.parse import quote
import uuid

import anyio
from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse
import httpx

from harness.config import ConfigError, validate_https_url
from harness.crypto import compute_effect_fingerprint
from harness.ledger import parse_utc_timestamp
from harness.models import ConnectorExecuteResponse, ConnectorStatusResponse
from harness.strict_json import PayloadTooLargeError, StrictJSONError, loads_strict_object

EXECUTE_MAX_REQUEST_BYTES: int = 131_072
_SUBDOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class HelpdeskBackend(Protocol):
    def post_internal_note(
        self,
        *,
        tenant: str,
        target_id: str,
        ticket_revision: str,
        note: str,
        idempotency_key: str,
    ) -> tuple[bool, str]: ...


class InMemoryHelpdeskBackend:
    """Reference helpdesk backend validating ticket revisions and storing committed notes."""

    def __init__(self, *, ticket_revisions: dict[str, str] | None = None) -> None:
        self._lock = threading.Lock()
        self.ticket_revisions: dict[str, str] = dict(ticket_revisions or {})
        self.revoked_subjects: set[str] = set()
        self.posted_notes: list[dict[str, Any]] = []

    def post_internal_note(
        self,
        *,
        tenant: str,
        target_id: str,
        ticket_revision: str,
        note: str,
        idempotency_key: str,
    ) -> tuple[bool, str]:
        with self._lock:
            expected_rev = self.ticket_revisions.get(target_id)
            if expected_rev is not None and expected_rev != ticket_revision:
                return False, "ticket_revision_conflict"
            receipt_id = f"hd_rcpt_{uuid.uuid4().hex[:12]}"
            self.posted_notes.append(
                {
                    "tenant": tenant,
                    "target_id": target_id,
                    "ticket_revision": ticket_revision,
                    "note": note,
                    "idempotency_key": idempotency_key,
                    "receipt_id": receipt_id,
                }
            )
            return True, receipt_id


class ZendeskHelpdeskBackend:
    """HTTPS adapter posting internal (public=false) comments to Zendesk Tickets API."""

    def __init__(self, *, subdomain: str, email: str, api_token: str) -> None:
        cleaned = subdomain.strip().lower()
        if not _SUBDOMAIN_RE.fullmatch(cleaned):
            raise ConfigError("ZENDESK_SUBDOMAIN contains invalid hostname characters")
        self._client = httpx.Client(
            base_url=f"https://{cleaned}.zendesk.com/api/v2",
            auth=(f"{email}/token", api_token),
            timeout=httpx.Timeout(connect=3.0, read=10.0, write=5.0, pool=3.0),
            follow_redirects=False,
            trust_env=False,
        )

    def post_internal_note(
        self,
        *,
        tenant: str,
        target_id: str,
        ticket_revision: str,
        note: str,
        idempotency_key: str,
    ) -> tuple[bool, str]:
        escaped_target = quote(target_id, safe="")
        r = self._client.put(
            f"/tickets/{escaped_target}.json",
            headers={"Idempotency-Key": idempotency_key},
            json={
                "ticket": {
                    "comment": {"body": note, "public": False},
                    "safe_update": True,
                    "updated_stamp": ticket_revision,
                }
            },
        )
        if r.status_code in (403, 404, 409, 422):
            return False, f"zendesk_http_{r.status_code}"
        r.raise_for_status()
        audit_id = r.json().get("audit", {}).get("id", uuid.uuid4().hex[:12])
        return True, f"zd_{audit_id}"


class JiraHelpdeskBackend:
    """HTTPS adapter posting internal JSM comments to Jira Service Management API."""

    def __init__(self, *, base_url: str, email: str, api_token: str) -> None:
        self._client = httpx.Client(
            base_url=validate_https_url(base_url, "jira_base_url"),
            auth=(email, api_token),
            timeout=httpx.Timeout(connect=3.0, read=10.0, write=5.0, pool=3.0),
            follow_redirects=False,
            trust_env=False,
        )

    def post_internal_note(
        self,
        *,
        tenant: str,
        target_id: str,
        ticket_revision: str,
        note: str,
        idempotency_key: str,
    ) -> tuple[bool, str]:
        escaped_target = quote(target_id, safe="")
        r = self._client.post(
            f"/rest/servicedeskapi/request/{escaped_target}/comment",
            headers={"Idempotency-Key": idempotency_key, "X-Ticket-Revision": ticket_revision},
            json={"body": note, "public": False},
        )
        if r.status_code in (403, 404, 409, 422):
            return False, f"jira_http_{r.status_code}"
        r.raise_for_status()
        comment_id = r.json().get("id", uuid.uuid4().hex[:12])
        return True, f"jira_{comment_id}"


class DurableReceiptStore:
    """SQLite durable WAL receipt ledger keyed by (tenant, idempotency_key)."""

    def __init__(self, db_path: Path | str) -> None:
        self._path = str(db_path)
        self._lock = threading.Lock()
        if self._path != ":memory:":
            Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._path, check_same_thread=False)
        self._conn.execute("PRAGMA busy_timeout = 5000")
        if self._path != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA synchronous = FULL")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS connector_receipts (
                tenant TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                action_id TEXT NOT NULL,
                effect_fingerprint TEXT NOT NULL,
                receipt_id TEXT NOT NULL,
                PRIMARY KEY (tenant, idempotency_key)
            )
            """
        )
        self._conn.commit()

    def get(self, idempotency_key: str, tenant: str) -> dict[str, str] | None:
        if not tenant or not idempotency_key:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT tenant, idempotency_key, action_id, effect_fingerprint, receipt_id "
                "FROM connector_receipts WHERE tenant = ? AND idempotency_key = ?",
                (tenant, idempotency_key),
            ).fetchone()
        if row is None:
            return None
        return {
            "tenant": str(row[0]),
            "idempotency_key": str(row[1]),
            "action_id": str(row[2]),
            "effect_fingerprint": str(row[3]),
            "receipt_id": str(row[4]),
        }

    def put(
        self,
        *,
        tenant: str,
        idempotency_key: str,
        action_id: str,
        effect_fingerprint: str,
        receipt_id: str,
    ) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO connector_receipts "
                "(tenant, idempotency_key, action_id, effect_fingerprint, receipt_id) "
                "VALUES (?, ?, ?, ?, ?)",
                (tenant, idempotency_key, action_id, effect_fingerprint, receipt_id),
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def create_connector_app(
    *,
    backend: HelpdeskBackend | None = None,
    receipt_store: DurableReceiptStore | None = None,
    clock: Callable[[], datetime] | None = None,
) -> FastAPI:
    active_backend = backend or InMemoryHelpdeskBackend()
    active_store = receipt_store or DurableReceiptStore(":memory:")
    now_fn = clock or (lambda: datetime.now(timezone.utc))

    # Per-(tenant, idempotency_key) mutex prevents concurrent TOCTOU duplicate commits
    key_locks_guard = threading.Lock()
    key_locks: dict[tuple[str, str], threading.Lock] = {}

    def _lock_for(tenant: str, idem_key: str) -> threading.Lock:
        k = (tenant, idem_key)
        with key_locks_guard:
            lk = key_locks.get(k)
            if lk is None:
                lk = threading.Lock()
                key_locks[k] = lk
            return lk

    app = FastAPI(
        title="AI Harness Reference Connector Boundary",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
    )
    app.state.backend = active_backend
    app.state.receipt_store = active_store

    def _execute_sync(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        tenant = str(body.get("tenant", "")).strip()
        action_id = str(body.get("action_id", "")).strip()
        idem_key = str(body.get("idempotency_key", "")).strip()
        actor_sub = str(body.get("actor_sub", "")).strip()
        reviewer_sub = str(body.get("reviewer_sub", "")).strip()
        effect_fp = str(body.get("effect_fingerprint", "")).strip()
        action_type = str(body.get("action_type", "")).strip()
        target_id = str(body.get("target_id", "")).strip()
        ticket_rev = str(body.get("ticket_revision", "")).strip()
        note = body.get("note")
        expires_at_raw = str(body.get("expires_at", "")).strip()

        if not tenant or not action_id or not idem_key or not isinstance(note, str):
            return (
                200,
                ConnectorExecuteResponse(status="denied", reason="missing_required_fields").model_dump(
                    mode="json"
                ),
            )
        if action_type != "helpdesk.internal_note.v1":
            return (
                200,
                ConnectorExecuteResponse(status="denied", reason="unsupported_action_type").model_dump(
                    mode="json"
                ),
            )

        with _lock_for(tenant, idem_key):
            # Durable idempotent replay check first (serialized under per-key lock)
            existing = active_store.get(idem_key, tenant=tenant)
            if existing is not None:
                if existing["effect_fingerprint"] != effect_fp:
                    resp = ConnectorExecuteResponse(
                        status="denied",
                        reason="idempotency_key_fingerprint_mismatch",
                    )
                    return 200, resp.model_dump(mode="json")
                resp = ConnectorExecuteResponse(
                    status="committed",
                    action_id=existing["action_id"],
                    idempotency_key=existing["idempotency_key"],
                    effect_fingerprint=existing["effect_fingerprint"],
                    receipt_id=existing["receipt_id"],
                )
                return 200, resp.model_dump(mode="json")

            # Independent destination verification
            if not actor_sub or not reviewer_sub or reviewer_sub == actor_sub:
                return (
                    200,
                    ConnectorExecuteResponse(
                        status="denied", reason="independent_reviewer_required"
                    ).model_dump(mode="json"),
                )

            revoked = getattr(active_backend, "revoked_subjects", set())
            if actor_sub in revoked or reviewer_sub in revoked:
                return (
                    200,
                    ConnectorExecuteResponse(
                        status="denied", reason="subject_permission_revoked"
                    ).model_dump(mode="json"),
                )

            try:
                expires_dt = parse_utc_timestamp(expires_at_raw)
            except Exception:
                return (
                    200,
                    ConnectorExecuteResponse(
                        status="denied", reason="invalid_expires_at"
                    ).model_dump(mode="json"),
                )
            if now_fn() >= expires_dt:
                return (
                    200,
                    ConnectorExecuteResponse(
                        status="denied", reason="action_expired_at_destination"
                    ).model_dump(mode="json"),
                )

            recomputed = compute_effect_fingerprint(
                tenant=tenant,
                action_type=action_type,
                target_id=target_id,
                ticket_revision=ticket_rev,
                note=note,
                idempotency_key=idem_key,
            )
            if recomputed != effect_fp:
                return (
                    200,
                    ConnectorExecuteResponse(
                        status="denied", reason="effect_fingerprint_mismatch"
                    ).model_dump(mode="json"),
                )

            try:
                ok, receipt_or_reason = active_backend.post_internal_note(
                    tenant=tenant,
                    target_id=target_id,
                    ticket_revision=ticket_rev,
                    note=note,
                    idempotency_key=idem_key,
                )
            except httpx.HTTPError:
                return 502, {"error": "helpdesk_backend_failed"}

            if not ok:
                return (
                    200,
                    ConnectorExecuteResponse(
                        status="denied", reason=receipt_or_reason
                    ).model_dump(mode="json"),
                )

            active_store.put(
                tenant=tenant,
                idempotency_key=idem_key,
                action_id=action_id,
                effect_fingerprint=effect_fp,
                receipt_id=receipt_or_reason,
            )
            return (
                200,
                ConnectorExecuteResponse(
                    status="committed",
                    action_id=action_id,
                    idempotency_key=idem_key,
                    effect_fingerprint=effect_fp,
                    receipt_id=receipt_or_reason,
                ).model_dump(mode="json"),
            )

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "role": "boundary-connector"}

    @app.post("/v1/connector/execute")
    async def execute(request: Request) -> JSONResponse:
        try:
            body = loads_strict_object(await request.body(), max_bytes=EXECUTE_MAX_REQUEST_BYTES)
        except PayloadTooLargeError:
            return JSONResponse(status_code=413, content={"error": "payload_too_large"})
        except StrictJSONError as exc:
            return JSONResponse(status_code=400, content={"error": "invalid_json", "detail": str(exc)})

        status_code, content = await anyio.to_thread.run_sync(_execute_sync, body)
        return JSONResponse(status_code=status_code, content=content, headers={"Cache-Control": "no-store"})

    @app.get("/v1/connector/status")
    def status(
        idempotency_key: str = Query(..., min_length=1),
        tenant: str = Query(..., min_length=1),
    ) -> JSONResponse:
        existing = active_store.get(idempotency_key, tenant=tenant)
        if existing is None:
            return JSONResponse(
                status_code=200,
                content=ConnectorStatusResponse(status="not_found").model_dump(mode="json"),
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse(
            status_code=200,
            content=ConnectorStatusResponse(
                status="committed",
                action_id=existing["action_id"],
                idempotency_key=existing["idempotency_key"],
                effect_fingerprint=existing["effect_fingerprint"],
                receipt_id=existing["receipt_id"],
            ).model_dump(mode="json"),
            headers={"Cache-Control": "no-store"},
        )

    return app


def main() -> None:
    import uvicorn

    backend_kind = os.environ.get("HELPDESK_BACKEND", "mock").strip().lower()
    if backend_kind == "zendesk":
        backend: HelpdeskBackend = ZendeskHelpdeskBackend(
            subdomain=os.environ["ZENDESK_SUBDOMAIN"],
            email=os.environ["ZENDESK_EMAIL"],
            api_token=os.environ["ZENDESK_API_TOKEN"],
        )
    elif backend_kind == "jira":
        backend = JiraHelpdeskBackend(
            base_url=os.environ["JIRA_BASE_URL"],
            email=os.environ["JIRA_EMAIL"],
            api_token=os.environ["JIRA_API_TOKEN"],
        )
    elif backend_kind == "mock":
        backend = InMemoryHelpdeskBackend()
    else:
        raise ConfigError(f"Unsupported HELPDESK_BACKEND: {backend_kind!r}")

    ca_file = os.environ.get("ADAPTER_TLS_CA_FILE", "").strip() or None
    allow_no_client_cert = os.environ.get("ADAPTER_ALLOW_NO_CLIENT_CERT", "false").lower() == "true"
    if not ca_file and not allow_no_client_cert:
        raise ConfigError(
            "ADAPTER_TLS_CA_FILE is required for mutual TLS client verification "
            "(set ADAPTER_ALLOW_NO_CLIENT_CERT=true only for local testing)"
        )

    store = DurableReceiptStore(os.environ.get("CONNECTOR_RECEIPT_DB", "/tmp/connector_receipts.sqlite3"))
    app = create_connector_app(backend=backend, receipt_store=store)
    uvicorn.run(
        app,
        host=os.environ.get("ADAPTER_BIND_HOST", "127.0.0.1"),
        port=int(os.environ.get("ADAPTER_BIND_PORT", "8445")),
        ssl_certfile=os.environ["ADAPTER_TLS_CERT_FILE"],
        ssl_keyfile=os.environ["ADAPTER_TLS_KEY_FILE"],
        ssl_ca_certs=ca_file,
        ssl_cert_reqs=ssl.CERT_REQUIRED if ca_file else ssl.CERT_NONE,
        access_log=False,
    )


if __name__ == "__main__":
    main()
