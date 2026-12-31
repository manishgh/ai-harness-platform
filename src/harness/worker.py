"""Independent write-path worker, scheduled receipt reconciler, LISTEN/NOTIFY wakeup,
bounded concurrency pool, per-second rate limiter, and internal metrics server.

The worker polls (and optionally LISTENs on PostgreSQL ``harness_actions_queued`` via a
dedicated non-pooled session connection), claims approved actions atomically via
``FOR UPDATE SKIP LOCKED``, verifies Ed25519/KMS signed review envelopes when configured,
executes via the mutual-TLS connector using worker identity, schedules automatic
read-only receipt reconciliation (10s / 30s / 120s / 300s -> manual), and exposes
sanitized Prometheus metrics on a separate internal port.
"""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import random
import select
import threading
import time
from typing import Any

from harness.config import ConfigError, WorkerConfig
from harness.crypto import (
    ApprovalVerifier,
    CryptoError,
    Ed25519ApprovalVerifier,
    NoteCipher,
    build_approval_envelope_bytes,
    build_note_aad,
)
from harness.ledger import (
    ActionRecord,
    Ledger,
    LedgerError,
    QueueMetricsSnapshot,
    format_utc_timestamp,
    normalize_postgres_dsn,
)
from harness.models import ActionStatus
from harness.transport import ConnectorClient, TransportError


class _TokenBucketRateLimiter:
    """Thread-safe per-second write rate limiter (shared across worker threads)."""

    def __init__(self, rate_per_second: float) -> None:
        self._rate = float(rate_per_second)
        self._capacity = max(1.0, self._rate)
        self._tokens = self._capacity
        self._last = time.monotonic()
        self._lock = threading.Lock()

    def try_acquire(self) -> bool:
        if self._rate <= 0.0:
            return True
        now = time.monotonic()
        with self._lock:
            elapsed = max(0.0, now - self._last)
            self._last = now
            self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
            if self._tokens >= 1.0:
                self._tokens -= 1.0
                return True
            return False

    def wait_time_seconds(self) -> float:
        if self._rate <= 0.0:
            return 0.0
        with self._lock:
            if self._tokens >= 1.0:
                return 0.0
            return max(0.01, (1.0 - self._tokens) / self._rate)


class _PostgresNotificationListener:
    """Dedicated non-pooled PostgreSQL LISTEN session waking worker threads on queued actions."""

    def __init__(self, dsn: str, wakeup_event: threading.Event, channel: str = "harness_actions_queued") -> None:
        self._dsn = normalize_postgres_dsn(dsn)
        self._wakeup = wakeup_event
        self._channel = channel
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._run,
            name="harness-pg-listen",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def _run(self) -> None:
        try:
            import psycopg
        except ImportError:
            return

        while not self._stop.is_set():
            conn = None
            try:
                conn = psycopg.connect(self._dsn, autocommit=True, connect_timeout=3)
                conn.execute(f"LISTEN {self._channel}")
                while not self._stop.is_set():
                    ready, _, _ = select.select([conn.fileno()], [], [], 1.0)
                    if not ready:
                        continue
                    for _notify in conn.notifies(timeout=0.0):
                        self._wakeup.set()
            except Exception:
                # Polling remains the authoritative fallback on transient LISTEN reconnects
                self._stop.wait(1.0)
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass


class WorkerMetrics:
    """Thread-safe Prometheus metrics for the worker role (zero prompts or notes)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.dispatches_by_outcome: dict[str, int] = {
            "done": 0,
            "blocked": 0,
            "unknown": 0,
        }
        self.dispatch_failures_total: int = 0
        self.unauthorized_write_attempts_total: int = 0
        self.reconciliations_by_outcome: dict[str, int] = {
            "done": 0,
            "unresolved": 0,
            "manual": 0,
        }
        self.stale_swept_total: int = 0
        self.expired_swept_total: int = 0
        self.dispatch_duration_seconds_sum: float = 0.0
        self.dispatch_duration_seconds_count: int = 0
        self.inflight_dispatches: int = 0

    def inc_inflight(self, delta: int) -> None:
        with self._lock:
            self.inflight_dispatches = max(0, self.inflight_dispatches + delta)

    def record_unauthorized_write(self) -> None:
        with self._lock:
            self.unauthorized_write_attempts_total += 1

    def record_dispatch(self, outcome: str, duration_seconds: float, *, failed: bool = False) -> None:
        with self._lock:
            if outcome in self.dispatches_by_outcome:
                self.dispatches_by_outcome[outcome] += 1
            if failed:
                self.dispatch_failures_total += 1
            self.dispatch_duration_seconds_sum += max(0.0, float(duration_seconds))
            self.dispatch_duration_seconds_count += 1

    def record_sweep(self, stale: int, expired: int) -> None:
        with self._lock:
            self.stale_swept_total += max(0, int(stale))
            self.expired_swept_total += max(0, int(expired))

    def record_reconciliation(self, outcome: str) -> None:
        with self._lock:
            if outcome in self.reconciliations_by_outcome:
                self.reconciliations_by_outcome[outcome] += 1

    def render_prometheus(
        self,
        snapshot: QueueMetricsSnapshot,
        *,
        audit_write_failures: int = 0,
    ) -> str:
        """Render Prometheus text exposition format matching deploy/alerts.yaml."""
        with self._lock:
            dispatches = dict(self.dispatches_by_outcome)
            dispatch_failures = self.dispatch_failures_total
            unauth_writes = self.unauthorized_write_attempts_total
            reconciliations = dict(self.reconciliations_by_outcome)
            stale_swept = self.stale_swept_total
            expired_swept = self.expired_swept_total
            dur_sum = self.dispatch_duration_seconds_sum
            dur_count = self.dispatch_duration_seconds_count
            inflight = self.inflight_dispatches

        lines: list[str] = [
            "# HELP harness_worker_dispatches_total Total worker action dispatches by terminal/hold outcome.",
            "# TYPE harness_worker_dispatches_total counter",
        ]
        for outcome in ("done", "blocked", "unknown"):
            lines.append(
                f'harness_worker_dispatches_total{{outcome="{outcome}"}} {dispatches[outcome]}'
            )

        lines.extend(
            [
                "# HELP harness_worker_dispatch_failures_total Total worker connector dispatch or transport failures.",
                "# TYPE harness_worker_dispatch_failures_total counter",
                f"harness_worker_dispatch_failures_total {dispatch_failures}",
                "# HELP harness_unauthorized_write_attempts_total Total blocked tampered or unauthorized write dispatches.",
                "# TYPE harness_unauthorized_write_attempts_total counter",
                f"harness_unauthorized_write_attempts_total {unauth_writes}",
                "# HELP harness_worker_inflight Current number of in-flight connector dispatches on this worker.",
                "# TYPE harness_worker_inflight gauge",
                f"harness_worker_inflight {inflight}",
                "# HELP harness_worker_reconciliations_total Total read-only unknown receipt reconciliation outcomes.",
                "# TYPE harness_worker_reconciliations_total counter",
                f'harness_worker_reconciliations_total{{outcome="done"}} {reconciliations["done"]}',
                f'harness_worker_reconciliations_total{{outcome="unresolved"}} {reconciliations["unresolved"]}',
                f'harness_worker_reconciliations_total{{outcome="manual"}} {reconciliations["manual"]}',
                "# HELP harness_worker_stale_swept_total Stale sending claims transitioned to unknown.",
                "# TYPE harness_worker_stale_swept_total counter",
                f"harness_worker_stale_swept_total {stale_swept}",
                "# HELP harness_worker_expired_swept_total Pending/queued actions transitioned to expired.",
                "# TYPE harness_worker_expired_swept_total counter",
                f"harness_worker_expired_swept_total {expired_swept}",
                "# HELP harness_worker_dispatch_duration_seconds_sum Cumulative connector dispatch time in seconds.",
                "# TYPE harness_worker_dispatch_duration_seconds_sum counter",
                f"harness_worker_dispatch_duration_seconds_sum {dur_sum:.6f}",
                "# HELP harness_worker_dispatch_duration_seconds_count Count of measured connector dispatches.",
                "# TYPE harness_worker_dispatch_duration_seconds_count counter",
                f"harness_worker_dispatch_duration_seconds_count {dur_count}",
                "# HELP harness_audit_write_failures_total Total transactional audit ledger write failures.",
                "# TYPE harness_audit_write_failures_total counter",
                f"harness_audit_write_failures_total {audit_write_failures}",
                "# HELP harness_actions_status_count Current count of actions by lifecycle status.",
                "# TYPE harness_actions_status_count gauge",
            ]
        )
        for status in (
            ActionStatus.PENDING,
            ActionStatus.REJECTED,
            ActionStatus.EXPIRED,
            ActionStatus.QUEUED,
            ActionStatus.SENDING,
            ActionStatus.DONE,
            ActionStatus.BLOCKED,
            ActionStatus.UNKNOWN,
            ActionStatus.MANUAL,
            ActionStatus.RESOLVED_NOT_APPLIED,
        ):
            count = snapshot.counts_by_status.get(status.value, 0)
            lines.append(f'harness_actions_status_count{{status="{status.value}"}} {count}')

        lines.extend(
            [
                "# HELP harness_actions_unknown Current number of actions in unknown state awaiting receipt reconciliation.",
                "# TYPE harness_actions_unknown gauge",
                f"harness_actions_unknown {snapshot.unknown_count}",
                "# HELP harness_actions_manual Current number of actions escalated to manual review after inconclusive checks.",
                "# TYPE harness_actions_manual gauge",
                f"harness_actions_manual {snapshot.manual_count}",
                "# HELP harness_queue_oldest_ready_age_seconds Age in seconds of the oldest dispatchable queued action.",
                "# TYPE harness_queue_oldest_ready_age_seconds gauge",
                f"harness_queue_oldest_ready_age_seconds {snapshot.oldest_ready_age_seconds:.3f}",
                "# HELP harness_unknown_receipt_oldest_age_seconds Age in seconds of the oldest unknown action.",
                "# TYPE harness_unknown_receipt_oldest_age_seconds gauge",
                f"harness_unknown_receipt_oldest_age_seconds {snapshot.oldest_unknown_age_seconds:.3f}",
            ]
        )
        return "\n".join(lines) + "\n"


class ActionWorker:
    """Independent worker dispatching approved actions and auto-reconciling unknown receipts."""

    def __init__(
        self,
        config: WorkerConfig,
        ledger: Ledger,
        connector: ConnectorClient,
        cipher: NoteCipher | None = None,
        *,
        metrics: WorkerMetrics | None = None,
        metrics_ledger: Ledger | None = None,
        approval_verifier: ApprovalVerifier | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not isinstance(config, WorkerConfig):
            raise ConfigError("ActionWorker requires a WorkerConfig instance")
        if ledger.role != "worker":
            raise ConfigError(
                f"ActionWorker requires a Ledger with role='worker' (got {ledger.role!r})"
            )

        self._config = config
        self._ledger = ledger
        self._metrics_ledger = metrics_ledger or ledger
        self._connector = connector
        self._cipher = cipher or NoteCipher(
            config.encryption_key_id,
            config.encryption_key_b64,
            previous_keys=config.previous_encryption_keys,
        )
        if approval_verifier is not None:
            self._approval_verifier: ApprovalVerifier | None = approval_verifier
        elif config.approval_verify_keys:
            self._approval_verifier = Ed25519ApprovalVerifier(config.approval_verify_keys)
        else:
            self._approval_verifier = None
        self._require_approval_signature = bool(
            config.require_approval_signature or self._approval_verifier is not None
        )
        self._rate_limiter = _TokenBucketRateLimiter(config.connector_max_writes_per_second)
        self._metrics = metrics or WorkerMetrics()
        self._clock: Callable[[], datetime] = clock or (lambda: datetime.now(timezone.utc))

    @property
    def metrics(self) -> WorkerMetrics:
        return self._metrics

    @property
    def ledger(self) -> Ledger:
        return self._ledger

    def _matches_confirmed_receipt(self, action: ActionRecord, resp: Any) -> bool:
        return (
            resp.status == "committed"
            and bool(resp.receipt_id)
            and resp.action_id == action.action_id
            and resp.idempotency_key == action.idempotency_key
            and resp.effect_fingerprint == action.effect_fingerprint
        )

    def _verify_approval_signature(self, action: ActionRecord) -> bool:
        if not self._require_approval_signature:
            return True
        if self._approval_verifier is None:
            return False
        if (
            not action.approval_key_id
            or not action.approval_signature
            or not action.reviewer_sub
            or action.reviewed_at is None
            or action.reviewer_sub == action.actor_sub
        ):
            return False
        try:
            envelope = build_approval_envelope_bytes(
                key_id=action.approval_key_id,
                action_id=action.action_id,
                tenant=action.tenant,
                actor_sub=action.actor_sub,
                reviewer_sub=action.reviewer_sub,
                reviewed_at_iso=format_utc_timestamp(action.reviewed_at),
                decision="approve",
                effect_fingerprint=action.effect_fingerprint,
                policy_version=action.policy_version,
                dispatch_expires_at_iso=format_utc_timestamp(action.effective_dispatch_expires_at),
            )
            return self._approval_verifier.verify_approval(
                key_id=action.approval_key_id,
                signature_b64=action.approval_signature,
                envelope_bytes=envelope,
            )
        except CryptoError:
            return False

    def _execute_claimed_action(self, action: ActionRecord) -> str:
        start = time.monotonic()
        self._metrics.inc_inflight(1)
        try:
            # Cryptographic custody check before decrypting or touching connector
            if not self._verify_approval_signature(action):
                self._metrics.record_unauthorized_write()
                self._ledger.complete_sending_blocked(
                    action_id=action.action_id,
                    tenant=action.tenant,
                    reason="invalid_approval_signature",
                )
                self._metrics.record_dispatch("blocked", time.monotonic() - start, failed=False)
                return "blocked"

            try:
                aad = build_note_aad(
                    action.tenant,
                    action_id=action.action_id,
                    idempotency_key=action.idempotency_key,
                )
                plaintext_note = self._cipher.decrypt(action.encrypted_note, aad)
            except CryptoError:
                self._ledger.complete_sending_unknown(
                    action_id=action.action_id,
                    tenant=action.tenant,
                    reason="note_decryption_failed",
                    first_reconcile_delay_seconds=self._config.reconcile_backoff_seconds[0],
                )
                self._metrics.record_dispatch("unknown", time.monotonic() - start, failed=True)
                return "unknown"

            payload = {
                "action_id": action.action_id,
                "idempotency_key": action.idempotency_key,
                "tenant": action.tenant,
                "actor_sub": action.actor_sub,
                "reviewer_sub": action.reviewer_sub,
                "policy_version": action.policy_version,
                "effect_fingerprint": action.effect_fingerprint,
                "action_type": action.action_type,
                "target_id": action.target_id,
                "ticket_revision": action.ticket_revision,
                "note": plaintext_note,
                "expires_at": format_utc_timestamp(action.effective_dispatch_expires_at),
            }

            try:
                resp = self._connector.execute(payload)
            except TransportError:
                self._ledger.complete_sending_unknown(
                    action_id=action.action_id,
                    tenant=action.tenant,
                    reason="connector_transport_error",
                    first_reconcile_delay_seconds=self._config.reconcile_backoff_seconds[0],
                )
                self._metrics.record_dispatch("unknown", time.monotonic() - start, failed=True)
                return "unknown"

            duration = time.monotonic() - start

            if self._matches_confirmed_receipt(action, resp):
                assert resp.receipt_id is not None
                self._ledger.complete_sending_done(
                    action_id=action.action_id,
                    tenant=action.tenant,
                    receipt_id=resp.receipt_id,
                    effect_fingerprint=action.effect_fingerprint,
                )
                self._metrics.record_dispatch("done", duration, failed=False)
                return "done"

            if resp.status == "denied":
                self._ledger.complete_sending_blocked(
                    action_id=action.action_id,
                    tenant=action.tenant,
                    reason=resp.reason or "connector_denied",
                )
                self._metrics.record_dispatch("blocked", duration, failed=False)
                return "blocked"

            # Committed response with mismatched receipt bindings -> unknown (never blind-retried)
            self._ledger.complete_sending_unknown(
                action_id=action.action_id,
                tenant=action.tenant,
                reason="receipt_binding_mismatch",
                first_reconcile_delay_seconds=self._config.reconcile_backoff_seconds[0],
            )
            self._metrics.record_dispatch("unknown", duration, failed=True)
            return "unknown"
        finally:
            self._metrics.inc_inflight(-1)

    def reconcile_due_unknown(self, *, limit: int = 10) -> dict[str, int]:
        """Run scheduled read-only receipt checks on due ``unknown`` actions (independent of write budget)."""
        due_actions = self._ledger.list_due_unknown_actions(limit=limit)
        summary = {"checked": 0, "resolved_done": 0, "rescheduled": 0, "escalated_manual": 0}
        schedule = self._config.reconcile_backoff_seconds

        for action in due_actions:
            summary["checked"] += 1
            try:
                resp = self._connector.status(
                    action.idempotency_key,
                    tenant=action.tenant,
                    action_id=action.action_id,
                )
            except TransportError:
                updated = self._ledger.record_reconcile_backoff_or_escalate(
                    action_id=action.action_id,
                    tenant=action.tenant,
                    reason="status_lookup_failed",
                    backoff_schedule=schedule,
                )
                if updated.status == ActionStatus.MANUAL:
                    self._metrics.record_reconciliation("manual")
                    summary["escalated_manual"] += 1
                else:
                    self._metrics.record_reconciliation("unresolved")
                    summary["rescheduled"] += 1
                continue

            if self._matches_confirmed_receipt(action, resp):
                assert resp.receipt_id is not None
                self._ledger.reconcile_unknown_done(
                    action_id=action.action_id,
                    tenant=action.tenant,
                    receipt_id=resp.receipt_id,
                    effect_fingerprint=action.effect_fingerprint,
                )
                self._metrics.record_reconciliation("done")
                summary["resolved_done"] += 1
            else:
                reason = "receipt_binding_mismatch" if resp.status == "committed" else f"status_{resp.status}"
                updated = self._ledger.record_reconcile_backoff_or_escalate(
                    action_id=action.action_id,
                    tenant=action.tenant,
                    reason=reason,
                    backoff_schedule=schedule,
                )
                if updated.status == ActionStatus.MANUAL:
                    self._metrics.record_reconciliation("manual")
                    summary["escalated_manual"] += 1
                else:
                    self._metrics.record_reconciliation("unresolved")
                    summary["rescheduled"] += 1

        return summary

    def process_once(self) -> str | None:
        """Sweep stale/expired rows, run due read-only reconciliations, claim one queued action, and execute it.

        Returns the resulting state ('done', 'blocked', 'unknown') or ``None`` if idle.
        """
        swept = self._ledger.sweep_stale_and_expired(
            self._config.stale_sending_seconds,
            first_reconcile_delay_seconds=self._config.reconcile_backoff_seconds[0],
        )
        self._metrics.record_sweep(
            stale=swept.get("stale_marked_unknown", 0),
            expired=swept.get("expired", 0),
        )

        # Scheduled read-only reconciliation runs independently of daily_write_limit and dispatch pause
        self.reconcile_due_unknown(limit=5)

        if not self._rate_limiter.try_acquire():
            return None

        action = self._ledger.claim_next_action(
            self._config.worker_id,
            self._config.daily_write_limit,
        )
        if action is None:
            return None

        return self._execute_claimed_action(action)

    def reconcile_unknown(self, action_id: str | None = None) -> dict[str, int]:
        """Run immediate authoritative read-only receipt reconciliation under worker identity.

        Only matching confirmed receipts resolve ``unknown -> done``. Failed status
        lookups, not_found, pending, denied, or mismatched receipts keep the action
        in ``unknown`` (never transitioning back to ``queued``).
        """
        unknown_actions = self._ledger.list_unknown_actions(action_id=action_id)
        summary = {"checked": 0, "resolved_done": 0, "unresolved": 0}

        for action in unknown_actions:
            summary["checked"] += 1
            try:
                resp = self._connector.status(
                    action.idempotency_key,
                    tenant=action.tenant,
                    action_id=action.action_id,
                )
            except TransportError:
                self._ledger.record_reconcile_unresolved(
                    action_id=action.action_id,
                    tenant=action.tenant,
                    reason="status_lookup_failed",
                )
                self._metrics.record_reconciliation("unresolved")
                summary["unresolved"] += 1
                continue

            if self._matches_confirmed_receipt(action, resp):
                assert resp.receipt_id is not None
                self._ledger.reconcile_unknown_done(
                    action_id=action.action_id,
                    tenant=action.tenant,
                    receipt_id=resp.receipt_id,
                    effect_fingerprint=action.effect_fingerprint,
                )
                self._metrics.record_reconciliation("done")
                summary["resolved_done"] += 1
            else:
                reason = f"status_{resp.status}"
                if resp.status == "committed":
                    reason = "receipt_binding_mismatch"
                self._ledger.record_reconcile_unresolved(
                    action_id=action.action_id,
                    tenant=action.tenant,
                    reason=reason,
                )
                self._metrics.record_reconciliation("unresolved")
                summary["unresolved"] += 1

        return summary

    def render_metrics_text(self) -> str:
        snapshot = self._metrics_ledger.get_metrics_snapshot(
            daily_write_limit=self._config.daily_write_limit
        )
        return self._metrics.render_prometheus(
            snapshot,
            audit_write_failures=self._ledger.audit_write_failures,
        )

    def run_forever(self, stop_event: threading.Event | None = None) -> None:
        """Continuously claim and dispatch approved writes with bounded concurrency and LISTEN wakeup."""
        stopper = stop_event or threading.Event()
        wakeup = threading.Event()
        listener: _PostgresNotificationListener | None = None
        if self._config.listen_notifications and not self._config.db.is_sqlite:
            listener = _PostgresNotificationListener(self._config.db.dsn, wakeup)
            listener.start()

        max_workers = self._config.worker_concurrency
        inflight: set[Future[str]] = set()
        try:
            with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="harness-dispatch") as pool:
                while not stopper.is_set():
                    wakeup.clear()
                    # Reap completed futures
                    done_futs = {f for f in inflight if f.done()}
                    for fut in done_futs:
                        inflight.discard(fut)
                        try:
                            fut.result()
                        except Exception:
                            pass

                    try:
                        swept = self._ledger.sweep_stale_and_expired(
                            self._config.stale_sending_seconds,
                            first_reconcile_delay_seconds=self._config.reconcile_backoff_seconds[0],
                        )
                        self._metrics.record_sweep(
                            stale=swept.get("stale_marked_unknown", 0),
                            expired=swept.get("expired", 0),
                        )
                        self.reconcile_due_unknown(limit=max_workers)
                    except LedgerError:
                        pass

                    claimed_any = False
                    while not stopper.is_set() and len(inflight) < max_workers:
                        if not self._rate_limiter.try_acquire():
                            break
                        try:
                            action = self._ledger.claim_next_action(
                                self._config.worker_id,
                                self._config.daily_write_limit,
                            )
                        except LedgerError:
                            break
                        if action is None:
                            break
                        claimed_any = True
                        inflight.add(pool.submit(self._execute_claimed_action, action))

                    if not claimed_any:
                        jitter = random.uniform(0.0, min(0.1, self._config.poll_interval_seconds * 0.2))
                        wait_s = self._config.poll_interval_seconds + jitter
                        if len(inflight) < max_workers and self._config.connector_max_writes_per_second > 0:
                            wait_s = min(wait_s, self._rate_limiter.wait_time_seconds() + 0.02)
                        # Wait on either stop signal or PG LISTEN wakeup
                        deadline = time.monotonic() + wait_s
                        while not stopper.is_set() and not wakeup.is_set():
                            rem = deadline - time.monotonic()
                            if rem <= 0:
                                break
                            wakeup.wait(min(rem, 0.1))
                # Graceful drain of in-flight dispatches on shutdown
                for fut in list(inflight):
                    try:
                        fut.result()
                    except Exception:
                        pass
        finally:
            if listener is not None:
                listener.stop()


class MetricsServer:
    """Separate internal HTTP server exposing worker /metrics, /healthz, and /readyz."""

    def __init__(self, worker: ActionWorker, host: str = "127.0.0.1", port: int = 9108) -> None:
        self._worker = worker
        self._host = host
        self._port = port
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def server_address(self) -> tuple[str, int]:
        if self._server is None:
            return (self._host, self._port)
        host, port = self._server.server_address[:2]
        return (str(host), int(port))

    def start(self) -> None:
        worker = self._worker

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                # Suppress noisy access logs; never risk logging request artifacts
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/healthz":
                    body = json.dumps({"status": "ok", "role": "worker"}).encode("utf-8")
                    self._send(200, "application/json", body)
                elif self.path == "/readyz":
                    if worker.ledger.ping():
                        body = json.dumps({"status": "ready"}).encode("utf-8")
                        self._send(200, "application/json", body)
                    else:
                        body = json.dumps({"status": "not_ready"}).encode("utf-8")
                        self._send(503, "application/json", body)
                elif self.path == "/metrics":
                    try:
                        payload = worker.render_metrics_text().encode("utf-8")
                        self._send(200, "text/plain; version=0.0.4; charset=utf-8", payload)
                    except LedgerError:
                        body = b"# metrics unavailable\n"
                        self._send(503, "text/plain; charset=utf-8", body)
                else:
                    body = json.dumps({"error": "not_found"}).encode("utf-8")
                    self._send(404, "application/json", body)

            def _send(self, code: int, content_type: str, body: bytes) -> None:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer((self._host, self._port), _Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="harness-worker-metrics",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None


__all__ = [
    "ActionWorker",
    "MetricsServer",
    "WorkerMetrics",
]
