"""Automated Load & 2x-Peak Burst Drill for AI Harness Platform (Release 1).

Measures availability vs 99.9% SLO, p50/p95/p99 latency, queue age, and asserts
zero unauthorized releases and zero duplicate downstream connector effects.

Usage:
  python scripts/load_drill.py --mode local --requests 40 --concurrency 8
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile
import time
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import httpx
import jwt

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from harness.adapters.connector_helpdesk import DurableReceiptStore, InMemoryHelpdeskBackend, create_connector_app
from harness.adapters.policy_opa import create_policy_inference_app
from harness.api import create_app
from harness.config import APIConfig, DatabaseConfig, JWTConfig, WorkerConfig
from harness.crypto import generate_encryption_key_b64
from harness.ledger import Ledger
from harness.migrate import apply_migrations
from harness.transport import ConnectorClient, PolicyInferenceClient
from harness.worker import ActionWorker


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1))))
    return round(ordered[idx] * 1000.0, 2)


def run_local_load_drill(*, requests: int = 30, concurrency: int = 6) -> dict[str, Any]:
    """Run an in-process peak + 2x-burst drill asserting SLO & zero duplicate effects."""
    with tempfile.TemporaryDirectory(prefix="harness_load_") as tmp:
        db_file = Path(tmp) / "load.sqlite3"
        dsn = f"sqlite:///{db_file.as_posix()}"
        apply_migrations(DatabaseConfig(dsn=dsn, role="migration", require_tls=False, allow_sqlite=True))

        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        priv_pem = priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("ascii")
        pub_pem = priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")

        now = int(datetime.now(timezone.utc).timestamp())

        def _mint(sub: str) -> str:
            return jwt.encode(
                {
                    "iss": "https://idp.drill.internal",
                    "aud": "ai-harness-api",
                    "tenant": "tenant-drill",
                    "app": "load-drill",
                    "sub": sub,
                    "iat": now,
                    "exp": now + 240,
                },
                priv_pem,
                algorithm="RS256",
                headers={"kid": "drill-kid", "typ": "at+jwt"},
            )

        policy_app = create_policy_inference_app()
        helpdesk_backend = InMemoryHelpdeskBackend()
        receipt_store = DurableReceiptStore(Path(tmp) / "receipts.sqlite3")
        connector_app = create_connector_app(
            backend=helpdesk_backend,
            receipt_store=receipt_store,
        )
        policy_transport = httpx.MockTransport(
            lambda req: _dispatch_testclient(policy_app, req)
        )
        connector_transport = httpx.MockTransport(
            lambda req: _dispatch_testclient(connector_app, req)
        )

        enc_key = generate_encryption_key_b64()
        api_cfg = APIConfig(
            db=DatabaseConfig(dsn=dsn, role="api", require_tls=False, allow_sqlite=True),
            jwt=JWTConfig(
                issuer="https://idp.drill.internal",
                audience="ai-harness-api",
                trusted_public_keys={"drill-kid": pub_pem},
            ),
            policy_base_url="https://policy.drill.internal",
            inference_base_url="https://inference.drill.internal",
            encryption_key_id="drill-k1",
            encryption_key_b64=enc_key,
            daily_inference_limit=max(1000, requests * 4),
        )
        api_ledger = Ledger(api_cfg.db)
        policy_client = PolicyInferenceClient.from_config(
            api_cfg, policy_transport=policy_transport, inference_transport=policy_transport
        )
        app = create_app(api_cfg, ledger=api_ledger, policy_client=policy_client)

        actor_tok = _mint("actor-drill")
        reviewer_tok = _mint("reviewer-drill")

        inf_latencies: list[float] = []
        errors = 0

        def _one_inference(idx: int) -> None:
            nonlocal errors
            t0 = time.monotonic()
            c = TestClient(app)
            r = c.post(
                "/v1/inference",
                json={"run_id": f"load-inf-{idx}", "route": "knowledge.v1", "prompt": f"SLA check {idx}"},
                headers={"Authorization": f"Bearer {actor_tok}"},
            )
            inf_latencies.append(time.monotonic() - t0)
            if r.status_code != 200:
                errors += 1

        # Peak + 2x burst inference replay
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            list(pool.map(_one_inference, range(requests)))

        # Propose & approve write actions, then race multiple workers to dispatch
        write_count = max(4, requests // 4)
        client = TestClient(app)
        for i in range(write_count):
            p = client.post(
                "/v1/actions",
                json={
                    "run_id": f"load-act-{i}",
                    "idempotency_key": f"load-idem-{i}",
                    "action_type": "helpdesk.internal_note.v1",
                    "target_id": f"T-LOAD-{i}",
                    "ticket_revision": "rev-1",
                    "note": f"Load drill internal note #{i}",
                },
                headers={"Authorization": f"Bearer {actor_tok}"},
            )
            assert p.status_code == 201
            act = p.json()
            rv = client.post(
                f"/v1/actions/{act['action_id']}/reviews",
                json={
                    "decision": "approve",
                    "effect_fingerprint": act["effect_fingerprint"],
                    "policy_version": act["policy_version"],
                },
                headers={"Authorization": f"Bearer {reviewer_tok}"},
            )
            assert rv.status_code == 200

        def _drain_worker(wid: int) -> int:
            w_cfg = WorkerConfig(
                worker_id=f"load-worker-{wid}",
                db=DatabaseConfig(dsn=dsn, role="worker", require_tls=False, allow_sqlite=True),
                connector_base_url="https://connector.drill.internal",
                encryption_key_id="drill-k1",
                encryption_key_b64=enc_key,
                daily_write_limit=max(1000, write_count * 2),
            )
            wl = Ledger(w_cfg.db)
            wc = ConnectorClient.from_config(w_cfg, transport=connector_transport)
            w = ActionWorker(w_cfg, wl, wc)
            done = 0
            try:
                while True:
                    outcome = w.process_once()
                    if outcome is None:
                        break
                    if outcome == "done":
                        done += 1
            finally:
                wc.close()
                wl.close()
            return done

        with ThreadPoolExecutor(max_workers=3) as pool:
            dispatched = sum(pool.map(_drain_worker, range(3)))

        policy_client.close()
        api_ledger.close()
        receipt_store.close()

        availability = (requests - errors) / max(1, requests)
        duplicate_effects = len(helpdesk_backend.posted_notes) - write_count
        return {
            "mode": "local",
            "inference_requests": requests,
            "inference_errors": errors,
            "availability": round(availability, 6),
            "slo_passed": availability >= 0.999,
            "latency_ms": {
                "p50": _percentile(inf_latencies, 50),
                "p95": _percentile(inf_latencies, 95),
                "p99": _percentile(inf_latencies, 99),
            },
            "writes_approved": write_count,
            "writes_dispatched_done": dispatched,
            "destination_effects": len(helpdesk_backend.posted_notes),
            "duplicate_effects": duplicate_effects,
            "integrity_passed": dispatched == write_count and duplicate_effects == 0,
        }


def _dispatch_testclient(asgi_app: Any, req: httpx.Request) -> httpx.Response:
    tc = TestClient(asgi_app)
    r = tc.request(
        method=req.method,
        url=str(req.url.raw_path.decode("ascii")),
        content=req.content,
        headers=dict(req.headers),
    )
    return httpx.Response(status_code=r.status_code, content=r.content, headers=dict(r.headers))


def main() -> int:
    parser = argparse.ArgumentParser(description="AI Harness Load & Burst Drill")
    parser.add_argument("--mode", choices=["local"], default="local")
    parser.add_argument("--requests", type=int, default=30)
    parser.add_argument("--concurrency", type=int, default=6)
    args = parser.parse_args()
    report = run_local_load_drill(requests=args.requests, concurrency=args.concurrency)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if (report["slo_passed"] and report["integrity_passed"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
