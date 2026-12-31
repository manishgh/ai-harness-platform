"""One-command end-to-end smoke test against the local Docker Compose stack.

Usage (after `docker compose up -d --build`):
  python scripts/compose_smoke.py --bootstrap-dir <extracted-bootstrap-dir> --api-url https://127.0.0.1:8443

Or run directly inside the Compose network:
  docker compose exec api python /app/scripts/compose_smoke.py --bootstrap-dir /bootstrap --api-url https://api:8443
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import ssl
import time
import uuid

import httpx
import jwt


def _mint_local_jwt(private_pem: str, *, sub: str, tenant: str = "tenant-smoke") -> str:
    now = int(datetime.now(timezone.utc).timestamp())
    return jwt.encode(
        {
            "iss": "https://idp.local.internal",
            "aud": "ai-harness-api",
            "tenant": tenant,
            "app": "compose-smoke",
            "sub": sub,
            "iat": now,
            "exp": now + 180,
        },
        private_pem,
        algorithm="RS256",
        headers={"kid": "local-kid-1", "typ": "at+jwt"},
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="End-to-end smoke test against local Docker Compose stack")
    parser.add_argument("--bootstrap-dir", type=Path, required=True, help="Path containing ca.crt and jwt_private.pem")
    parser.add_argument("--api-url", default="https://127.0.0.1:8443")
    parser.add_argument("--timeout-seconds", type=float, default=30.0)
    args = parser.parse_args()

    ca_file = args.bootstrap_dir / "ca.crt"
    priv_pem = (args.bootstrap_dir / "jwt_private.pem").read_text(encoding="utf-8")
    actor_tok = _mint_local_jwt(priv_pem, sub="smoke-actor")
    reviewer_tok = _mint_local_jwt(priv_pem, sub="smoke-reviewer")

    ctx = ssl.create_default_context(cafile=str(ca_file))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    with httpx.Client(base_url=args.api_url.rstrip("/"), verify=ctx, timeout=10.0, trust_env=False) as client:
        # 1. Health & readiness
        assert client.get("/healthz").status_code == 200
        assert client.get("/readyz").status_code == 200

        # 2. Governed inference
        inf = client.post(
            "/v1/inference",
            json={"run_id": f"smoke-{uuid.uuid4().hex[:8]}", "route": "knowledge.v1", "prompt": "Compose smoke SLA check"},
            headers={"Authorization": f"Bearer {actor_tok}"},
        )
        assert inf.status_code == 200, f"Inference failed: {inf.status_code} {inf.text}"
        assert inf.headers.get("cache-control") == "no-store"

        # 3. Propose internal note
        idem = f"smoke-idem-{uuid.uuid4().hex[:12]}"
        prop = client.post(
            "/v1/actions",
            json={
                "run_id": f"smoke-act-{uuid.uuid4().hex[:8]}",
                "idempotency_key": idem,
                "action_type": "helpdesk.internal_note.v1",
                "target_id": "TICKET-SMOKE-1",
                "ticket_revision": "rev-1",
                "note": "Verified compose smoke test internal note",
            },
            headers={"Authorization": f"Bearer {actor_tok}"},
        )
        assert prop.status_code == 201, f"Propose failed: {prop.status_code} {prop.text}"
        act = prop.json()

        # 4. Independent review approval
        insp = client.get(
            f"/v1/actions/{act['action_id']}",
            headers={"Authorization": f"Bearer {reviewer_tok}"},
        )
        assert insp.status_code == 200 and insp.json()["note"] == "Verified compose smoke test internal note"

        rev = client.post(
            f"/v1/actions/{act['action_id']}/reviews",
            json={
                "decision": "approve",
                "effect_fingerprint": act["effect_fingerprint"],
                "policy_version": act["policy_version"],
            },
            headers={"Authorization": f"Bearer {reviewer_tok}"},
        )
        assert rev.status_code == 200 and rev.json()["status"] == "queued"

        # 5. Poll until independent worker dispatches and binds receipt
        deadline = time.monotonic() + args.timeout_seconds
        final_body = None
        while time.monotonic() < deadline:
            cur = client.get(
                f"/v1/actions/{act['action_id']}",
                headers={"Authorization": f"Bearer {reviewer_tok}"},
            ).json()
            if cur["status"] == "done":
                final_body = cur
                break
            time.sleep(0.5)

        assert final_body is not None and final_body.get("receipt_id"), "Worker did not finish action within timeout"
        print(
            json.dumps(
                {
                    "smoke_passed": True,
                    "action_id": final_body["action_id"],
                    "status": final_body["status"],
                    "receipt_id": final_body["receipt_id"],
                },
                indent=2,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
