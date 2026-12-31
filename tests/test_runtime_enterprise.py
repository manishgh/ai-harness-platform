"""Enterprise runtime readiness tests: pooling options, live JWKS rotation,
encryption key rotation across API+Worker, API internal Prometheus /metrics,
allowlist structured JSON logging, K8s metrics/DB-CA rendering, and OTel redaction.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from fastapi.testclient import TestClient
import httpx
import jwt
import yaml

from harness.api import APIMetricsServer, create_app
from harness.auth import AuthError, JWKSRefresher, JWTAuthenticator
from harness.config import APIConfig, DatabaseConfig, JWTConfig, WorkerConfig
from harness.crypto import generate_encryption_key_b64
from harness.deploy_render import render_manifests, validate_site_config
from harness.ledger import Ledger
from harness.logging_utils import format_log_record
from harness.migrate import apply_migrations
from harness.transport import ConnectorClient, PolicyInferenceClient
from harness.worker import ActionWorker
from tests.conftest import SimulatedExternalServices, generate_rsa_keypair

REPO_ROOT = Path(__file__).resolve().parents[1]


def _b64u_uint(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def test_postgres_pool_and_session_timeout_options() -> None:
    db = DatabaseConfig(
        dsn="postgresql://harness_api:pw@pg.corp.internal:5432/harness?sslmode=verify-full",
        role="api",
        connect_timeout_seconds=3,
        statement_timeout_ms=5000,
        lock_timeout_ms=2000,
        idle_in_transaction_session_timeout_ms=10000,
        pool_min_size=2,
        pool_max_size=12,
        require_tls=True,
        allow_sqlite=False,
    )
    ledger = Ledger(db)
    opts = ledger._postgres_session_options()
    assert "-c statement_timeout=5000" in opts
    assert "-c lock_timeout=2000" in opts
    assert "-c idle_in_transaction_session_timeout=10000" in opts


def test_live_jwks_rotation_and_fail_safe_retention(clock) -> None:
    k1 = generate_rsa_keypair("kid-1")
    k2 = generate_rsa_keypair("kid-2")

    auth = JWTAuthenticator(
        JWTConfig(
            issuer="https://idp.corp.internal",
            audience="ai-harness-api",
            trusted_public_keys={k1.kid: k1.public_pem},
            jwks_url="https://idp.corp.internal/.well-known/jwks.json",
            jwks_refresh_seconds=60,
        ),
        clock=clock.epoch,
    )

    pub2 = load_pem_public_key(k2.public_pem.encode("ascii"))
    assert isinstance(pub2, rsa.RSAPublicKey)
    nums2 = pub2.public_numbers()
    jwks_payload: dict[str, Any] = {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": k2.kid,
                "n": _b64u_uint(nums2.n),
                "e": _b64u_uint(nums2.e),
            }
        ]
    }

    now = int(clock.epoch())
    tok2 = jwt.encode(
        {
            "iss": "https://idp.corp.internal",
            "aud": "ai-harness-api",
            "tenant": "t1",
            "app": "a1",
            "sub": "u1",
            "iat": now,
            "exp": now + 120,
        },
        k2.private_pem,
        algorithm="RS256",
        headers={"kid": k2.kid, "typ": "at+jwt"},
    )

    # Before rotation, kid-2 is rejected
    try:
        auth.verify_token(tok2)
        raise AssertionError("Expected unknown_kid before rotation")
    except AuthError as exc:
        assert exc.code == "unknown_kid"

    # Transient fetch error retains last-known-good kid-1
    bad_refresher = JWKSRefresher(auth, lambda: (_ for _ in ()).throw(RuntimeError("network down")))
    assert bad_refresher.refresh_once() is False
    assert auth.trusted_kids == ("kid-1",)

    # Successful refresh atomically swaps to kid-2
    good_refresher = JWKSRefresher(auth, lambda: jwks_payload)
    assert good_refresher.refresh_once() is True
    assert auth.trusted_kids == ("kid-2",)
    principal = auth.verify_token(tok2)
    assert principal.kid == "kid-2" and principal.tenant == "t1"


def test_zero_downtime_encryption_key_rotation_across_api_and_worker(
    tmp_path: Path, rsa_keys, mint_jwt, clock
) -> None:
    db_file = tmp_path / "rotate.sqlite3"
    dsn = f"sqlite:///{db_file.as_posix()}"
    apply_migrations(DatabaseConfig(dsn=dsn, role="migration", require_tls=False, allow_sqlite=True))

    key_v1 = generate_encryption_key_b64()
    key_v2 = generate_encryption_key_b64()
    externals = SimulatedExternalServices()
    mock_transport = externals.make_transport()

    # Phase 1: API proposes action under key k1
    api_v1_cfg = APIConfig(
        db=DatabaseConfig(dsn=dsn, role="api", require_tls=False, allow_sqlite=True),
        jwt=JWTConfig(
            issuer="https://idp.corp.internal",
            audience="ai-harness-api",
            trusted_public_keys={rsa_keys.kid: rsa_keys.public_pem},
        ),
        policy_base_url="https://policy.corp.internal",
        inference_base_url="https://inference.corp.internal",
        encryption_key_id="k1",
        encryption_key_b64=key_v1,
    )
    app_v1 = create_app(
        api_v1_cfg,
        ledger=Ledger(api_v1_cfg.db, clock=clock.now),
        policy_client=PolicyInferenceClient.from_config(
            api_v1_cfg, policy_transport=mock_transport, inference_transport=mock_transport
        ),
        clock=clock.now,
    )
    c1 = TestClient(app_v1)
    prop = c1.post(
        "/v1/actions",
        json={
            "run_id": "rot-1",
            "idempotency_key": "rot-idem-1",
            "action_type": "helpdesk.internal_note.v1",
            "target_id": "T-ROT-1",
            "ticket_revision": "rev-1",
            "note": "Encrypted under key k1 before rotation",
        },
        headers={"Authorization": f"Bearer {mint_jwt(sub='actor-1')}"},
    ).json()

    # Phase 2: Rotate active key to k2 while keeping k1 in previous_encryption_keys
    api_v2_cfg = APIConfig(
        db=DatabaseConfig(dsn=dsn, role="api", require_tls=False, allow_sqlite=True),
        jwt=api_v1_cfg.jwt,
        policy_base_url="https://policy.corp.internal",
        inference_base_url="https://inference.corp.internal",
        encryption_key_id="k2",
        encryption_key_b64=key_v2,
        previous_encryption_keys={"k1": key_v1},
    )
    app_v2 = create_app(
        api_v2_cfg,
        ledger=Ledger(api_v2_cfg.db, clock=clock.now),
        policy_client=PolicyInferenceClient.from_config(
            api_v2_cfg, policy_transport=mock_transport, inference_transport=mock_transport
        ),
        clock=clock.now,
    )
    c2 = TestClient(app_v2)

    # Reviewer inspects and approves action encrypted under k1 using rotated API (k2 + prev k1)
    insp = c2.get(
        f"/v1/actions/{prop['action_id']}",
        headers={"Authorization": f"Bearer {mint_jwt(sub='reviewer-1')}"},
    )
    assert insp.status_code == 200
    assert insp.json()["note"] == "Encrypted under key k1 before rotation"

    rev = c2.post(
        f"/v1/actions/{prop['action_id']}/reviews",
        json={
            "decision": "approve",
            "effect_fingerprint": prop["effect_fingerprint"],
            "policy_version": prop["policy_version"],
        },
        headers={"Authorization": f"Bearer {mint_jwt(sub='reviewer-1')}"},
    )
    assert rev.status_code == 200

    # Rotated worker (active k2 + prev k1) decrypts and dispatches seamlessly
    worker_v2_cfg = WorkerConfig(
        worker_id="worker-rot",
        db=DatabaseConfig(dsn=dsn, role="worker", require_tls=False, allow_sqlite=True),
        connector_base_url="https://connector.corp.internal",
        encryption_key_id="k2",
        encryption_key_b64=key_v2,
        previous_encryption_keys={"k1": key_v1},
        daily_write_limit=10,
    )
    worker = ActionWorker(
        worker_v2_cfg,
        Ledger(worker_v2_cfg.db, clock=clock.now),
        ConnectorClient.from_config(worker_v2_cfg, transport=mock_transport),
        clock=clock.now,
    )
    assert worker.process_once() == "done"
    assert externals.execute_calls[0]["note"] == "Encrypted under key k1 before rotation"


def test_api_metrics_server_structured_logging_and_k8s_db_ca(harness_env, mint_jwt) -> None:
    stack = harness_env()
    client = TestClient(stack["app"])

    # Structured JSON log strictly drops prompt, note, token, and authorization fields
    line = format_log_record(
        role="api",
        level="INFO",
        event="inference.released",
        fields={
            "tenant": "t-1",
            "run_id": "run-1",
            "status_code": 200,
            "prompt": "TOP_SECRET_PROMPT",
            "note": "TOP_SECRET_NOTE",
            "authorization": "Bearer eyJsecret",
        },
    )
    parsed_log = json.loads(line)
    assert parsed_log["tenant"] == "t-1" and parsed_log["status_code"] == 200
    assert "TOP_SECRET_PROMPT" not in line
    assert "TOP_SECRET_NOTE" not in line
    assert "eyJsecret" not in line

    # Exercise inference then scrape internal API metrics server
    r = client.post(
        "/v1/inference",
        json={"run_id": "met-1", "route": "knowledge.v1", "prompt": "SECRET_PROMPT_METRICS_CHECK"},
        headers={"Authorization": f"Bearer {mint_jwt()}"},
    )
    assert r.status_code == 200

    api_metrics = APIMetricsServer(stack["app"], host="127.0.0.1", port=0)
    api_metrics.start()
    try:
        host, port = api_metrics.server_address
        m = httpx.get(f"http://{host}:{port}/metrics", timeout=5.0)
        assert m.status_code == 200
        assert "harness_http_requests_total" in m.text
        assert "harness_http_request_timeouts_total" in m.text
        assert "harness_policy_denials_total" in m.text
        assert "harness_audit_write_failures_total" in m.text
        assert "SECRET_PROMPT_METRICS_CHECK" not in m.text
    finally:
        api_metrics.stop()

    # K8s renderer exposes API metrics port 9109 + netpol_api scrape rule + DB CA mount
    site = validate_site_config(
        {
            "namespace": "ai-harness",
            "image": "registry.corp.internal/platform/ai-harness@sha256:" + ("b" * 64),
            "policy_base_url": "https://policy.corp.internal",
            "inference_base_url": "https://inference.corp.internal",
            "connector_base_url": "https://connector.corp.internal",
            "postgres_host": "pg.corp.internal",
            "api_secret_name": "harness-api-secrets",
            "worker_secret_name": "harness-worker-secrets",
            "migration_secret_name": "harness-migration-secrets",
            "db_ca_secret_name": "harness-db-ca",
            "database_cidrs": ["10.20.0.10/32"],
            "policy_inference_cidrs": ["10.20.1.10/32"],
            "connector_cidrs": ["10.20.2.10/32"],
            "gateway_selector": {
                "namespace": "ingress-gateway",
                "matchLabels": {"app.kubernetes.io/name": "internal-gateway"},
            },
            "metrics_selector": {
                "namespace": "monitoring",
                "matchLabels": {"app.kubernetes.io/name": "prometheus"},
            },
        }
    )
    rendered = render_manifests(site)
    assert len(rendered.all_objects()) == 16
    by_key = {(o["kind"], o["metadata"]["name"]): o for o in rendered.all_objects()}

    api_netpol_ingress_ports = {
        p["port"]
        for rule in by_key[("NetworkPolicy", "harness-api-netpol")]["spec"]["ingress"]
        for p in rule["ports"]
    }
    assert {8443, 9109}.issubset(api_netpol_ingress_ports)
    assert by_key[("ConfigMap", "harness-config")]["data"]["PGSSLROOTCERT"] == "/etc/harness/db-ca/ca.crt"

    for key in (
        ("Job", "harness-db-migrate"),
        ("Deployment", "harness-api"),
        ("Deployment", "harness-worker"),
    ):
        vols = {v["name"] for v in by_key[key]["spec"]["template"]["spec"]["volumes"]}
        assert "db-ca" in vols

    # Validate deploy/otel-collector.yaml parses cleanly and configures redaction
    otel_doc = yaml.safe_load((REPO_ROOT / "deploy" / "otel-collector.yaml").read_text(encoding="utf-8"))
    assert "redaction" in otel_doc["processors"]
    assert "transform/redact_log_body" in otel_doc["processors"]
    assert otel_doc["processors"]["redaction"]["allow_all_keys"] is False


def test_api_slo_metrics_account_for_4xx_5xx_policy_denials_and_timeouts(
    harness_env, mint_jwt, clock
) -> None:
    stack = harness_env()
    client = TestClient(stack["app"])
    externals = stack["externals"]

    # 1. Policy denial -> status=403, outcome=policy_denied
    externals.allow_authorize = False
    r_deny = client.post(
        "/v1/inference",
        json={"run_id": "slo-deny", "route": "knowledge.v1", "prompt": "blocked"},
        headers={"Authorization": f"Bearer {mint_jwt()}"},
    )
    assert r_deny.status_code == 403
    externals.allow_authorize = True

    # 1b. Upstream 5xx non-timeout -> status=502, outcome=error
    externals.fail_generate = True
    r_502 = client.post(
        "/v1/inference",
        json={"run_id": "slo-502", "route": "knowledge.v1", "prompt": "fail upstream"},
        headers={"Authorization": f"Bearer {mint_jwt()}"},
    )
    assert r_502.status_code == 502
    externals.fail_generate = False

    # 2. Unauthorized write attempt -> 401 + unauthorized_write_attempts_total
    r_unauth = client.post(
        "/v1/actions",
        json={
            "run_id": "slo-unauth",
            "idempotency_key": "slo-idem-unauth",
            "action_type": "helpdesk.internal_note.v1",
            "target_id": "T-1",
            "ticket_revision": "rev-1",
            "note": "hello",
        },
    )
    assert r_unauth.status_code == 401

    # 3. Duplicate conflicting idempotency key -> 409 + duplicate_write_attempts_total
    tok = mint_jwt(sub="actor-slo")
    r_ok = client.post(
        "/v1/actions",
        json={
            "run_id": "slo-a1",
            "idempotency_key": "slo-idem-dup",
            "action_type": "helpdesk.internal_note.v1",
            "target_id": "T-1",
            "ticket_revision": "rev-1",
            "note": "first note",
        },
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert r_ok.status_code == 201
    r_dup = client.post(
        "/v1/actions",
        json={
            "run_id": "slo-a2",
            "idempotency_key": "slo-idem-dup",
            "action_type": "helpdesk.internal_note.v1",
            "target_id": "T-1",
            "ticket_revision": "rev-1",
            "note": "mutated note",
        },
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert r_dup.status_code == 409

    # 4. Upstream timeout -> status=503, outcome=timeout + harness_http_request_timeouts_total
    timeout_transport = httpx.MockTransport(
        lambda _req: (_ for _ in ()).throw(httpx.ReadTimeout("simulated timeout"))
    )
    timeout_app = create_app(
        stack["app"].state.config,
        ledger=stack["api_ledger"],
        policy_client=PolicyInferenceClient.from_config(
            stack["app"].state.config,
            policy_transport=timeout_transport,
            inference_transport=timeout_transport,
        ),
        clock=clock.now,
    )
    tc_timeout = TestClient(timeout_app)
    r_to = tc_timeout.post(
        "/v1/inference",
        json={"run_id": "slo-to", "route": "knowledge.v1", "prompt": "slow"},
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert r_to.status_code == 503
    timeout_prom = timeout_app.state.telemetry.render_prometheus()
    assert 'harness_http_requests_total{route="/v1/inference",status="503",outcome="timeout"} 1' in timeout_prom
    assert 'harness_http_request_timeouts_total{route="/v1/inference",outcome="timeout"} 1' in timeout_prom

    prom = stack["app"].state.telemetry.render_prometheus()
    assert 'harness_http_requests_total{route="/v1/inference",status="403",outcome="policy_denied"} 1' in prom
    assert 'harness_http_requests_total{route="/v1/inference",status="502",outcome="error"} 1' in prom
    assert 'harness_http_requests_total{route="/v1/actions",status="401",outcome="client_error"} 1' in prom
    assert 'harness_http_requests_total{route="/v1/actions",status="409",outcome="client_error"} 1' in prom
    assert "harness_duplicate_write_attempts_total 1" in prom
    assert "harness_unauthorized_write_attempts_total 1" in prom
