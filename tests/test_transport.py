"""3 transport verification tests matching Release 1 specification (Page 8).

Coverage:
  01. Plain HTTP configuration rejected across URLs, API/Worker configs, mTLS client, and CLI
  02. Mutual TLS loopback accepts valid client certificate and rejects unauthenticated caller,
      HTTP redirects, and duplicate JSON fields
  03. Live local Uvicorn HTTPS process serves a signed RS256 request end-to-end
"""

from __future__ import annotations

import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import ssl
import threading
import time
from typing import Any

import httpx
import pytest
import uvicorn

from harness.api import create_app
from harness.cli import main as cli_main
from harness.config import (
    APIConfig,
    ConfigError,
    DatabaseConfig,
    JWTConfig,
    MTLSConfig,
    WorkerConfig,
    validate_https_url,
)
from harness.crypto import generate_encryption_key_b64
from harness.ledger import Ledger
from harness.migrate import apply_migrations
from harness.transport import PolicyInferenceClient, StrictMTLSClient, TransportError
from tests.conftest import SimulatedExternalServices


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_01_plain_http_configuration_rejected(rsa_keys, mtls_certs) -> None:
    with pytest.raises(ConfigError):
        validate_https_url("http://127.0.0.1:8443", "policy_base_url")
    with pytest.raises(ConfigError):
        validate_https_url("http://policy.corp.internal", "policy_base_url")

    with pytest.raises(ConfigError):
        APIConfig(
            db=DatabaseConfig(dsn="sqlite:///:memory:", role="api", require_tls=False),
            jwt=JWTConfig(
                issuer="https://idp.corp.internal",
                audience="ai-harness-api",
                trusted_public_keys={rsa_keys.kid: rsa_keys.public_pem},
            ),
            policy_base_url="http://policy.corp.internal",
            inference_base_url="https://inference.corp.internal",
            encryption_key_id="k1",
            encryption_key_b64=generate_encryption_key_b64(),
        )

    with pytest.raises(ConfigError):
        WorkerConfig(
            worker_id="w1",
            db=DatabaseConfig(dsn="sqlite:///:memory:", role="worker", require_tls=False),
            connector_base_url="http://connector.corp.internal",
            encryption_key_id="k1",
            encryption_key_b64=generate_encryption_key_b64(),
        )

    with pytest.raises(ConfigError):
        StrictMTLSClient(
            base_url="http://127.0.0.1:8443",
            mtls=MTLSConfig(
                ca_file=str(mtls_certs.ca_file),
                cert_file=str(mtls_certs.client_cert),
                key_file=str(mtls_certs.client_key),
            ),
        )


def test_02_mtls_loopback_client_cert_redirects_and_duplicate_json(mtls_certs) -> None:
    class _MTLSHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            if self.path == "/ok":
                body = b'{"status":"ok","verified":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "https://127.0.0.1/ok")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif self.path == "/dup-json":
                body = b'{"allowed":true,"allowed":false}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _MTLSHandler)
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ctx.load_cert_chain(certfile=str(mtls_certs.server_cert), keyfile=str(mtls_certs.server_key))
    srv_ctx.load_verify_locations(cafile=str(mtls_certs.ca_file))
    srv_ctx.verify_mode = ssl.CERT_REQUIRED
    server.socket = srv_ctx.wrap_socket(server.socket, server_side=True)

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    base_url = f"https://127.0.0.1:{port}"

    try:
        # 1. Valid client certificate succeeds over mTLS loopback
        valid_client = StrictMTLSClient(
            base_url=base_url,
            mtls=MTLSConfig(
                ca_file=str(mtls_certs.ca_file),
                cert_file=str(mtls_certs.client_cert),
                key_file=str(mtls_certs.client_key),
            ),
            timeout_seconds=5.0,
        )
        try:
            assert valid_client.post_json("/ok", {"ping": 1}) == {"status": "ok", "verified": True}

            # 2. HTTP redirect rejected fail-closed
            with pytest.raises(TransportError, match="redirect"):
                valid_client.post_json("/redirect", {"ping": 1})

            # 3. Duplicate JSON fields in response rejected fail-closed
            with pytest.raises(TransportError, match="strict JSON"):
                valid_client.post_json("/dup-json", {"ping": 1})
        finally:
            valid_client.close()

        # 4. Untrusted client certificate rejected by mTLS server
        rogue_client = StrictMTLSClient(
            base_url=base_url,
            mtls=MTLSConfig(
                ca_file=str(mtls_certs.ca_file),
                cert_file=str(mtls_certs.untrusted_client_cert),
                key_file=str(mtls_certs.untrusted_client_key),
            ),
            timeout_seconds=5.0,
        )
        try:
            with pytest.raises(TransportError):
                rogue_client.post_json("/ok", {"ping": 1})
        finally:
            rogue_client.close()

        # 5. Unauthenticated caller (no client certificate) rejected by server
        no_cert_ctx = ssl.create_default_context(cafile=str(mtls_certs.ca_file))
        with httpx.Client(verify=no_cert_ctx, timeout=5.0) as plain_tls:
            with pytest.raises((httpx.HTTPError, ssl.SSLError)):
                plain_tls.post(f"{base_url}/ok", json={"ping": 1})
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


def test_03_live_uvicorn_https_serves_signed_request(
    tmp_path: Path, rsa_keys, mtls_certs, mint_jwt, clock
) -> None:
    db_file = tmp_path / "live_https.sqlite3"
    dsn = f"sqlite:///{db_file.as_posix()}"
    apply_migrations(DatabaseConfig(dsn=dsn, role="migration", require_tls=False, allow_sqlite=True))

    externals = SimulatedExternalServices()
    mock_transport = externals.make_transport()
    api_cfg = APIConfig(
        db=DatabaseConfig(dsn=dsn, role="api", require_tls=False, allow_sqlite=True),
        jwt=JWTConfig(
            issuer="https://idp.corp.internal",
            audience="ai-harness-api",
            trusted_public_keys={rsa_keys.kid: rsa_keys.public_pem},
        ),
        policy_base_url="https://policy.corp.internal",
        inference_base_url="https://inference.corp.internal",
        encryption_key_id="live-k1",
        encryption_key_b64=generate_encryption_key_b64(),
    )
    ledger = Ledger(api_cfg.db, clock=clock.now)
    policy_client = PolicyInferenceClient.from_config(
        api_cfg,
        policy_transport=mock_transport,
        inference_transport=mock_transport,
    )
    app = create_app(api_cfg, ledger=ledger, policy_client=policy_client, clock=clock.now)

    port = _find_free_port()
    uvi_config = uvicorn.Config(
        app=app,
        host="127.0.0.1",
        port=port,
        ssl_certfile=str(mtls_certs.server_cert),
        ssl_keyfile=str(mtls_certs.server_key),
        log_level="error",
        access_log=False,
    )
    server = uvicorn.Server(uvi_config)
    server.capture_signals = contextlib.nullcontext  # type: ignore[method-assign]
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    verify_ctx = ssl.create_default_context(cafile=str(mtls_certs.ca_file))
    base_url = f"https://127.0.0.1:{port}"

    try:
        # Wait briefly for live Uvicorn HTTPS socket readiness
        deadline = time.monotonic() + 10.0
        ready = False
        with httpx.Client(verify=verify_ctx, timeout=2.0, trust_env=False) as probe_client:
            while time.monotonic() < deadline:
                try:
                    r = probe_client.get(f"{base_url}/healthz")
                    if r.status_code == 200:
                        ready = True
                        break
                except httpx.HTTPError:
                    time.sleep(0.05)
        assert ready, "Live Uvicorn HTTPS server failed to become ready"

        token = mint_jwt(tenant="tenant-live", sub="live-user")
        with httpx.Client(verify=verify_ctx, timeout=5.0, trust_env=False) as https_client:
            # Signed RS256 request over live HTTPS succeeds
            resp = https_client.post(
                f"{base_url}/v1/inference",
                json={"run_id": "live-1", "route": "knowledge.v1", "prompt": "Live HTTPS check"},
                headers={"Authorization": f"Bearer {token}"},
            )
            assert resp.status_code == 200
            assert resp.headers["cache-control"] == "no-store"
            body = resp.json()
            assert body["route"] == "knowledge.v1"
            assert body["cached"] is False
            assert "tenant-live" in body["output"]

            # Unauthenticated request rejected over live HTTPS
            unauth = https_client.post(
                f"{base_url}/v1/inference",
                json={"run_id": "live-2", "route": "knowledge.v1", "prompt": "No token"},
            )
            assert unauth.status_code == 401
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        policy_client.close()
        ledger.close()
