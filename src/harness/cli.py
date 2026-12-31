"""Unified CLI entrypoint for the single-image, three-role AI Harness Platform.

Subcommands:
  - api             Run the single-process HTTPS API server (requires TLS cert/key)
  - worker          Run the independent write-path worker + internal metrics server
  - migrate         Apply idempotent database schema migrations (migration role)
  - reconcile       Run read-only receipt reconciliation for unknown actions (worker role)
  - render-deploy   Validate site config and render 16 Kubernetes manifests (3 ordered lists)
  - export-openapi  Export the deterministic OpenAPI 3.1 JSON contract
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import json
import os
from pathlib import Path
import signal
import threading
from typing import Any

from harness.api import APIMetricsServer, create_app
from harness.auth import JWKSRefresher
from harness.config import (
    APIConfig,
    ConfigError,
    DatabaseConfig,
    JWTConfig,
    MTLSConfig,
    WorkerConfig,
    load_yaml_mapping,
)
from harness.crypto import generate_encryption_key_b64
from harness.deploy_render import load_site_config, render_manifests, write_rendered_manifests
from harness.ledger import Ledger
from harness.migrate import apply_migrations
from harness.transport import ConnectorClient, StrictMTLSClient
from harness.worker import ActionWorker, MetricsServer


def _require_env(name: str) -> str:
    val = os.environ.get(name, "").strip()
    if not val:
        raise ConfigError(f"Required environment variable {name!r} is missing")
    return val


def _load_mtls_from_env() -> MTLSConfig:
    return MTLSConfig(
        ca_file=_require_env("MTLS_CA_FILE"),
        cert_file=_require_env("MTLS_CERT_FILE"),
        key_file=_require_env("MTLS_KEY_FILE"),
    )


def _load_optional_json_dict(env_name: str) -> dict[str, str]:
    raw = os.environ.get(env_name, "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{env_name} must be valid JSON") from exc
    if not isinstance(parsed, dict):
        raise ConfigError(f"{env_name} must be a JSON object")
    return {str(k): str(v) for k, v in parsed.items()}


def _load_api_config(config_path: Path | None) -> APIConfig:
    if config_path is not None:
        return APIConfig.from_dict(load_yaml_mapping(config_path))

    jwks_raw = _require_env("JWT_TRUSTED_PUBLIC_KEYS_JSON")
    try:
        jwks = json.loads(jwks_raw)
    except json.JSONDecodeError as exc:
        raise ConfigError("JWT_TRUSTED_PUBLIC_KEYS_JSON must be valid JSON") from exc

    jwks_url = os.environ.get("JWT_JWKS_URL", "").strip() or None

    return APIConfig(
        db=DatabaseConfig(
            dsn=_require_env("HARNESS_DATABASE_DSN"),
            role="api",
            connect_timeout_seconds=int(os.environ.get("POSTGRES_CONNECT_TIMEOUT", "3")),
            statement_timeout_ms=int(os.environ.get("POSTGRES_STATEMENT_TIMEOUT_MS", "5000")),
            lock_timeout_ms=int(os.environ.get("POSTGRES_LOCK_TIMEOUT_MS", "2000")),
            idle_in_transaction_session_timeout_ms=int(
                os.environ.get("POSTGRES_IDLE_IN_TX_TIMEOUT_MS", "10000")
            ),
            pool_min_size=int(os.environ.get("POSTGRES_POOL_MIN_SIZE", "1")),
            pool_max_size=int(os.environ.get("POSTGRES_POOL_MAX_SIZE", "10")),
            require_tls=os.environ.get("POSTGRES_REQUIRE_TLS", "true").lower() == "true",
            allow_sqlite=os.environ.get("HARNESS_ALLOW_SQLITE", "false").lower() == "true",
        ),
        jwt=JWTConfig(
            issuer=_require_env("JWT_ISSUER"),
            audience=_require_env("JWT_AUDIENCE"),
            trusted_public_keys=jwks,
            max_lifetime_seconds=int(os.environ.get("JWT_MAX_LIFETIME_SECONDS", "300")),
            jwks_url=jwks_url,
            jwks_refresh_seconds=int(os.environ.get("JWT_JWKS_REFRESH_SECONDS", "300")),
        ),
        policy_base_url=_require_env("POLICY_BASE_URL"),
        inference_base_url=_require_env("INFERENCE_BASE_URL"),
        mtls=_load_mtls_from_env(),
        encryption_key_id=_require_env("ENCRYPTION_KEY_ID"),
        encryption_key_b64=_require_env("ENCRYPTION_KEY_B64"),
        previous_encryption_keys=_load_optional_json_dict("ENCRYPTION_PREVIOUS_KEYS_JSON"),
        daily_inference_limit=int(os.environ.get("DAILY_INFERENCE_LIMIT", "1000")),
        cache_capacity=int(os.environ.get("CACHE_CAPACITY", "0")),
        cache_ttl_seconds=int(os.environ.get("CACHE_TTL_SECONDS", "30")),
        max_output_bytes=int(os.environ.get("MAX_OUTPUT_BYTES", "65536")),
        review_window_seconds=int(os.environ.get("REVIEW_WINDOW_SECONDS", "900")),
        dispatch_window_seconds=int(os.environ.get("DISPATCH_WINDOW_SECONDS", "1800")),
        approval_signing_key_id=os.environ.get("APPROVAL_SIGNING_KEY_ID", "").strip() or None,
        approval_signing_key_b64=os.environ.get("APPROVAL_SIGNING_KEY_B64", "").strip() or None,
        mcp_enabled=os.environ.get("MCP_ENABLED", "true").lower() == "true",
        public_base_url=os.environ.get("PUBLIC_BASE_URL", "").strip() or None,
        request_timeout_seconds=float(os.environ.get("API_REQUEST_TIMEOUT_SECONDS", "10.0")),
        metrics_host=os.environ.get("API_METRICS_HOST", "127.0.0.1"),
        metrics_port=int(os.environ.get("API_METRICS_PORT", "9109")),
    )


def _load_worker_config(config_path: Path | None) -> WorkerConfig:
    if config_path is not None:
        return WorkerConfig.from_dict(load_yaml_mapping(config_path))

    return WorkerConfig(
        worker_id=os.environ.get("WORKER_ID", "harness-worker-0"),
        db=DatabaseConfig(
            dsn=_require_env("HARNESS_DATABASE_DSN"),
            role="worker",
            connect_timeout_seconds=int(os.environ.get("POSTGRES_CONNECT_TIMEOUT", "3")),
            statement_timeout_ms=int(os.environ.get("POSTGRES_STATEMENT_TIMEOUT_MS", "5000")),
            lock_timeout_ms=int(os.environ.get("POSTGRES_LOCK_TIMEOUT_MS", "2000")),
            idle_in_transaction_session_timeout_ms=int(
                os.environ.get("POSTGRES_IDLE_IN_TX_TIMEOUT_MS", "10000")
            ),
            pool_min_size=int(os.environ.get("POSTGRES_POOL_MIN_SIZE", "1")),
            pool_max_size=int(os.environ.get("POSTGRES_POOL_MAX_SIZE", "5")),
            require_tls=os.environ.get("POSTGRES_REQUIRE_TLS", "true").lower() == "true",
            allow_sqlite=os.environ.get("HARNESS_ALLOW_SQLITE", "false").lower() == "true",
        ),
        connector_base_url=_require_env("CONNECTOR_BASE_URL"),
        mtls=_load_mtls_from_env(),
        encryption_key_id=_require_env("ENCRYPTION_KEY_ID"),
        encryption_key_b64=_require_env("ENCRYPTION_KEY_B64"),
        previous_encryption_keys=_load_optional_json_dict("ENCRYPTION_PREVIOUS_KEYS_JSON"),
        daily_write_limit=int(os.environ.get("DAILY_WRITE_LIMIT", "0")),
        poll_interval_seconds=float(os.environ.get("WORKER_POLL_INTERVAL_SECONDS", "0.5")),
        stale_sending_seconds=int(os.environ.get("WORKER_STALE_SENDING_SECONDS", "90")),
        approval_verify_keys=_load_optional_json_dict("APPROVAL_VERIFY_KEYS_JSON"),
        require_approval_signature=os.environ.get("REQUIRE_APPROVAL_SIGNATURE", "false").lower() == "true",
        worker_concurrency=int(os.environ.get("WORKER_CONCURRENCY", "6")),
        connector_max_writes_per_second=float(os.environ.get("CONNECTOR_MAX_WRITES_PER_SECOND", "0")),
        listen_notifications=os.environ.get("WORKER_LISTEN_NOTIFICATIONS", "true").lower() == "true",
        metrics_host=os.environ.get("WORKER_METRICS_HOST", "127.0.0.1"),
        metrics_port=int(os.environ.get("WORKER_METRICS_PORT", "9108")),
        request_timeout_seconds=float(os.environ.get("WORKER_REQUEST_TIMEOUT_SECONDS", "15.0")),
    )


def export_openapi_schema(output_path: Path) -> dict[str, Any]:
    """Generate and write the deterministic OpenAPI 3.1 JSON contract."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    import httpx

    # Ephemeral dummy RSA key & in-memory transport solely to introspect FastAPI routes
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )

    schema_cfg = APIConfig(
        db=DatabaseConfig(dsn="sqlite:///:memory:", role="api", require_tls=False),
        jwt=JWTConfig(
            issuer="https://issuer.internal",
            audience="ai-harness-api",
            trusted_public_keys={"openapi-key": public_pem},
        ),
        policy_base_url="https://policy.internal",
        inference_base_url="https://inference.internal",
        encryption_key_id="openapi-k1",
        encryption_key_b64=generate_encryption_key_b64(),
    )

    dummy_transport = httpx.MockTransport(lambda _req: httpx.Response(503))
    from harness.transport import PolicyInferenceClient

    app = create_app(
        schema_cfg,
        policy_client=PolicyInferenceClient.from_config(
            schema_cfg,
            policy_transport=dummy_transport,
            inference_transport=dummy_transport,
        ),
    )
    try:
        schema = app.openapi()
    finally:
        app.state.policy_client.close()
        app.state.ledger.close()

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(schema, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return schema


def _cmd_api(args: argparse.Namespace) -> int:
    import uvicorn

    cfg = _load_api_config(args.config)
    ssl_certfile = args.ssl_certfile or os.environ.get("API_TLS_CERT_FILE", "").strip()
    ssl_keyfile = args.ssl_keyfile or os.environ.get("API_TLS_KEY_FILE", "").strip()
    if not ssl_certfile or not ssl_keyfile:
        raise ConfigError(
            "Plain HTTP API serving is prohibited; provide --ssl-certfile and --ssl-keyfile "
            "(or API_TLS_CERT_FILE / API_TLS_KEY_FILE)"
        )

    app = create_app(cfg)
    metrics_server = APIMetricsServer(app, host=cfg.metrics_host, port=cfg.metrics_port)
    metrics_server.start()

    jwks_refresher: JWKSRefresher | None = None
    jwks_client: StrictMTLSClient | None = None
    if cfg.jwt.jwks_url and cfg.mtls is not None:
        from urllib.parse import urlsplit

        parsed_jwks = urlsplit(cfg.jwt.jwks_url)
        jwks_origin = f"https://{parsed_jwks.netloc}"
        jwks_path = parsed_jwks.path or "/.well-known/jwks.json"
        jwks_client = StrictMTLSClient(
            base_url=jwks_origin,
            mtls=cfg.mtls,
            timeout_seconds=cfg.request_timeout_seconds,
        )
        jwks_refresher = JWKSRefresher(
            app.state.authenticator,
            lambda: jwks_client.get_json(jwks_path),
            refresh_interval_seconds=float(cfg.jwt.jwks_refresh_seconds),
        )
        jwks_refresher.start()
        if hasattr(signal, "SIGHUP"):
            signal.signal(signal.SIGHUP, lambda _s, _f: jwks_refresher.refresh_once())

    host = args.host or os.environ.get("API_BIND_HOST", "127.0.0.1")
    port = args.port or int(os.environ.get("API_BIND_PORT", "8443"))
    try:
        uvicorn.run(
            app,
            host=host,
            port=port,
            workers=1,
            ssl_certfile=ssl_certfile,
            ssl_keyfile=ssl_keyfile,
            access_log=False,
        )
    finally:
        if jwks_refresher is not None:
            jwks_refresher.stop()
        if jwks_client is not None:
            jwks_client.close()
        metrics_server.stop()
        app.state.policy_client.close()
        app.state.ledger.close()
    return 0


def _cmd_worker(args: argparse.Namespace) -> int:
    cfg = _load_worker_config(args.config)
    ledger = Ledger(cfg.db)
    metrics_dsn = os.environ.get("HARNESS_METRICS_DATABASE_DSN", "").strip()
    metrics_ledger: Ledger | None = None
    if metrics_dsn:
        metrics_ledger = Ledger(
            DatabaseConfig(
                dsn=metrics_dsn,
                role="metrics",
                connect_timeout_seconds=cfg.db.connect_timeout_seconds,
                statement_timeout_ms=cfg.db.statement_timeout_ms,
                require_tls=cfg.db.require_tls,
                allow_sqlite=cfg.db.allow_sqlite,
            )
        )
    connector = ConnectorClient.from_config(cfg)
    worker = ActionWorker(cfg, ledger, connector, metrics_ledger=metrics_ledger)
    metrics_server = MetricsServer(worker, host=cfg.metrics_host, port=cfg.metrics_port)
    stop_event = threading.Event()

    def _handle_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    metrics_server.start()
    try:
        worker.run_forever(stop_event=stop_event)
    finally:
        metrics_server.stop()
        connector.close()
        if metrics_ledger is not None:
            metrics_ledger.close()
        ledger.close()
    return 0


def _cmd_migrate(args: argparse.Namespace) -> int:
    dsn = args.dsn or _require_env("HARNESS_DATABASE_DSN")
    db_cfg = DatabaseConfig(
        dsn=dsn,
        role="migration",
        connect_timeout_seconds=int(os.environ.get("POSTGRES_CONNECT_TIMEOUT", "3")),
        statement_timeout_ms=int(os.environ.get("POSTGRES_STATEMENT_TIMEOUT_MS", "5000")),
        require_tls=not args.no_tls,
        allow_sqlite=args.no_tls or os.environ.get("HARNESS_ALLOW_SQLITE", "false").lower() == "true",
    )
    applied = apply_migrations(db_cfg, schema_path=args.schema)
    print(json.dumps({"applied": applied}))
    return 0


def _cmd_reconcile(args: argparse.Namespace) -> int:
    cfg = _load_worker_config(args.config)
    ledger = Ledger(cfg.db)
    connector = ConnectorClient.from_config(cfg)
    worker = ActionWorker(cfg, ledger, connector)
    try:
        summary = worker.reconcile_unknown(action_id=args.action_id)
    finally:
        connector.close()
        ledger.close()
    print(json.dumps(summary, sort_keys=True))
    return 0


def _cmd_render_deploy(args: argparse.Namespace) -> int:
    site = load_site_config(args.site)
    rendered = render_manifests(site)
    paths = write_rendered_manifests(rendered, args.out)
    print(
        json.dumps(
            {
                "objects": len(rendered.all_objects()),
                "files": [str(p) for p in paths],
            },
            sort_keys=True,
        )
    )
    return 0


def _cmd_export_openapi(args: argparse.Namespace) -> int:
    export_openapi_schema(args.out)
    print(json.dumps({"written": str(args.out)}))
    return 0


def _cmd_audit_export(args: argparse.Namespace) -> int:
    from dataclasses import asdict

    from harness.audit_ops import LocalWormDirectorySink, export_audit_batch

    dsn = args.dsn or _require_env("HARNESS_DATABASE_DSN")
    db_cfg = DatabaseConfig(
        dsn=dsn,
        role="api",
        require_tls=not args.no_tls,
        allow_sqlite=args.no_tls or os.environ.get("HARNESS_ALLOW_SQLITE", "false").lower() == "true",
    )
    ledger = Ledger(db_cfg)
    sink = LocalWormDirectorySink(args.out)
    try:
        manifest = export_audit_batch(
            ledger,
            sink,
            since_event_id=args.since_event_id,
            limit=args.limit,
            prev_manifest_sha256=args.prev_hash,
        )
    finally:
        ledger.close()
    print(json.dumps(asdict(manifest) if manifest else {"exported": 0}, sort_keys=True))
    return 0


def _cmd_verify_worm(args: argparse.Namespace) -> int:
    from harness.audit_ops import verify_worm_chain

    report = verify_worm_chain(args.dir)
    print(json.dumps(report, sort_keys=True))
    return 0


def _cmd_runtime_control(args: argparse.Namespace) -> int:
    dsn = args.dsn or _require_env("HARNESS_DATABASE_DSN")
    db_cfg = DatabaseConfig(
        dsn=dsn,
        role="migration",
        require_tls=not args.no_tls,
        allow_sqlite=args.no_tls or os.environ.get("HARNESS_ALLOW_SQLITE", "false").lower() == "true",
    )
    ledger = Ledger(db_cfg)
    try:
        ctrl = ledger.set_runtime_controls(
            intake_enabled=args.intake_enabled,
            dispatch_enabled=args.dispatch_enabled,
            reason=args.reason,
            updated_by=args.operator,
        )
    finally:
        ledger.close()
    print(
        json.dumps(
            {
                "intake_enabled": ctrl.intake_enabled,
                "dispatch_enabled": ctrl.dispatch_enabled,
                "reason": ctrl.reason,
                "updated_by": ctrl.updated_by,
            },
            sort_keys=True,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="harness",
        description="AI Harness Platform (Release 1) - API, Worker, Migration & Tooling CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_api = sub.add_parser("api", help="Run the single-process HTTPS API server")
    p_api.add_argument("--config", type=Path, default=None, help="Path to API YAML config")
    p_api.add_argument("--host", type=str, default=None)
    p_api.add_argument("--port", type=int, default=None)
    p_api.add_argument("--ssl-certfile", type=str, default=None)
    p_api.add_argument("--ssl-keyfile", type=str, default=None)
    p_api.set_defaults(func=_cmd_api)

    p_worker = sub.add_parser("worker", help="Run the independent action dispatch worker")
    p_worker.add_argument("--config", type=Path, default=None, help="Path to Worker YAML config")
    p_worker.set_defaults(func=_cmd_worker)

    p_migrate = sub.add_parser("migrate", help="Apply idempotent database schema migrations")
    p_migrate.add_argument("--dsn", type=str, default=None, help="Database DSN (migration role)")
    p_migrate.add_argument("--schema", type=Path, default=None, help="Path to schema SQL file")
    p_migrate.add_argument("--no-tls", action="store_true", help="Disable TLS requirement (local SQLite only)")
    p_migrate.set_defaults(func=_cmd_migrate)

    p_reconcile = sub.add_parser(
        "reconcile",
        help="Reconcile unknown action receipts via read-only connector status checks",
    )
    p_reconcile.add_argument("--config", type=Path, default=None, help="Path to Worker YAML config")
    p_reconcile.add_argument("--action-id", type=str, default=None, help="Optional single action_id")
    p_reconcile.set_defaults(func=_cmd_reconcile)

    p_render = sub.add_parser(
        "render-deploy",
        help="Validate site config and render 16 Kubernetes objects as 3 ordered lists",
    )
    p_render.add_argument("--site", type=Path, required=True, help="Site YAML config path")
    p_render.add_argument("--out", type=Path, required=True, help="Output directory")
    p_render.set_defaults(func=_cmd_render_deploy)

    p_openapi = sub.add_parser(
        "export-openapi",
        help="Export the OpenAPI 3.1 JSON contract for the 4 HTTPS operations",
    )
    p_openapi.add_argument(
        "--out",
        type=Path,
        default=Path("docs/openapi.json"),
        help="Output JSON path (default: docs/openapi.json)",
    )
    p_openapi.set_defaults(func=_cmd_export_openapi)

    p_audit = sub.add_parser("audit-export", help="Export append-only audit_events to a WORM hash-chained archive")
    p_audit.add_argument("--dsn", type=str, default=None)
    p_audit.add_argument("--out", type=Path, required=True)
    p_audit.add_argument("--since-event-id", type=int, default=0)
    p_audit.add_argument("--limit", type=int, default=10000)
    p_audit.add_argument("--prev-hash", type=str, default=None)
    p_audit.add_argument("--no-tls", action="store_true")
    p_audit.set_defaults(func=_cmd_audit_export)

    p_worm = sub.add_parser("verify-worm", help="Verify SHA-256 integrity of a WORM audit archive directory")
    p_worm.add_argument("--dir", type=Path, required=True)
    p_worm.set_defaults(func=_cmd_verify_worm)

    for cmd_name, help_text, intake_val, dispatch_val in (
        ("pause-intake", "Pause new action proposals (HTTP 429) without affecting queued actions", False, None),
        ("resume-intake", "Resume accepting new action proposals", True, None),
        ("pause-dispatch", "Pause worker claims without blocking queued actions", None, False),
        ("resume-dispatch", "Resume worker action claiming and dispatch", None, True),
    ):
        p_ctl = sub.add_parser(cmd_name, help=help_text)
        p_ctl.add_argument("--dsn", type=str, default=None)
        p_ctl.add_argument("--reason", type=str, default=cmd_name)
        p_ctl.add_argument("--operator", type=str, default="operator")
        p_ctl.add_argument("--no-tls", action="store_true")
        p_ctl.set_defaults(
            func=_cmd_runtime_control,
            intake_enabled=intake_val,
            dispatch_enabled=dispatch_val,
        )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
