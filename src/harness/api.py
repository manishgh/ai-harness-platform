"""FastAPI HTTPS application for the AI Harness Platform (Release 1).

Exposes the four language-independent HTTPS operations plus health probes:
  - POST /v1/inference
  - POST /v1/actions
  - GET  /v1/actions/{action_id}
  - POST /v1/actions/{action_id}/reviews
  - GET  /healthz   (liveness, independent of database readiness)
  - GET  /readyz    (readiness, verifies ledger connectivity)

Enforces:
  - 32 KiB maximum request body size and duplicate-key strict JSON parsing
  - RFC 8725 RS256 JWT authentication and duplicate identity header rejection
  - Buffered inference responses with fresh output release authorization on
    both cache hits and misses, requiring matching policy_version
  - Transactional audit persistence prior to returning protected results
  - Cache-Control: no-store on all protected responses
  - Zero prompts, raw notes, or secrets in error responses or telemetry
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import threading
import time
from typing import Any, TypeVar
import uuid

import anyio
from fastapi import Depends, FastAPI, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ValidationError
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from harness.auth import AuthError, JWTAuthenticator, Principal, extract_bearer_token
from harness.cache import BoundedExactCache, CachedInference
from harness.config import APIConfig, ConfigError
from harness.crypto import (
    ApprovalSigner,
    CryptoError,
    Ed25519ApprovalSigner,
    NoteCipher,
    build_note_aad,
    compute_effect_fingerprint,
)
from harness.ledger import (
    ActionRecord,
    AuditWriteError,
    ConflictError,
    Ledger,
    LedgerError,
    NotFoundError,
    QuotaExceededError,
    SelfReviewError,
    format_utc_timestamp,
)
from harness.logging_utils import configure_structured_logging, log_event
from harness.mcp import build_oauth_protected_resource_metadata, handle_mcp_jsonrpc
from harness.models import (
    ActionInspectionResponse,
    ActionListResponse,
    ActionProposalRequest,
    ActionProposalResponse,
    ActionResolveRequest,
    ActionResolveResponse,
    ActionReviewRequest,
    ActionReviewResponse,
    ActionStatus,
    ActionSummaryItem,
    AuditEventItem,
    AuditEventListResponse,
    InferenceRequest,
    InferenceResponse,
)
from harness.strict_json import (
    MAX_REQUEST_BYTES,
    PayloadTooLargeError,
    StrictJSONError,
    loads_strict_object,
)
from harness.transport import PolicyInferenceClient, TransportError

TModel = TypeVar("TModel", bound=BaseModel)


class _BodyTooLargeError(Exception):
    """Internal sentinel raised when a streamed request body exceeds MAX_REQUEST_BYTES."""


def _normalize_metrics_route(path: str) -> str:
    """Map concrete /v1/* and /mcp paths onto bounded Prometheus route labels (zero high-cardinality IDs)."""
    if path == "/v1/inference":
        return "/v1/inference"
    if path == "/v1/actions":
        return "/v1/actions"
    if path == "/v1/audit-events":
        return "/v1/audit-events"
    if path == "/mcp":
        return "/mcp"
    if path.startswith("/v1/actions/"):
        rest = path[len("/v1/actions/") :]
        if rest.endswith("/reviews") and "/" not in rest[: -len("/reviews")]:
            return "/v1/actions/{action_id}/reviews"
        if rest.endswith("/resolve") and "/" not in rest[: -len("/resolve")]:
            return "/v1/actions/{action_id}/resolve"
        if "/" not in rest:
            return "/v1/actions/{action_id}"
    return "/v1/other"


class StrictRequestGuardMiddleware:
    """Pure ASGI middleware enforcing 32 KiB request caps and Cache-Control: no-store."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        max_request_bytes: int = MAX_REQUEST_BYTES,
        telemetry: APITelemetry | None = None,
    ) -> None:
        self._app = app
        self._max_request_bytes = max_request_bytes
        self._telemetry = telemetry

    def _record_middleware_error(self, path: str, status_code: int) -> None:
        if self._telemetry is not None and (path.startswith("/v1/") or path == "/mcp"):
            self._telemetry.record_http(_normalize_metrics_route(path), status_code, "client_error")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        path: str = scope.get("path", "")
        is_protected = path.startswith("/v1/") or path == "/mcp"

        if is_protected:
            # Check declared Content-Length headers up front (rejecting ambiguous duplicates too)
            content_lengths: list[bytes] = [
                val
                for name, val in scope.get("headers", [])
                if name.lower() == b"content-length"
            ]
            if len(content_lengths) > 1:
                self._record_middleware_error(path, 400)
                await self._send_json_error(
                    send,
                    status_code=400,
                    code="ambiguous_content_length",
                    detail="Duplicate Content-Length header rejected",
                )
                return
            if len(content_lengths) == 1:
                try:
                    declared = int(content_lengths[0].decode("ascii").strip())
                except (UnicodeDecodeError, ValueError):
                    self._record_middleware_error(path, 400)
                    await self._send_json_error(
                        send,
                        status_code=400,
                        code="invalid_content_length",
                        detail="Invalid Content-Length header",
                    )
                    return
                if declared < 0:
                    self._record_middleware_error(path, 400)
                    await self._send_json_error(
                        send,
                        status_code=400,
                        code="invalid_content_length",
                        detail="Negative Content-Length header rejected",
                    )
                    return
                if declared > self._max_request_bytes:
                    self._record_middleware_error(path, 413)
                    await self._send_json_error(
                        send,
                        status_code=413,
                        code="payload_too_large",
                        detail=f"Request body exceeds {self._max_request_bytes} byte limit",
                    )
                    return

        bytes_seen = 0
        response_started = False

        async def guarded_receive() -> Message:
            nonlocal bytes_seen
            message = await receive()
            if is_protected and message["type"] == "http.request":
                chunk = message.get("body", b"")
                bytes_seen += len(chunk)
                if bytes_seen > self._max_request_bytes:
                    raise _BodyTooLargeError()
            return message

        async def hardened_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
                if is_protected:
                    headers = [
                        (k, v)
                        for k, v in message.get("headers", [])
                        if k.lower() not in (b"cache-control", b"pragma", b"x-content-type-options")
                    ]
                    headers.append((b"cache-control", b"no-store"))
                    headers.append((b"pragma", b"no-cache"))
                    headers.append((b"x-content-type-options", b"nosniff"))
                    message = {**message, "headers": headers}
            await send(message)

        try:
            await self._app(scope, guarded_receive, hardened_send)
        except _BodyTooLargeError:
            if not response_started:
                self._record_middleware_error(path, 413)
                await self._send_json_error(
                    send,
                    status_code=413,
                    code="payload_too_large",
                    detail=f"Request body exceeds {self._max_request_bytes} byte limit",
                )

    @staticmethod
    async def _send_json_error(
        send: Send,
        *,
        status_code: int,
        code: str,
        detail: str,
    ) -> None:
        resp = JSONResponse(
            status_code=status_code,
            content={"error": code, "detail": detail},
            headers={
                "Cache-Control": "no-store",
                "Pragma": "no-cache",
                "X-Content-Type-Options": "nosniff",
            },
        )
        await resp({"type": "http"}, _empty_receive, send)


async def _empty_receive() -> Message:
    return {"type": "http.request", "body": b"", "more_body": False}


class APITelemetry:
    """Thread-safe Prometheus & numeric counters (never stores prompts, notes, or secrets)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.policy_denials: int = 0
        self.inference_requests: int = 0
        self.inference_cache_hits: int = 0
        self.inference_release_denials: int = 0
        self.action_proposals: int = 0
        self.action_reviews: int = 0
        self.duplicate_write_attempts_total: int = 0
        self.unauthorized_write_attempts_total: int = 0
        # Pre-initialized Prometheus series matching deploy/alerts.yaml
        self._http_requests: dict[tuple[str, str, str], int] = {
            ("/v1/inference", "200", "ok"): 0,
            ("/v1/inference", "403", "policy_denied"): 0,
            ("/v1/inference", "503", "error"): 0,
            ("/v1/actions", "201", "ok"): 0,
            ("/v1/actions/{action_id}", "200", "ok"): 0,
            ("/v1/actions/{action_id}/reviews", "200", "ok"): 0,
        }
        self._http_timeouts: dict[tuple[str, str], int] = {
            ("/v1/inference", "timeout"): 0,
            ("/v1/actions", "timeout"): 0,
            ("/v1/actions/{action_id}/reviews", "timeout"): 0,
        }

    def inc(self, field: str, amount: int = 1) -> None:
        with self._lock:
            setattr(self, field, getattr(self, field) + amount)

    def record_http(
        self,
        route: str,
        status_code: int,
        outcome: str = "ok",
        *,
        is_timeout: bool = False,
    ) -> None:
        key = (route, str(status_code), outcome)
        with self._lock:
            self._http_requests[key] = self._http_requests.get(key, 0) + 1
            if is_timeout:
                tkey = (route, "timeout")
                self._http_timeouts[tkey] = self._http_timeouts.get(tkey, 0) + 1

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "policy_denials": self.policy_denials,
                "inference_requests": self.inference_requests,
                "inference_cache_hits": self.inference_cache_hits,
                "inference_release_denials": self.inference_release_denials,
                "action_proposals": self.action_proposals,
                "action_reviews": self.action_reviews,
                "duplicate_write_attempts_total": self.duplicate_write_attempts_total,
                "unauthorized_write_attempts_total": self.unauthorized_write_attempts_total,
            }

    def render_prometheus(
        self,
        *,
        cache: BoundedExactCache | None = None,
        audit_write_failures: int = 0,
    ) -> str:
        """Render Prometheus text exposition matching deploy/alerts.yaml (zero PII)."""
        with self._lock:
            http_reqs = dict(self._http_requests)
            http_timeouts = dict(self._http_timeouts)
            policy_denials = self.policy_denials
            release_denials = self.inference_release_denials
            dup_writes = self.duplicate_write_attempts_total
            unauth_writes = self.unauthorized_write_attempts_total

        lines: list[str] = [
            "# HELP harness_http_requests_total Total API HTTP requests by route, status, and outcome.",
            "# TYPE harness_http_requests_total counter",
        ]
        for (route, status, outcome), count in sorted(http_reqs.items()):
            lines.append(
                f'harness_http_requests_total{{route="{route}",status="{status}",outcome="{outcome}"}} {count}'
            )

        lines.extend(
            [
                "# HELP harness_http_request_timeouts_total Total API upstream timeout failures.",
                "# TYPE harness_http_request_timeouts_total counter",
            ]
        )
        for (route, outcome), count in sorted(http_timeouts.items()):
            lines.append(
                f'harness_http_request_timeouts_total{{route="{route}",outcome="{outcome}"}} {count}'
            )

        lines.extend(
            [
                "# HELP harness_policy_denials_total Total fail-closed policy denials (tracked separately from SLO).",
                "# TYPE harness_policy_denials_total counter",
                f"harness_policy_denials_total {policy_denials}",
                "# HELP harness_inference_release_denials_total Total output release checks blocked prior to delivery.",
                "# TYPE harness_inference_release_denials_total counter",
                f"harness_inference_release_denials_total {release_denials}",
                "# HELP harness_audit_write_failures_total Total transactional audit ledger write failures.",
                "# TYPE harness_audit_write_failures_total counter",
                f"harness_audit_write_failures_total {audit_write_failures}",
                "# HELP harness_duplicate_write_attempts_total Total conflicting duplicate write proposal attempts.",
                "# TYPE harness_duplicate_write_attempts_total counter",
                f"harness_duplicate_write_attempts_total {dup_writes}",
                "# HELP harness_unauthorized_write_attempts_total Total unauthorized write or self-review attempts.",
                "# TYPE harness_unauthorized_write_attempts_total counter",
                f"harness_unauthorized_write_attempts_total {unauth_writes}",
            ]
        )

        if cache is not None:
            stats = cache.stats()
            lines.extend(
                [
                    "# HELP harness_inference_cache_hits_total Total exact-cache lookup hits.",
                    "# TYPE harness_inference_cache_hits_total counter",
                    f'harness_inference_cache_hits_total {stats["hits"]}',
                    "# HELP harness_inference_cache_misses_total Total exact-cache lookup misses.",
                    "# TYPE harness_inference_cache_misses_total counter",
                    f'harness_inference_cache_misses_total {stats["misses"]}',
                    "# HELP harness_inference_provider_calls_avoided_total True upstream provider calls avoided by cache.",
                    "# TYPE harness_inference_provider_calls_avoided_total counter",
                    f'harness_inference_provider_calls_avoided_total {stats["provider_calls_avoided"]}',
                    "# HELP harness_inference_cache_rejected_hits_total Cached hits invalidated by TTL or output release recheck.",
                    "# TYPE harness_inference_cache_rejected_hits_total counter",
                    f'harness_inference_cache_rejected_hits_total {stats["stale_or_rejected_hits"]}',
                ]
            )
        return "\n".join(lines) + "\n"


class APIMetricsServer:
    """Separate internal HTTP server exposing API /metrics, /healthz, and /readyz (default port 9109)."""

    def __init__(self, app: FastAPI, host: str = "127.0.0.1", port: int = 9109) -> None:
        self._app = app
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
        app = self._app

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/healthz":
                    body = json.dumps({"status": "ok", "role": "api"}).encode("utf-8")
                    self._send(200, "application/json", body)
                elif self.path == "/readyz":
                    if app.state.ledger.ping():
                        body = json.dumps({"status": "ready"}).encode("utf-8")
                        self._send(200, "application/json", body)
                    else:
                        body = json.dumps({"status": "not_ready"}).encode("utf-8")
                        self._send(503, "application/json", body)
                elif self.path == "/metrics":
                    text = app.state.telemetry.render_prometheus(
                        cache=app.state.cache,
                        audit_write_failures=app.state.ledger.audit_write_failures,
                    )
                    self._send(200, "text/plain; version=0.0.4; charset=utf-8", text.encode("utf-8"))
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
            name="harness-api-metrics",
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


def _error_response(status_code: int, code: str, detail: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": code, "detail": detail},
        headers={"Cache-Control": "no-store"},
    )


async def _parse_strict_body(request: Request, model_cls: type[TModel]) -> TModel | JSONResponse:
    raw = await request.body()
    try:
        parsed = loads_strict_object(raw, max_bytes=MAX_REQUEST_BYTES)
    except PayloadTooLargeError:
        return _error_response(
            413,
            "payload_too_large",
            f"Request body exceeds {MAX_REQUEST_BYTES} byte limit",
        )
    except StrictJSONError as exc:
        return _error_response(400, "invalid_json", str(exc))

    try:
        return model_cls.model_validate(parsed)
    except ValidationError as exc:
        # Emit field locations and error types only — never echo raw prompt/note input values
        sanitized = [
            {"loc": list(err.get("loc", ())), "type": err.get("type", "validation_error")}
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={"error": "validation_error", "detail": sanitized},
            headers={"Cache-Control": "no-store"},
        )


def _attach_openapi_contract(app: FastAPI) -> None:
    """Enrich FastAPI's generated OpenAPI schema with strict request models & BearerAuth."""

    def custom_openapi() -> dict[str, Any]:
        if app.openapi_schema:
            return app.openapi_schema

        from fastapi.openapi.utils import get_openapi

        schema = get_openapi(
            title=app.title,
            version=app.version,
            description=app.description,
            routes=app.routes,
        )

        components = schema.setdefault("components", {})
        schemas = components.setdefault("schemas", {})
        security_schemes = components.setdefault("securitySchemes", {})
        security_schemes["BearerRS256"] = {
            "type": "http",
            "scheme": "bearer",
            "bearerFormat": "JWT (RS256, max lifetime 300s)",
            "description": (
                "RFC 8725 RS256 signed access token with approved kid, iss, aud, "
                "tenant, app, and sub claims and maximum lifetime of 5 minutes."
            ),
        }

        request_models: dict[tuple[str, str], tuple[str, type[BaseModel]]] = {
            ("/v1/inference", "post"): ("InferenceRequest", InferenceRequest),
            ("/v1/actions", "post"): ("ActionProposalRequest", ActionProposalRequest),
            ("/v1/actions/{action_id}/reviews", "post"): (
                "ActionReviewRequest",
                ActionReviewRequest,
            ),
            ("/v1/actions/{action_id}/resolve", "post"): (
                "ActionResolveRequest",
                ActionResolveRequest,
            ),
        }

        for model_name, model_cls in (
            ("InferenceRequest", InferenceRequest),
            ("ActionProposalRequest", ActionProposalRequest),
            ("ActionReviewRequest", ActionReviewRequest),
            ("ActionResolveRequest", ActionResolveRequest),
        ):
            model_schema = model_cls.model_json_schema(ref_template="#/components/schemas/{model}")
            defs = model_schema.pop("$defs", None)
            if isinstance(defs, dict):
                schemas.update(defs)
            schemas[model_name] = model_schema

        paths = schema.get("paths", {})
        for (path_key, method), (model_name, _) in request_models.items():
            op = paths.get(path_key, {}).get(method)
            if isinstance(op, dict):
                op["requestBody"] = {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {"$ref": f"#/components/schemas/{model_name}"}
                        }
                    },
                }

        for path_key, path_item in paths.items():
            if (path_key.startswith("/v1/") or path_key == "/mcp") and isinstance(path_item, dict):
                for method_name, op in path_item.items():
                    if method_name in {"get", "post", "put", "patch", "delete"} and isinstance(op, dict):
                        op["security"] = [{"BearerRS256": []}]
                        responses = op.setdefault("responses", {})
                        responses.setdefault("401", {"description": "Invalid or missing RS256 JWT"})
                        responses.setdefault("403", {"description": "Policy or permission denial"})
                        responses.setdefault("413", {"description": "Request exceeds 32 KiB limit"})

        app.openapi_schema = schema
        return schema

    app.openapi = custom_openapi  # type: ignore[method-assign]


def create_app(
    config: APIConfig,
    *,
    ledger: Ledger | None = None,
    policy_client: PolicyInferenceClient | None = None,
    cache: BoundedExactCache | None = None,
    approval_signer: ApprovalSigner | None = None,
    clock: Callable[[], datetime] | None = None,
) -> FastAPI:
    """Construct the hardened FastAPI application (Release 1 + Release 2)."""
    if not isinstance(config, APIConfig):
        raise ConfigError("create_app requires an APIConfig instance")

    dt_clock: Callable[[], datetime] = clock or (lambda: datetime.now(timezone.utc))
    epoch_clock: Callable[[], float] = lambda: dt_clock().timestamp()

    authenticator = JWTAuthenticator(config.jwt, clock=epoch_clock)
    cipher = NoteCipher(
        config.encryption_key_id,
        config.encryption_key_b64,
        previous_keys=config.previous_encryption_keys,
    )
    active_signer: ApprovalSigner | None = approval_signer
    if active_signer is None and config.approval_signing_key_id and config.approval_signing_key_b64:
        active_signer = Ed25519ApprovalSigner(
            config.approval_signing_key_id,
            config.approval_signing_key_b64,
        )
    active_cache = cache or BoundedExactCache(
        capacity=config.cache_capacity,
        ttl_seconds=config.cache_ttl_seconds,
        clock=epoch_clock,
    )
    active_ledger = ledger or Ledger(config.db, clock=dt_clock)
    if active_ledger.role != "api":
        raise ConfigError(
            f"API application requires a Ledger with role='api' (got {active_ledger.role!r})"
        )
    active_policy_client = policy_client or PolicyInferenceClient.from_config(config)
    telemetry = APITelemetry()
    api_logger = configure_structured_logging(role="api", level=logging.INFO)

    app = FastAPI(
        title="AI Harness Platform API",
        version="2.0.0",
        description=(
            "Shared HTTPS governance API for plain LLM applications and tool-using AI agents: "
            "policy-checked inference across any LLM provider (POST /v1/inference), independently "
            "reviewed write actions with Ed25519 custody (POST /v1/actions, GET /v1/actions, "
            "POST /v1/actions/{action_id}/reviews, POST /v1/actions/{action_id}/resolve), "
            "paged append-only audit events (GET /v1/audit-events), and stateless MCP (POST /mcp)."
        ),
        docs_url=None,
        redoc_url=None,
    )
    app.add_middleware(
        StrictRequestGuardMiddleware,
        max_request_bytes=MAX_REQUEST_BYTES,
        telemetry=telemetry,
    )

    def _fail(
        route: str,
        status_code: int,
        code: str,
        detail: str,
        *,
        outcome: str | None = None,
        is_timeout: bool = False,
    ) -> JSONResponse:
        resolved_outcome = outcome
        if resolved_outcome is None:
            if is_timeout:
                resolved_outcome = "timeout"
            elif status_code >= 500:
                resolved_outcome = "error"
            else:
                resolved_outcome = "client_error"
        telemetry.record_http(route, status_code, resolved_outcome, is_timeout=is_timeout)
        return _error_response(status_code, code, detail)

    # Expose handles on app.state for inspection in tests and operations
    app.state.config = config
    app.state.authenticator = authenticator
    app.state.cipher = cipher
    app.state.ledger = active_ledger
    app.state.cache = active_cache
    app.state.policy_client = active_policy_client
    app.state.approval_signer = active_signer
    app.state.telemetry = telemetry
    app.state.logger = api_logger

    def authenticate(request: Request) -> Principal:
        token = extract_bearer_token(request.scope["headers"])
        return authenticator.verify_token(token)

    @app.exception_handler(AuthError)
    async def _auth_error_handler(request: Request, exc: AuthError) -> JSONResponse:
        path = request.url.path
        if path.startswith("/v1/") or path == "/mcp":
            telemetry.record_http(_normalize_metrics_route(path), exc.status_code, "client_error")
            if path.startswith("/v1/actions") or path == "/mcp":
                telemetry.inc("unauthorized_write_attempts_total")
        return _error_response(exc.status_code, exc.code, exc.message)

    @app.get("/healthz", tags=["probes"], summary="Liveness probe (independent of DB)")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "role": "api"}

    @app.get("/readyz", tags=["probes"], summary="Readiness probe (verifies database)")
    def readyz() -> Response:
        if active_ledger.ping():
            return JSONResponse(status_code=200, content={"status": "ready"})
        return JSONResponse(status_code=503, content={"status": "not_ready"})

    @app.post(
        "/v1/inference",
        response_model=InferenceResponse,
        tags=["inference"],
        summary="Run governed knowledge.v1 inference with buffered output release checks",
    )
    async def post_inference(
        request: Request,
        principal: Principal = Depends(authenticate),
    ) -> Response:
        route = "/v1/inference"
        telemetry.inc("inference_requests")
        parsed = await _parse_strict_body(request, InferenceRequest)
        if isinstance(parsed, JSONResponse):
            telemetry.record_http(route, parsed.status_code, "client_error")
            return parsed
        req = parsed

        def _handle_inference() -> Response:
            # Step 2: Live input & entitlement authorization (fail closed)
            try:
                authz = active_policy_client.authorize(
                    {
                        "operation": "inference",
                        "route": req.route,
                        "run_id": req.run_id,
                        "tenant": principal.tenant,
                        "app": principal.app,
                        "subject": principal.sub,
                        "prompt": req.prompt,
                    }
                )
            except TransportError as exc:
                return _fail(
                    route,
                    503,
                    "policy_unavailable",
                    "Policy authorization service is unavailable",
                    is_timeout=exc.is_timeout,
                )

            if not authz.allowed:
                telemetry.inc("policy_denials")
                try:
                    active_ledger.record_api_audit(
                        tenant=principal.tenant,
                        event_type="inference.denied",
                        outcome="denied",
                        run_id=req.run_id,
                        subject=principal.sub,
                        policy_version=authz.policy_version,
                        metadata={"route": req.route, "reason": authz.reason or "policy_denied"},
                    )
                except LedgerError:
                    pass
                return _fail(
                    route,
                    403,
                    "policy_denied",
                    authz.reason or "Inference denied by policy",
                    outcome="policy_denied",
                )

            if not (authz.provider and authz.model and authz.region and authz.data_classification):
                return _fail(
                    route,
                    503,
                    "incomplete_policy_decision",
                    "Policy decision missing required provider, model, region, or data_classification",
                )

            # Step 3: Optional bounded in-process exact cache check (off by default)
            cache_key = active_cache.make_key(
                tenant=principal.tenant,
                sub=principal.sub,
                app=principal.app,
                route=req.route,
                prompt=req.prompt,
                policy_generation=authz.policy_generation,
                cache_scope=authz.cache_scope,
            )
            cached_entry = active_cache.get(cache_key)
            is_cached = cached_entry is not None

            if cached_entry is not None:
                output_text = cached_entry.output
                provider = cached_entry.provider
                model_name = cached_entry.model
                region = cached_entry.region
            else:
                # Step 4: Atomically reserve daily per-tenant inference slot + audit event
                try:
                    active_ledger.reserve_inference_slot(
                        tenant=principal.tenant,
                        daily_limit=config.daily_inference_limit,
                        run_id=req.run_id,
                        subject=principal.sub,
                        policy_version=authz.policy_version,
                    )
                except QuotaExceededError:
                    return _fail(
                        route,
                        429,
                        "quota_exceeded",
                        "Daily per-tenant inference quota exhausted",
                    )
                except (AuditWriteError, LedgerError):
                    return _fail(
                        route,
                        503,
                        "ledger_unavailable",
                        "Unable to persist inference reservation and audit event",
                    )

                # Step 5: Generate via configured HTTPS service (no automatic retry)
                try:
                    generated = active_policy_client.generate(
                        {
                            "run_id": req.run_id,
                            "route": req.route,
                            "tenant": principal.tenant,
                            "provider": authz.provider,
                            "model": authz.model,
                            "region": authz.region,
                            "data_classification": authz.data_classification,
                            "policy_version": authz.policy_version,
                            "prompt": req.prompt,
                        }
                    )
                except TransportError as exc:
                    return _fail(
                        route,
                        502,
                        "inference_failed",
                        "Upstream inference provider call failed; reservation consumed",
                        is_timeout=exc.is_timeout,
                    )

                if len(generated.output.encode("utf-8")) > config.max_output_bytes:
                    return _fail(
                        route,
                        502,
                        "invalid_provider_output",
                        "Upstream inference output exceeded configured byte cap",
                    )
                if (
                    generated.provider != authz.provider
                    or generated.model != authz.model
                    or generated.region != authz.region
                ):
                    return _fail(
                        route,
                        502,
                        "routing_mismatch",
                        "Upstream inference response did not match policy-approved routing",
                    )

                output_text = generated.output
                provider = generated.provider
                model_name = generated.model
                region = generated.region

            # Step 6: Fresh output authorization on BOTH cache hits and misses
            try:
                release = active_policy_client.release(
                    {
                        "run_id": req.run_id,
                        "route": req.route,
                        "tenant": principal.tenant,
                        "app": principal.app,
                        "subject": principal.sub,
                        "policy_version": authz.policy_version,
                        "output": output_text,
                        "cached": is_cached,
                        "provider": provider,
                        "model": model_name,
                        "region": region,
                        "data_classification": authz.data_classification,
                    }
                )
            except TransportError as exc:
                if is_cached:
                    active_cache.record_rejected_hit(cache_key)
                return _fail(
                    route,
                    503,
                    "release_unavailable",
                    "Output release authorization service is unavailable",
                    is_timeout=exc.is_timeout,
                )

            if release.policy_version != authz.policy_version:
                telemetry.inc("inference_release_denials")
                if is_cached:
                    active_cache.record_rejected_hit(cache_key)
                try:
                    active_ledger.record_api_audit(
                        tenant=principal.tenant,
                        event_type="inference.release_blocked",
                        outcome="policy_revision_mismatch",
                        run_id=req.run_id,
                        subject=principal.sub,
                        policy_version=release.policy_version,
                        metadata={"expected_policy_version": authz.policy_version, "cached": is_cached},
                    )
                except LedgerError:
                    pass
                return _fail(
                    route,
                    409,
                    "policy_revision_changed",
                    "Policy revision changed before output release; delivery stopped",
                )

            if not release.allowed:
                telemetry.inc("policy_denials")
                telemetry.inc("inference_release_denials")
                if is_cached:
                    active_cache.record_rejected_hit(cache_key)
                try:
                    active_ledger.record_api_audit(
                        tenant=principal.tenant,
                        event_type="inference.release_blocked",
                        outcome="denied",
                        run_id=req.run_id,
                        subject=principal.sub,
                        policy_version=release.policy_version,
                        metadata={"cached": is_cached, "reason": release.reason or "release_denied"},
                    )
                except LedgerError:
                    pass
                return _fail(
                    route,
                    403,
                    "release_denied",
                    release.reason or "Output release denied by policy",
                    outcome="policy_denied",
                )

            # Record release audit BEFORE returning text to caller (fail closed on audit error)
            try:
                active_ledger.record_inference_release(
                    tenant=principal.tenant,
                    run_id=req.run_id,
                    subject=principal.sub,
                    policy_version=release.policy_version,
                    cached=is_cached,
                    provider=provider,
                    model=model_name,
                    region=region,
                )
            except (AuditWriteError, LedgerError):
                if is_cached:
                    active_cache.record_rejected_hit(cache_key)
                return _fail(
                    route,
                    503,
                    "audit_write_failed",
                    "Failed to persist release audit event; response withheld",
                )

            if is_cached:
                telemetry.inc("inference_cache_hits")
            elif cache_key is not None and active_cache.enabled:
                active_cache.put(
                    cache_key,
                    CachedInference(
                        output=output_text,
                        provider=provider,
                        model=model_name,
                        region=region,
                        policy_version=authz.policy_version,
                        policy_generation=authz.policy_generation,
                        data_classification=authz.data_classification,
                    ),
                )

            resp_model = InferenceResponse(
                run_id=req.run_id,
                route=req.route,
                output=output_text,
                policy_version=release.policy_version,
                provider=provider,
                model=model_name,
                region=region,
                data_classification=authz.data_classification,
                cached=is_cached,
            )
            telemetry.record_http(route, 200, "ok")
            log_event(
                api_logger,
                role="api",
                event="inference.released",
                tenant=principal.tenant,
                run_id=req.run_id,
                route=req.route,
                policy_version=release.policy_version,
                provider=provider,
                model=model_name,
                region=region,
                cached=is_cached,
                status_code=200,
                outcome="ok",
            )
            return JSONResponse(
                status_code=200,
                content=resp_model.model_dump(mode="json"),
                headers={"Cache-Control": "no-store"},
            )

        return await anyio.to_thread.run_sync(_handle_inference)

    def _propose_action_core(
        principal: Principal,
        req: ActionProposalRequest,
        route_label: str,
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        # Check global operational intake pause switch first (429 + Retry-After)
        try:
            controls = active_ledger.get_runtime_controls()
        except LedgerError:
            telemetry.record_http(route_label, 503, "error")
            return (
                503,
                {"error": "ledger_unavailable", "detail": "Unable to read runtime intake controls"},
                {"Cache-Control": "no-store"},
            )
        if not controls.intake_enabled:
            telemetry.record_http(route_label, 429, "client_error")
            return (
                429,
                {
                    "error": "intake_paused",
                    "detail": controls.reason or "Action proposal intake is temporarily paused by operator",
                },
                {"Cache-Control": "no-store", "Retry-After": "60"},
            )

        try:
            authz = active_policy_client.authorize(
                {
                    "operation": "action.propose",
                    "action_type": req.action_type,
                    "run_id": req.run_id,
                    "idempotency_key": req.idempotency_key,
                    "target_id": req.target_id,
                    "ticket_revision": req.ticket_revision,
                    "tenant": principal.tenant,
                    "app": principal.app,
                    "subject": principal.sub,
                }
            )
        except TransportError as exc:
            telemetry.record_http(
                route_label,
                503,
                "timeout" if exc.is_timeout else "error",
                is_timeout=exc.is_timeout,
            )
            return (
                503,
                {"error": "policy_unavailable", "detail": "Policy authorization service is unavailable"},
                {"Cache-Control": "no-store"},
            )

        if not authz.allowed:
            telemetry.inc("policy_denials")
            try:
                active_ledger.record_api_audit(
                    tenant=principal.tenant,
                    event_type="action.propose_denied",
                    outcome="denied",
                    run_id=req.run_id,
                    subject=principal.sub,
                    policy_version=authz.policy_version,
                    metadata={"action_type": req.action_type, "target_id": req.target_id},
                )
            except LedgerError:
                pass
            telemetry.record_http(route_label, 403, "policy_denied")
            return (
                403,
                {"error": "policy_denied", "detail": authz.reason or "Action proposal denied by policy"},
                {"Cache-Control": "no-store"},
            )

        try:
            fingerprint = compute_effect_fingerprint(
                tenant=principal.tenant,
                action_type=req.action_type,
                target_id=req.target_id,
                ticket_revision=req.ticket_revision,
                note=req.note,
                idempotency_key=req.idempotency_key,
            )
            action_id = f"act_{uuid.uuid4().hex}"
            aad = build_note_aad(
                principal.tenant,
                action_id=action_id,
                idempotency_key=req.idempotency_key,
            )
            encrypted_note = cipher.encrypt(req.note, aad)
        except CryptoError:
            telemetry.record_http(route_label, 500, "error")
            return (
                500,
                {"error": "crypto_error", "detail": "Failed to encrypt action payload"},
                {"Cache-Control": "no-store"},
            )

        try:
            record, created = active_ledger.propose_action(
                tenant=principal.tenant,
                idempotency_key=req.idempotency_key,
                run_id=req.run_id,
                action_type=req.action_type,
                target_id=req.target_id,
                ticket_revision=req.ticket_revision,
                encrypted_note=encrypted_note,
                effect_fingerprint=fingerprint,
                actor_sub=principal.sub,
                policy_version=authz.policy_version,
                review_window_seconds=config.review_window_seconds,
                action_id=action_id,
            )
        except ConflictError as exc:
            telemetry.inc("duplicate_write_attempts_total")
            telemetry.record_http(route_label, 409, "client_error")
            return (
                409,
                {"error": "idempotency_conflict", "detail": str(exc)},
                {"Cache-Control": "no-store"},
            )
        except (AuditWriteError, LedgerError):
            telemetry.record_http(route_label, 503, "error")
            return (
                503,
                {"error": "ledger_unavailable", "detail": "Failed to persist action proposal and audit event"},
                {"Cache-Control": "no-store"},
            )

        resp_model = ActionProposalResponse(
            action_id=record.action_id,
            idempotency_key=record.idempotency_key,
            status=record.status,
            action_type=record.action_type,
            target_id=record.target_id,
            ticket_revision=record.ticket_revision,
            actor=record.actor_sub,
            policy_version=record.policy_version,
            effect_fingerprint=record.effect_fingerprint,
            expires_at=format_utc_timestamp(record.expires_at),
            created_at=format_utc_timestamp(record.created_at),
        )
        status_code = 201 if created else 200
        telemetry.record_http(route_label, status_code, "ok")
        log_event(
            api_logger,
            role="api",
            event="action.proposed",
            tenant=principal.tenant,
            run_id=req.run_id,
            action_id=record.action_id,
            action_type=record.action_type,
            policy_version=record.policy_version,
            effect_fingerprint=record.effect_fingerprint,
            status_code=status_code,
            outcome="created" if created else "idempotent_replay",
        )
        return status_code, resp_model.model_dump(mode="json"), {"Cache-Control": "no-store"}

    def _record_to_summary(record: ActionRecord) -> ActionSummaryItem:
        return ActionSummaryItem(
            action_id=record.action_id,
            idempotency_key=record.idempotency_key,
            status=record.status,
            action_type=record.action_type,
            target_id=record.target_id,
            ticket_revision=record.ticket_revision,
            actor=record.actor_sub,
            reviewer=record.reviewer_sub,
            policy_version=record.policy_version,
            effect_fingerprint=record.effect_fingerprint,
            receipt_id=record.receipt_id,
            reason=record.reason,
            reconcile_attempts=record.reconcile_attempts,
            manual_resolver_1=record.manual_resolver_1,
            manual_resolver_2=record.manual_resolver_2,
            expires_at=format_utc_timestamp(record.expires_at),
            dispatch_expires_at=(
                format_utc_timestamp(record.dispatch_expires_at)
                if record.dispatch_expires_at is not None
                else None
            ),
            created_at=format_utc_timestamp(record.created_at),
            updated_at=format_utc_timestamp(record.updated_at),
        )

    @app.get(
        "/v1/actions",
        response_model=ActionListResponse,
        tags=["actions"],
        summary="List tenant-scoped actions with keyset pagination (Reviewer Inbox; never returns notes)",
    )
    def list_actions(
        status: ActionStatus | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        cursor: str | None = Query(default=None),
        principal: Principal = Depends(authenticate),
    ) -> Response:
        route = "/v1/actions"
        try:
            records, next_cursor = active_ledger.list_actions(
                principal.tenant,
                status=status,
                limit=limit,
                cursor=cursor,
            )
        except LedgerError as exc:
            return _fail(route, 400, "invalid_query", str(exc))

        resp_model = ActionListResponse(
            items=[_record_to_summary(r) for r in records],
            next_cursor=next_cursor,
        )
        telemetry.record_http(route, 200, "ok")
        return JSONResponse(
            status_code=200,
            content=resp_model.model_dump(mode="json"),
            headers={"Cache-Control": "no-store"},
        )

    @app.post(
        "/v1/actions",
        response_model=ActionProposalResponse,
        status_code=201,
        tags=["actions"],
        summary="Propose a helpdesk.internal_note.v1 write action for independent review",
    )
    async def post_action(
        request: Request,
        principal: Principal = Depends(authenticate),
    ) -> Response:
        route = "/v1/actions"
        telemetry.inc("action_proposals")
        parsed = await _parse_strict_body(request, ActionProposalRequest)
        if isinstance(parsed, JSONResponse):
            telemetry.record_http(route, parsed.status_code, "client_error")
            return parsed
        req = parsed

        status_code, content, hdrs = await anyio.to_thread.run_sync(
            _propose_action_core, principal, req, route
        )
        return JSONResponse(status_code=status_code, content=content, headers=hdrs)

    @app.get(
        "/v1/actions/{action_id}",
        response_model=ActionInspectionResponse,
        tags=["actions"],
        summary="Inspect a governed action proposal, decrypted note, and binding metadata",
    )
    def get_action(
        action_id: str,
        principal: Principal = Depends(authenticate),
    ) -> Response:
        route = "/v1/actions/{action_id}"
        try:
            record = active_ledger.get_action(principal.tenant, action_id)
        except NotFoundError:
            return _fail(route, 404, "not_found", "Action not found")
        except LedgerError:
            return _fail(route, 503, "ledger_unavailable", "Unable to read action state")

        if record.encrypted_note.startswith("shredded:"):
            plaintext_note = "[REDACTED: SHREDDED PER RETENTION POLICY]"
        else:
            try:
                aad = build_note_aad(
                    record.tenant,
                    action_id=record.action_id,
                    idempotency_key=record.idempotency_key,
                )
                plaintext_note = cipher.decrypt(record.encrypted_note, aad)
            except CryptoError:
                return _fail(route, 500, "crypto_error", "Failed to decrypt action note")

        resp_model = ActionInspectionResponse(
            action_id=record.action_id,
            idempotency_key=record.idempotency_key,
            status=record.status,
            action_type=record.action_type,
            target_id=record.target_id,
            ticket_revision=record.ticket_revision,
            note=plaintext_note,
            actor=record.actor_sub,
            reviewer=record.reviewer_sub,
            policy_version=record.policy_version,
            effect_fingerprint=record.effect_fingerprint,
            receipt_id=record.receipt_id,
            reason=record.reason,
            expires_at=format_utc_timestamp(record.expires_at),
            created_at=format_utc_timestamp(record.created_at),
            updated_at=format_utc_timestamp(record.updated_at),
        )
        telemetry.record_http(route, 200, "ok")
        log_event(
            api_logger,
            role="api",
            event="action.inspected",
            tenant=principal.tenant,
            action_id=record.action_id,
            status=record.status.value,
            status_code=200,
            outcome="ok",
        )
        return JSONResponse(
            status_code=200,
            content=resp_model.model_dump(mode="json"),
            headers={"Cache-Control": "no-store"},
        )

    @app.post(
        "/v1/actions/{action_id}/reviews",
        response_model=ActionReviewResponse,
        tags=["actions"],
        summary="Submit an independent approval or rejection bound to fingerprint and policy version",
    )
    async def post_action_review(
        action_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
    ) -> Response:
        route = "/v1/actions/{action_id}/reviews"
        telemetry.inc("action_reviews")
        parsed = await _parse_strict_body(request, ActionReviewRequest)
        if isinstance(parsed, JSONResponse):
            telemetry.record_http(route, parsed.status_code, "client_error")
            return parsed
        req = parsed

        def _handle_review() -> Response:
            try:
                existing = active_ledger.get_action(principal.tenant, action_id)
            except NotFoundError:
                return _fail(route, 404, "not_found", "Action not found")
            except LedgerError:
                return _fail(route, 503, "ledger_unavailable", "Unable to read action state")

            if principal.sub == existing.actor_sub:
                telemetry.inc("unauthorized_write_attempts_total")
                return _fail(
                    route,
                    403,
                    "self_review_forbidden",
                    "Action reviewer must be independent from the proposing actor",
                )

            try:
                authz = active_policy_client.authorize(
                    {
                        "operation": "action.review",
                        "action_id": existing.action_id,
                        "action_type": existing.action_type,
                        "target_id": existing.target_id,
                        "ticket_revision": existing.ticket_revision,
                        "decision": req.decision,
                        "effect_fingerprint": req.effect_fingerprint,
                        "policy_version": req.policy_version,
                        "actor": existing.actor_sub,
                        "tenant": principal.tenant,
                        "app": principal.app,
                        "subject": principal.sub,
                    }
                )
            except TransportError as exc:
                return _fail(
                    route,
                    503,
                    "policy_unavailable",
                    "Policy authorization service is unavailable",
                    is_timeout=exc.is_timeout,
                )

            if not authz.allowed:
                telemetry.inc("policy_denials")
                try:
                    active_ledger.record_api_audit(
                        tenant=principal.tenant,
                        event_type="action.review_denied",
                        outcome="denied",
                        action_id=existing.action_id,
                        subject=principal.sub,
                        policy_version=authz.policy_version,
                        effect_fingerprint=existing.effect_fingerprint,
                        metadata={"decision": req.decision},
                    )
                except LedgerError:
                    pass
                return _fail(
                    route,
                    403,
                    "policy_denied",
                    authz.reason or "Action review denied by policy",
                    outcome="policy_denied",
                )

            if authz.policy_version != req.policy_version:
                return _fail(
                    route,
                    409,
                    "policy_version_mismatch",
                    "Policy version changed since proposal; review rejected",
                )

            try:
                updated = active_ledger.review_action(
                    tenant=principal.tenant,
                    action_id=action_id,
                    reviewer_sub=principal.sub,
                    decision=req.decision,
                    effect_fingerprint=req.effect_fingerprint,
                    policy_version=req.policy_version,
                    reason=req.reason,
                    dispatch_window_seconds=config.dispatch_window_seconds,
                    approval_signer=active_signer,
                )
            except NotFoundError:
                return _fail(route, 404, "not_found", "Action not found")
            except SelfReviewError as exc:
                telemetry.inc("unauthorized_write_attempts_total")
                return _fail(route, 403, "self_review_forbidden", str(exc))
            except ConflictError as exc:
                return _fail(route, 409, "review_conflict", str(exc))
            except (AuditWriteError, LedgerError):
                return _fail(
                    route,
                    503,
                    "ledger_unavailable",
                    "Failed to persist review decision and audit event",
                )

            reviewed_at = updated.reviewed_at or updated.updated_at
            resp_model = ActionReviewResponse(
                action_id=updated.action_id,
                status=updated.status,
                reviewer=updated.reviewer_sub or principal.sub,
                policy_version=updated.policy_version,
                effect_fingerprint=updated.effect_fingerprint,
                reviewed_at=format_utc_timestamp(reviewed_at),
            )
            telemetry.record_http(route, 200, "ok")
            log_event(
                api_logger,
                role="api",
                event="action.reviewed",
                tenant=principal.tenant,
                action_id=updated.action_id,
                decision=req.decision,
                status=updated.status.value,
                policy_version=updated.policy_version,
                effect_fingerprint=updated.effect_fingerprint,
                status_code=200,
                outcome="ok",
            )
            return JSONResponse(
                status_code=200,
                content=resp_model.model_dump(mode="json"),
                headers={"Cache-Control": "no-store"},
            )

        return await anyio.to_thread.run_sync(_handle_review)

    @app.post(
        "/v1/actions/{action_id}/resolve",
        response_model=ActionResolveResponse,
        tags=["actions"],
        summary="Dual-control audited resolution for an action escalated to manual review",
    )
    async def post_action_resolve(
        action_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
    ) -> Response:
        route = "/v1/actions/{action_id}/resolve"
        parsed = await _parse_strict_body(request, ActionResolveRequest)
        if isinstance(parsed, JSONResponse):
            telemetry.record_http(route, parsed.status_code, "client_error")
            return parsed
        req = parsed

        def _handle_resolve() -> Response:
            try:
                updated, awaiting_second = active_ledger.resolve_manual_action(
                    tenant=principal.tenant,
                    action_id=action_id,
                    operator_sub=principal.sub,
                    outcome=req.outcome,
                    effect_fingerprint=req.effect_fingerprint,
                    resolution_note=req.resolution_note,
                    receipt_id=req.receipt_id,
                )
            except NotFoundError:
                return _fail(route, 404, "not_found", "Action not found")
            except SelfReviewError as exc:
                telemetry.inc("unauthorized_write_attempts_total")
                return _fail(route, 403, "dual_control_violation", str(exc))
            except ConflictError as exc:
                return _fail(route, 409, "resolution_conflict", str(exc))
            except (AuditWriteError, LedgerError) as exc:
                return _fail(route, 400, "invalid_resolution", str(exc))

            resp_model = ActionResolveResponse(
                action_id=updated.action_id,
                status=updated.status,
                manual_resolver_1=updated.manual_resolver_1 or principal.sub,
                manual_resolver_2=updated.manual_resolver_2,
                receipt_id=updated.receipt_id,
                resolution_note=updated.manual_resolution_note,
                awaiting_second_operator=awaiting_second,
                updated_at=format_utc_timestamp(updated.updated_at),
            )
            telemetry.record_http(route, 200, "ok")
            return JSONResponse(
                status_code=200,
                content=resp_model.model_dump(mode="json"),
                headers={"Cache-Control": "no-store"},
            )

        return await anyio.to_thread.run_sync(_handle_resolve)

    @app.get(
        "/v1/audit-events",
        response_model=AuditEventListResponse,
        tags=["audit"],
        summary="Read tenant-scoped paged append-only audit events (zero prompts, notes, or secrets)",
    )
    def list_audit_events(
        since_event_id: int = Query(default=0, ge=0),
        limit: int = Query(default=100, ge=1, le=500),
        action_id: str | None = Query(default=None),
        principal: Principal = Depends(authenticate),
    ) -> Response:
        route = "/v1/audit-events"
        try:
            events = active_ledger.list_audit_events(
                tenant=principal.tenant,
                action_id=action_id,
                since_event_id=since_event_id,
                limit=limit,
            )
        except LedgerError as exc:
            return _fail(route, 400, "invalid_query", str(exc))

        items = [
            AuditEventItem(
                event_id=ev.event_id,
                event_uuid=ev.event_uuid,
                occurred_at=format_utc_timestamp(ev.occurred_at),
                tenant=ev.tenant,
                actor_role=ev.actor_role,
                event_type=ev.event_type,
                run_id=ev.run_id,
                action_id=ev.action_id,
                subject=ev.subject,
                policy_version=ev.policy_version,
                effect_fingerprint=ev.effect_fingerprint,
                outcome=ev.outcome,
                metadata=ev.metadata,
            )
            for ev in events
        ]
        next_since = items[-1].event_id if len(items) == limit else None
        resp_model = AuditEventListResponse(items=items, next_since_event_id=next_since)
        telemetry.record_http(route, 200, "ok")
        return JSONResponse(
            status_code=200,
            content=resp_model.model_dump(mode="json"),
            headers={"Cache-Control": "no-store"},
        )

    @app.get(
        "/.well-known/oauth-protected-resource",
        tags=["mcp"],
        summary="RFC 9728 OAuth 2.0 Protected Resource Metadata for MCP clients",
    )
    async def oauth_protected_resource(request: Request) -> JSONResponse:
        resource = config.public_base_url or f"https://{request.url.netloc}"
        doc = build_oauth_protected_resource_metadata(
            resource=resource,
            authorization_server=config.jwt.issuer,
        )
        return JSONResponse(status_code=200, content=doc, headers={"Cache-Control": "no-store"})

    if config.mcp_enabled:

        @app.post(
            "/mcp",
            tags=["mcp"],
            summary="Stateless Streamable HTTP MCP JSON-RPC 2.0 endpoint (propose_private_note, get_action_status)",
        )
        async def post_mcp(
            request: Request,
            principal: Principal = Depends(authenticate),
        ) -> Response:
            route = "/mcp"
            raw = await request.body()
            try:
                body = loads_strict_object(raw, max_bytes=MAX_REQUEST_BYTES)
            except PayloadTooLargeError:
                return _fail(route, 413, "payload_too_large", "MCP request exceeds 32 KiB cap")
            except StrictJSONError as exc:
                return _fail(route, 400, "invalid_json", str(exc))

            def _mcp_status(action_id: str) -> tuple[int, dict[str, Any]]:
                try:
                    rec = active_ledger.get_action(principal.tenant, action_id)
                except NotFoundError:
                    return 404, {"error": "not_found", "detail": "Action not found"}
                except LedgerError:
                    return 503, {"error": "ledger_unavailable", "detail": "Unable to read action state"}
                return 200, _record_to_summary(rec).model_dump(mode="json")

            def _mcp_propose(proposal_req: ActionProposalRequest) -> tuple[int, dict[str, Any]]:
                code, payload, _ = _propose_action_core(principal, proposal_req, route)
                return code, payload

            status_code, rpc_resp = await anyio.to_thread.run_sync(
                lambda: handle_mcp_jsonrpc(body, propose_fn=_mcp_propose, status_fn=_mcp_status)
            )
            telemetry.record_http(route, status_code, "ok" if status_code == 200 else "client_error")
            return JSONResponse(
                status_code=status_code,
                content=rpc_resp,
                headers={"Cache-Control": "no-store"},
            )

    _attach_openapi_contract(app)
    return app


__all__ = [
    "APIMetricsServer",
    "APITelemetry",
    "StrictRequestGuardMiddleware",
    "create_app",
]
