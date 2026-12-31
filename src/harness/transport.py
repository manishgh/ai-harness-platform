"""Mutual-TLS HTTPS transport and strict customer service clients.

Enforces HTTPS-only URLs, mutual TLS (TLS 1.2+, server CA verification + client
certificate authentication), zero redirects (explicit 3xx failure), zero
automatic retries, streaming response byte caps, strict duplicate-key JSON
rejection, and strict Pydantic contract validation.
"""

from __future__ import annotations

import math
import ssl
from typing import Any, Literal
from urllib.parse import quote, urlencode, urlsplit

import httpx
from pydantic import ValidationError

from harness.config import APIConfig, ConfigError, MTLSConfig, WorkerConfig, validate_https_url
from harness.models import (
    ConnectorExecuteResponse,
    ConnectorStatusResponse,
    InferenceGenerateResponse,
    PolicyAuthorizeResponse,
    PolicyReleaseResponse,
)
from harness.strict_json import (
    PayloadTooLargeError,
    StrictJSONError,
    canonical_json,
    loads_strict_object,
)

DEFAULT_MAX_RESPONSE_BYTES: int = 131_072  # 128 KiB


class TransportError(Exception):
    """Raised on TLS, network, HTTP status, redirect, size, or schema failure."""

    def __init__(
        self,
        message: str,
        retryable: bool = False,
        status_code: int | None = None,
        *,
        is_timeout: bool = False,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.retryable = retryable
        self.status_code = status_code
        self.is_timeout = is_timeout


def _contains_ssl_error(exc: BaseException) -> bool:
    """Return True if ``exc`` or any chained cause/context is an ``ssl.SSLError``."""
    seen: set[int] = set()
    stack: list[BaseException] = [exc]
    while stack:
        current = stack.pop()
        obj_id = id(current)
        if obj_id in seen:
            continue
        seen.add(obj_id)
        if isinstance(current, ssl.SSLError):
            return True
        if current.__cause__ is not None:
            stack.append(current.__cause__)
        if current.__context__ is not None:
            stack.append(current.__context__)
        for arg in getattr(current, "args", ()):
            if isinstance(arg, BaseException):
                stack.append(arg)
    return False


def build_mtls_ssl_context(mtls: MTLSConfig) -> ssl.SSLContext:
    """Create a hardened mutual-TLS ``ssl.SSLContext`` (TLS 1.2+, CERT_REQUIRED, hostname check)."""
    if not isinstance(mtls, MTLSConfig):
        raise ConfigError("MTLSConfig is required to build mutual-TLS SSLContext")

    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.options |= ssl.OP_NO_COMPRESSION
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True
        ctx.load_verify_locations(cafile=mtls.ca_file)
        ctx.load_cert_chain(certfile=mtls.cert_file, keyfile=mtls.key_file)
    except (OSError, ssl.SSLError) as exc:
        raise ConfigError(f"Failed to initialize mutual-TLS SSLContext: {exc}") from exc

    return ctx


def _validate_relative_path(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise TransportError(
            "Request path must be a relative path starting with a single '/'",
            retryable=False,
        )
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in path):
        raise TransportError(
            "Request path must not contain whitespace or control characters",
            retryable=False,
        )
    parsed = urlsplit(path)
    if parsed.scheme or parsed.netloc or parsed.fragment:
        raise TransportError(
            "Request path must not specify scheme, host, or fragment",
            retryable=False,
        )
    return path


class StrictMTLSClient:
    """Synchronous HTTPS + mTLS JSON client with redirect and duplicate-key rejection."""

    def __init__(
        self,
        base_url: str,
        mtls: MTLSConfig | None = None,
        timeout_seconds: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url = validate_https_url(base_url, "base_url")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(float(timeout_seconds))
            or timeout_seconds <= 0
        ):
            raise ConfigError("timeout_seconds must be a finite positive number")

        t_sec = float(timeout_seconds)
        timeout = httpx.Timeout(
            connect=min(3.0, t_sec),
            read=t_sec,
            write=min(5.0, t_sec),
            pool=min(3.0, t_sec),
        )

        if transport is not None:
            if not isinstance(transport, httpx.BaseTransport):
                raise ConfigError("transport override must be an httpx.BaseTransport instance")
            if mtls is not None and not isinstance(mtls, MTLSConfig):
                raise ConfigError("mtls must be an MTLSConfig instance or None")
            self._ssl_context: ssl.SSLContext | None = None
            self._client = httpx.Client(
                base_url=self._base_url,
                transport=transport,
                timeout=timeout,
                follow_redirects=False,
                trust_env=False,
            )
        else:
            if mtls is None:
                raise ConfigError(
                    "MTLSConfig is required for network HTTPS transport when no mock BaseTransport is provided"
                )
            self._ssl_context = build_mtls_ssl_context(mtls)
            self._client = httpx.Client(
                base_url=self._base_url,
                verify=self._ssl_context,
                timeout=timeout,
                follow_redirects=False,
                trust_env=False,
            )

    @property
    def base_url(self) -> str:
        return self._base_url

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> StrictMTLSClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def post_json(
        self,
        path: str,
        payload: dict[str, Any],
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> dict[str, Any]:
        """Send a single ``POST`` request with strict JSON serialization and response parsing."""
        if not isinstance(payload, dict):
            raise TransportError("POST payload must be a JSON object", retryable=False)
        return self._request_json(
            method="POST",
            path=path,
            payload=payload,
            max_response_bytes=max_response_bytes,
        )

    def get_json(
        self,
        path: str,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> dict[str, Any]:
        """Send a single ``GET`` request with strict JSON response parsing."""
        return self._request_json(
            method="GET",
            path=path,
            payload=None,
            max_response_bytes=max_response_bytes,
        )

    def _request_json(
        self,
        *,
        method: Literal["GET", "POST"],
        path: str,
        payload: dict[str, Any] | None,
        max_response_bytes: int,
    ) -> dict[str, Any]:
        validated_path = _validate_relative_path(path)
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be a positive integer")

        headers: dict[str, str] = {"Accept": "application/json"}
        content: bytes | None = None
        if payload is not None:
            try:
                content = canonical_json(payload).encode("utf-8")
            except StrictJSONError as exc:
                raise TransportError(
                    "Request payload cannot be serialized as strict RFC 8259 JSON",
                    retryable=False,
                ) from exc
            headers["Content-Type"] = "application/json"

        try:
            with self._client.stream(
                method,
                validated_path,
                content=content,
                headers=headers,
            ) as response:
                if response.request.url.scheme.lower() != "https":
                    raise TransportError(
                        "Plain HTTP transport is strictly prohibited",
                        retryable=False,
                    )

                status = response.status_code
                if 300 <= status < 400 or response.is_redirect:
                    raise TransportError(
                        f"Upstream HTTP redirect rejected (status {status})",
                        retryable=False,
                        status_code=status,
                    )

                if not (200 <= status < 300):
                    is_retryable = status == 429 or status >= 500
                    raise TransportError(
                        f"Upstream HTTPS endpoint returned status {status}",
                        retryable=is_retryable,
                        status_code=status,
                    )

                buf = bytearray()
                for chunk in response.iter_bytes():
                    buf.extend(chunk)
                    if len(buf) > max_response_bytes:
                        raise TransportError(
                            f"Upstream response exceeded max_response_bytes ({max_response_bytes})",
                            retryable=False,
                            status_code=status,
                        )
                raw_body = bytes(buf)

        except TransportError:
            raise
        except ssl.SSLError as exc:
            raise TransportError(
                "Mutual TLS handshake or certificate verification failed",
                retryable=False,
                status_code=None,
            ) from exc
        except httpx.TimeoutException as exc:
            raise TransportError(
                "Upstream HTTPS request timed out",
                retryable=True,
                status_code=None,
                is_timeout=True,
            ) from exc
        except httpx.TooManyRedirects as exc:
            raise TransportError(
                "Upstream HTTP redirect rejected",
                retryable=False,
                status_code=None,
            ) from exc
        except httpx.NetworkError as exc:
            if _contains_ssl_error(exc):
                raise TransportError(
                    "Mutual TLS handshake or certificate verification failed",
                    retryable=False,
                    status_code=None,
                ) from exc
            raise TransportError(
                "Upstream HTTPS network communication failed",
                retryable=True,
                status_code=None,
            ) from exc
        except httpx.HTTPError as exc:
            if _contains_ssl_error(exc):
                raise TransportError(
                    "Mutual TLS handshake or certificate verification failed",
                    retryable=False,
                    status_code=None,
                ) from exc
            raise TransportError(
                "Upstream HTTPS protocol error",
                retryable=False,
                status_code=None,
            ) from exc

        try:
            return loads_strict_object(raw_body, max_bytes=max_response_bytes)
        except PayloadTooLargeError as exc:
            raise TransportError(
                f"Upstream response exceeded max_response_bytes ({max_response_bytes})",
                retryable=False,
                status_code=status,
            ) from exc
        except StrictJSONError as exc:
            raise TransportError(
                "Upstream response is not valid strict JSON",
                retryable=False,
                status_code=status,
            ) from exc


class PolicyInferenceClient:
    """Typed client for customer Policy (`authorize`, `release`) and Inference (`generate`) services."""

    def __init__(
        self,
        policy_client: StrictMTLSClient,
        inference_client: StrictMTLSClient | None = None,
        *,
        authorize_path: str = "/v1/policy/authorize",
        generate_path: str = "/v1/inference/generate",
        release_path: str = "/v1/policy/release",
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        if not isinstance(policy_client, StrictMTLSClient):
            raise ConfigError("policy_client must be a StrictMTLSClient instance")
        if inference_client is not None and not isinstance(inference_client, StrictMTLSClient):
            raise ConfigError("inference_client must be a StrictMTLSClient instance or None")

        self._policy_client = policy_client
        self._inference_client = inference_client or policy_client
        self._authorize_path = _validate_relative_path(authorize_path)
        self._generate_path = _validate_relative_path(generate_path)
        self._release_path = _validate_relative_path(release_path)
        self._max_response_bytes = max_response_bytes

    @classmethod
    def from_config(
        cls,
        config: APIConfig,
        *,
        policy_transport: httpx.BaseTransport | None = None,
        inference_transport: httpx.BaseTransport | None = None,
        authorize_path: str = "/v1/policy/authorize",
        generate_path: str = "/v1/inference/generate",
        release_path: str = "/v1/policy/release",
    ) -> PolicyInferenceClient:
        policy_client = StrictMTLSClient(
            base_url=config.policy_base_url,
            mtls=config.mtls,
            timeout_seconds=config.request_timeout_seconds,
            transport=policy_transport,
        )
        inference_client = StrictMTLSClient(
            base_url=config.inference_base_url,
            mtls=config.mtls,
            timeout_seconds=config.request_timeout_seconds,
            transport=inference_transport,
        )
        return cls(
            policy_client=policy_client,
            inference_client=inference_client,
            authorize_path=authorize_path,
            generate_path=generate_path,
            release_path=release_path,
            max_response_bytes=max(DEFAULT_MAX_RESPONSE_BYTES, config.max_output_bytes + 16_384),
        )

    def close(self) -> None:
        self._policy_client.close()
        if self._inference_client is not self._policy_client:
            self._inference_client.close()

    def __enter__(self) -> PolicyInferenceClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def authorize(self, payload: dict[str, Any]) -> PolicyAuthorizeResponse:
        """Call the customer Policy authorize endpoint and validate the contract response."""
        raw = self._policy_client.post_json(
            self._authorize_path,
            payload,
            max_response_bytes=self._max_response_bytes,
        )
        try:
            return PolicyAuthorizeResponse.model_validate(raw)
        except ValidationError as exc:
            raise TransportError(
                "Upstream Policy authorize response failed strict contract validation",
                retryable=False,
            ) from exc

    def generate(
        self,
        payload: dict[str, Any],
        *,
        max_response_bytes: int | None = None,
    ) -> InferenceGenerateResponse:
        """Call the customer Inference generate endpoint and validate the contract response."""
        cap = max_response_bytes if max_response_bytes is not None else self._max_response_bytes
        raw = self._inference_client.post_json(
            self._generate_path,
            payload,
            max_response_bytes=cap,
        )
        try:
            return InferenceGenerateResponse.model_validate(raw)
        except ValidationError as exc:
            raise TransportError(
                "Upstream Inference generate response failed strict contract validation",
                retryable=False,
            ) from exc

    def release(self, payload: dict[str, Any]) -> PolicyReleaseResponse:
        """Call the customer Policy release endpoint and validate the contract response."""
        raw = self._policy_client.post_json(
            self._release_path,
            payload,
            max_response_bytes=self._max_response_bytes,
        )
        try:
            return PolicyReleaseResponse.model_validate(raw)
        except ValidationError as exc:
            raise TransportError(
                "Upstream Policy release response failed strict contract validation",
                retryable=False,
            ) from exc


class ConnectorClient:
    """Typed client for customer Connector (`execute`, `status`) endpoints."""

    def __init__(
        self,
        client: StrictMTLSClient,
        *,
        execute_path: str = "/v1/connector/execute",
        status_path: str = "/v1/connector/status",
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        if not isinstance(client, StrictMTLSClient):
            raise ConfigError("client must be a StrictMTLSClient instance")
        self._client = client
        self._execute_path = _validate_relative_path(execute_path)
        if "{idempotency_key}" in status_path:
            _validate_relative_path(status_path.replace("{idempotency_key}", "probe"))
            self._status_path = status_path
        else:
            self._status_path = _validate_relative_path(status_path)
        self._max_response_bytes = max_response_bytes

    @classmethod
    def from_config(
        cls,
        config: WorkerConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        execute_path: str = "/v1/connector/execute",
        status_path: str = "/v1/connector/status",
    ) -> ConnectorClient:
        mtls_client = StrictMTLSClient(
            base_url=config.connector_base_url,
            mtls=config.mtls,
            timeout_seconds=config.request_timeout_seconds,
            transport=transport,
        )
        return cls(
            client=mtls_client,
            execute_path=execute_path,
            status_path=status_path,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> ConnectorClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def execute(self, payload: dict[str, Any]) -> ConnectorExecuteResponse:
        """Execute an approved write action via the customer Connector."""
        raw = self._client.post_json(
            self._execute_path,
            payload,
            max_response_bytes=self._max_response_bytes,
        )
        try:
            return ConnectorExecuteResponse.model_validate(raw)
        except ValidationError as exc:
            raise TransportError(
                "Upstream Connector execute response failed strict contract validation",
                retryable=False,
            ) from exc

    def status(
        self,
        idempotency_key: str,
        *,
        tenant: str | None = None,
        action_id: str | None = None,
    ) -> ConnectorStatusResponse:
        """Query the customer Connector status endpoint before recovering stale sends."""
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise TransportError("idempotency_key must be a non-empty string", retryable=False)

        params: list[tuple[str, str]] = []
        if "{idempotency_key}" in self._status_path:
            base_path = self._status_path.replace(
                "{idempotency_key}",
                quote(idempotency_key, safe=""),
            )
        else:
            base_path = self._status_path
            params.append(("idempotency_key", idempotency_key))

        if tenant is not None:
            if not isinstance(tenant, str) or not tenant.strip():
                raise TransportError("tenant must be a non-empty string when provided", retryable=False)
            params.append(("tenant", tenant))

        if action_id is not None:
            if not isinstance(action_id, str) or not action_id.strip():
                raise TransportError("action_id must be a non-empty string when provided", retryable=False)
            params.append(("action_id", action_id))

        full_path = f"{base_path}?{urlencode(params)}" if params else base_path
        raw = self._client.get_json(full_path, max_response_bytes=self._max_response_bytes)
        try:
            return ConnectorStatusResponse.model_validate(raw)
        except ValidationError as exc:
            raise TransportError(
                "Upstream Connector status response failed strict contract validation",
                retryable=False,
            ) from exc


__all__ = [
    "ConnectorClient",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "PolicyInferenceClient",
    "StrictMTLSClient",
    "TransportError",
    "build_mtls_ssl_context",
]
