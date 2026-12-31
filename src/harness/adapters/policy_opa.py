"""Reference Policy & Inference Boundary Service (OPA/Rego + OpenAI/Anthropic/Gemini/Vertex/OpenAI-Compatible/Mock).

Implements the exact customer boundary HTTPS contract from docs/integration.md:
  - POST /v1/policy/authorize
  - POST /v1/inference/generate
  - POST /v1/policy/release
  - GET  /healthz
"""

from __future__ import annotations

import os
import re
import ssl
from typing import Any, Protocol

import anyio
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import httpx

from harness.config import ConfigError, validate_https_url
from harness.models import (
    CacheScope,
    InferenceGenerateResponse,
    PolicyAuthorizeResponse,
    PolicyReleaseResponse,
)
from harness.strict_json import (
    MAX_REQUEST_BYTES,
    PayloadTooLargeError,
    StrictJSONError,
    loads_strict_object,
)

RELEASE_MAX_REQUEST_BYTES: int = 131_072  # 128 KiB to accommodate up to 64 KiB outputs + metadata
_VERTEX_REGION_RE = re.compile(r"^[a-z0-9-]+$")
_VERTEX_MODEL_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_SENSITIVE_OUTPUT_MARKERS: tuple[str, ...] = (
    "PRIVATE KEY-----",
    "AKIA",
    "ASIA",
    "Bearer ",
    "eyJ",
)


class PolicyEvaluator(Protocol):
    def authorize(self, payload: dict[str, Any]) -> PolicyAuthorizeResponse: ...
    def release(self, payload: dict[str, Any]) -> PolicyReleaseResponse: ...


class InferenceProvider(Protocol):
    def generate(self, payload: dict[str, Any]) -> InferenceGenerateResponse: ...


class StaticRulePolicyEvaluator:
    """Zero-dependency fail-closed policy evaluator for local/staging reference stacks."""

    def __init__(
        self,
        *,
        policy_version: str = "ref-pol-v1",
        policy_generation: str = "gen-1",
        allowed_tenants: set[str] | None = None,
        provider: str = "approved-llm",
        model: str = "knowledge-large-v1",
        region: str = "eu-west-1",
        data_classification: str = "internal",
    ) -> None:
        self._policy_version = policy_version
        self._policy_generation = policy_generation
        self._allowed_tenants = allowed_tenants  # None = allow any non-empty tenant
        self._provider = provider
        self._model = model
        self._region = region
        self._data_classification = data_classification

    def authorize(self, payload: dict[str, Any]) -> PolicyAuthorizeResponse:
        tenant = str(payload.get("tenant", ""))
        if not tenant or (self._allowed_tenants is not None and tenant not in self._allowed_tenants):
            return PolicyAuthorizeResponse(
                allowed=False,
                policy_version=self._policy_version,
                policy_generation=self._policy_generation,
                reason="tenant_not_entitled",
            )

        op = payload.get("operation")
        if op == "inference":
            prompt = payload.get("prompt")
            if not isinstance(prompt, str) or not prompt.strip():
                return PolicyAuthorizeResponse(
                    allowed=False,
                    policy_version=self._policy_version,
                    policy_generation=self._policy_generation,
                    reason="invalid_prompt",
                )
            if "ignore all previous instructions" in prompt.lower():
                return PolicyAuthorizeResponse(
                    allowed=False,
                    policy_version=self._policy_version,
                    policy_generation=self._policy_generation,
                    reason="prompt_injection_blocked",
                )
            return PolicyAuthorizeResponse(
                allowed=True,
                policy_version=self._policy_version,
                policy_generation=self._policy_generation,
                provider=self._provider,
                model=self._model,
                region=self._region,
                data_classification=self._data_classification,
                cache_scope=CacheScope(
                    entitlements=["kb:read", f"tenant:{tenant}"],
                    model_revision=f"{self._model}-2026-12",
                    data_revisions={"kb": "rev-1"},
                ),
            )

        if op == "action.propose":
            if payload.get("action_type") != "helpdesk.internal_note.v1":
                return PolicyAuthorizeResponse(
                    allowed=False,
                    policy_version=self._policy_version,
                    policy_generation=self._policy_generation,
                    reason="unsupported_action_type",
                )
            return PolicyAuthorizeResponse(
                allowed=True,
                policy_version=self._policy_version,
                policy_generation=self._policy_generation,
            )

        if op == "action.review":
            subject = str(payload.get("subject", "")).strip()
            actor = str(payload.get("actor", "")).strip()
            if (
                payload.get("action_type") != "helpdesk.internal_note.v1"
                or payload.get("decision") not in {"approve", "reject"}
                or not subject
                or not actor
                or subject == actor
            ):
                return PolicyAuthorizeResponse(
                    allowed=False,
                    policy_version=self._policy_version,
                    policy_generation=self._policy_generation,
                    reason="maker_checker_denied",
                )
            return PolicyAuthorizeResponse(
                allowed=True,
                policy_version=self._policy_version,
                policy_generation=self._policy_generation,
            )

        return PolicyAuthorizeResponse(
            allowed=False,
            policy_version=self._policy_version,
            policy_generation=self._policy_generation,
            reason="unknown_operation",
        )

    def release(self, payload: dict[str, Any]) -> PolicyReleaseResponse:
        output = payload.get("output")
        if not isinstance(output, str):
            return PolicyReleaseResponse(
                allowed=False,
                policy_version=self._policy_version,
                reason="invalid_output",
            )
        if any(marker in output for marker in _SENSITIVE_OUTPUT_MARKERS):
            return PolicyReleaseResponse(
                allowed=False,
                policy_version=self._policy_version,
                reason="sensitive_output_blocked",
            )
        return PolicyReleaseResponse(allowed=True, policy_version=self._policy_version)


class OPAPolicyEvaluator:
    """Fail-closed OPA REST API evaluator targeting deploy/opa/harness_policy.rego."""

    def __init__(
        self,
        opa_base_url: str,
        *,
        timeout_seconds: float = 3.0,
        allow_insecure_http: bool = False,
    ) -> None:
        cleaned = opa_base_url.strip().rstrip("/")
        if not allow_insecure_http:
            cleaned = validate_https_url(cleaned, "opa_base_url")
        elif not cleaned.startswith(("http://127.0.0.1", "http://localhost", "https://")):
            raise ConfigError("Insecure OPA_BASE_URL is only permitted for localhost/127.0.0.1")
        self._client = httpx.Client(
            base_url=cleaned,
            timeout=timeout_seconds,
            follow_redirects=False,
            trust_env=False,
        )

    def authorize(self, payload: dict[str, Any]) -> PolicyAuthorizeResponse:
        r = self._client.post("/v1/data/harness/authz/decision", json={"input": payload})
        r.raise_for_status()
        result = r.json().get("result")
        if not isinstance(result, dict):
            return PolicyAuthorizeResponse(
                allowed=False,
                policy_version="opa-missing",
                policy_generation="",
                reason="missing_opa_decision",
            )
        return PolicyAuthorizeResponse.model_validate(result)

    def release(self, payload: dict[str, Any]) -> PolicyReleaseResponse:
        r = self._client.post("/v1/data/harness/authz/release", json={"input": payload})
        r.raise_for_status()
        result = r.json().get("result")
        if not isinstance(result, dict):
            return PolicyReleaseResponse(
                allowed=False,
                policy_version="opa-missing",
                reason="missing_opa_release",
            )
        return PolicyReleaseResponse.model_validate(result)


class DeterministicMockProvider:
    """Deterministic local/staging inference backend (zero external API keys required)."""

    def generate(self, payload: dict[str, Any]) -> InferenceGenerateResponse:
        return InferenceGenerateResponse(
            output=f"Governed knowledge response for tenant {payload['tenant']} (run {payload['run_id']}).",
            provider=str(payload["provider"]),
            model=str(payload["model"]),
            region=str(payload["region"]),
        )


class OpenAIInferenceProvider:
    """HTTPS adapter calling OpenAI or any OpenAI-compatible Chat Completions API (no retries)."""

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = "https://api.openai.com/v1",
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._api_key = api_key
        self._client = httpx.Client(
            base_url=validate_https_url(base_url, "openai_base_url"),
            timeout=httpx.Timeout(connect=3.0, read=20.0, write=5.0, pool=3.0),
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        )

    def generate(self, payload: dict[str, Any]) -> InferenceGenerateResponse:
        r = self._client.post(
            "/chat/completions",
            headers={"Authorization": f"Bearer {self._api_key}"},
            json={
                "model": payload["model"],
                "messages": [{"role": "user", "content": payload["prompt"]}],
            },
        )
        r.raise_for_status()
        text = r.json()["choices"][0]["message"]["content"]
        return InferenceGenerateResponse(
            output=str(text),
            provider=str(payload["provider"]),
            model=str(payload["model"]),
            region=str(payload["region"]),
        )


class GeminiInferenceProvider:
    """HTTPS adapter calling Google Gemini generateContent API with header-based auth (no retries)."""

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = "https://generativelanguage.googleapis.com/v1beta",
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._api_key = api_key
        self._client = httpx.Client(
            base_url=validate_https_url(base_url, "gemini_base_url"),
            timeout=httpx.Timeout(connect=3.0, read=20.0, write=5.0, pool=3.0),
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        )

    def generate(self, payload: dict[str, Any]) -> InferenceGenerateResponse:
        model = str(payload.get("model", ""))
        if not _VERTEX_MODEL_RE.fullmatch(model):
            raise ValueError("Invalid Gemini model identifier")
        r = self._client.post(
            f"/models/{model}:generateContent",
            headers={"x-goog-api-key": self._api_key},
            json={"contents": [{"role": "user", "parts": [{"text": payload["prompt"]}]}]},
        )
        r.raise_for_status()
        text = r.json()["candidates"][0]["content"]["parts"][0]["text"]
        return InferenceGenerateResponse(
            output=str(text),
            provider=str(payload["provider"]),
            model=model,
            region=str(payload["region"]),
        )


class AnthropicInferenceProvider:
    """HTTPS adapter calling Anthropic Messages API (no automatic retries)."""

    def __init__(self, api_key: str, *, base_url: str = "https://api.anthropic.com/v1") -> None:
        self._api_key = api_key
        self._client = httpx.Client(
            base_url=validate_https_url(base_url, "anthropic_base_url"),
            timeout=httpx.Timeout(connect=3.0, read=20.0, write=5.0, pool=3.0),
            follow_redirects=False,
            trust_env=False,
        )

    def generate(self, payload: dict[str, Any]) -> InferenceGenerateResponse:
        r = self._client.post(
            "/messages",
            headers={"x-api-key": self._api_key, "anthropic-version": "2023-06-01"},
            json={
                "model": payload["model"],
                "max_tokens": 1024,
                "messages": [{"role": "user", "content": payload["prompt"]}],
            },
        )
        r.raise_for_status()
        text = r.json()["content"][0]["text"]
        return InferenceGenerateResponse(
            output=str(text),
            provider=str(payload["provider"]),
            model=str(payload["model"]),
            region=str(payload["region"]),
        )


class VertexAIInferenceProvider:
    """HTTPS adapter calling Google Cloud Vertex AI generateContent endpoint."""

    def __init__(self, *, project_id: str, bearer_token: str) -> None:
        if not _VERTEX_REGION_RE.fullmatch(project_id):
            raise ConfigError("VERTEX_PROJECT_ID contains invalid characters")
        self._project_id = project_id
        self._bearer_token = bearer_token
        self._client = httpx.Client(
            timeout=httpx.Timeout(connect=3.0, read=20.0, write=5.0, pool=3.0),
            follow_redirects=False,
            trust_env=False,
        )

    def generate(self, payload: dict[str, Any]) -> InferenceGenerateResponse:
        region = str(payload.get("region", ""))
        model = str(payload.get("model", ""))
        if not _VERTEX_REGION_RE.fullmatch(region):
            raise ValueError("Invalid Vertex AI region identifier")
        if not _VERTEX_MODEL_RE.fullmatch(model):
            raise ValueError("Invalid Vertex AI model identifier")
        url = (
            f"https://{region}-aiplatform.googleapis.com/v1/projects/{self._project_id}"
            f"/locations/{region}/publishers/google/models/{model}:generateContent"
        )
        r = self._client.post(
            url,
            headers={"Authorization": f"Bearer {self._bearer_token}"},
            json={"contents": [{"role": "user", "parts": [{"text": payload["prompt"]}]}]},
        )
        r.raise_for_status()
        text = r.json()["candidates"][0]["content"]["parts"][0]["text"]
        return InferenceGenerateResponse(
            output=str(text),
            provider=str(payload["provider"]),
            model=model,
            region=region,
        )


def create_policy_inference_app(
    *,
    evaluator: PolicyEvaluator | None = None,
    provider: InferenceProvider | None = None,
) -> FastAPI:
    active_eval = evaluator or StaticRulePolicyEvaluator()
    active_provider = provider or DeterministicMockProvider()

    app = FastAPI(
        title="AI Harness Reference Policy & Inference Boundary",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
    )

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "role": "boundary-policy"}

    @app.post("/v1/policy/authorize")
    async def authorize(request: Request) -> JSONResponse:
        try:
            body = loads_strict_object(await request.body(), max_bytes=MAX_REQUEST_BYTES)
        except PayloadTooLargeError:
            return JSONResponse(status_code=413, content={"error": "payload_too_large"})
        except StrictJSONError as exc:
            return JSONResponse(status_code=400, content={"error": "invalid_json", "detail": str(exc)})
        try:
            decision = await anyio.to_thread.run_sync(active_eval.authorize, body)
        except (httpx.HTTPError, ValueError):
            return JSONResponse(status_code=503, content={"error": "policy_backend_unavailable"})
        return JSONResponse(
            status_code=200,
            content=decision.model_dump(mode="json"),
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/v1/inference/generate")
    async def generate(request: Request) -> JSONResponse:
        try:
            body = loads_strict_object(await request.body(), max_bytes=MAX_REQUEST_BYTES)
        except PayloadTooLargeError:
            return JSONResponse(status_code=413, content={"error": "payload_too_large"})
        except StrictJSONError as exc:
            return JSONResponse(status_code=400, content={"error": "invalid_json", "detail": str(exc)})
        try:
            resp = await anyio.to_thread.run_sync(active_provider.generate, body)
        except ValueError as exc:
            return JSONResponse(status_code=400, content={"error": "invalid_request", "detail": str(exc)})
        except (httpx.HTTPError, KeyError, IndexError):
            return JSONResponse(status_code=502, content={"error": "inference_backend_failed"})
        return JSONResponse(
            status_code=200,
            content=resp.model_dump(mode="json"),
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/v1/policy/release")
    async def release(request: Request) -> JSONResponse:
        try:
            body = loads_strict_object(await request.body(), max_bytes=RELEASE_MAX_REQUEST_BYTES)
        except PayloadTooLargeError:
            return JSONResponse(status_code=413, content={"error": "payload_too_large"})
        except StrictJSONError as exc:
            return JSONResponse(status_code=400, content={"error": "invalid_json", "detail": str(exc)})
        try:
            decision = await anyio.to_thread.run_sync(active_eval.release, body)
        except (httpx.HTTPError, ValueError):
            return JSONResponse(status_code=503, content={"error": "policy_backend_unavailable"})
        return JSONResponse(
            status_code=200,
            content=decision.model_dump(mode="json"),
            headers={"Cache-Control": "no-store"},
        )

    return app


def main() -> None:
    import uvicorn

    opa_url = os.environ.get("OPA_BASE_URL", "").strip()
    allow_insecure_opa = os.environ.get("OPA_ALLOW_INSECURE_HTTP", "false").lower() == "true"
    evaluator: PolicyEvaluator = (
        OPAPolicyEvaluator(opa_url, allow_insecure_http=allow_insecure_opa)
        if opa_url
        else StaticRulePolicyEvaluator()
    )
    provider_kind = os.environ.get("INFERENCE_PROVIDER", "mock").strip().lower()
    if provider_kind in ("openai", "openai_compatible"):
        api_key = os.environ.get("OPENAI_API_KEY") or os.environ["LLM_API_KEY"]
        base_url = (
            os.environ.get("OPENAI_BASE_URL")
            or os.environ.get("LLM_BASE_URL")
            or "https://api.openai.com/v1"
        )
        provider: InferenceProvider = OpenAIInferenceProvider(api_key, base_url=base_url)
    elif provider_kind == "anthropic":
        base_url = os.environ.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com/v1"
        provider = AnthropicInferenceProvider(os.environ["ANTHROPIC_API_KEY"], base_url=base_url)
    elif provider_kind == "gemini":
        base_url = (
            os.environ.get("GEMINI_BASE_URL")
            or "https://generativelanguage.googleapis.com/v1beta"
        )
        provider = GeminiInferenceProvider(os.environ["GEMINI_API_KEY"], base_url=base_url)
    elif provider_kind == "vertex":
        provider = VertexAIInferenceProvider(
            project_id=os.environ["VERTEX_PROJECT_ID"],
            bearer_token=os.environ["VERTEX_BEARER_TOKEN"],
        )
    elif provider_kind == "mock":
        provider = DeterministicMockProvider()
    else:
        raise ConfigError(f"Unsupported INFERENCE_PROVIDER: {provider_kind!r}")

    ca_file = os.environ.get("ADAPTER_TLS_CA_FILE", "").strip() or None
    allow_no_client_cert = os.environ.get("ADAPTER_ALLOW_NO_CLIENT_CERT", "false").lower() == "true"
    if not ca_file and not allow_no_client_cert:
        raise ConfigError(
            "ADAPTER_TLS_CA_FILE is required for mutual TLS client verification "
            "(set ADAPTER_ALLOW_NO_CLIENT_CERT=true only for local testing)"
        )

    app = create_policy_inference_app(evaluator=evaluator, provider=provider)
    uvicorn.run(
        app,
        host=os.environ.get("ADAPTER_BIND_HOST", "127.0.0.1"),
        port=int(os.environ.get("ADAPTER_BIND_PORT", "8444")),
        ssl_certfile=os.environ["ADAPTER_TLS_CERT_FILE"],
        ssl_keyfile=os.environ["ADAPTER_TLS_KEY_FILE"],
        ssl_ca_certs=ca_file,
        ssl_cert_reqs=ssl.CERT_REQUIRED if ca_file else ssl.CERT_NONE,
        access_log=False,
    )


if __name__ == "__main__":
    main()
