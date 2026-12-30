"""Reference Policy & Inference Boundary Service (OPA/Rego + OpenAI/Anthropic/Vertex/Mock).

Implements the exact customer boundary HTTPS contract from docs/integration.md:
  - POST /v1/policy/authorize
  - POST /v1/inference/generate
  - POST /v1/policy/release
  - GET  /healthz
"""

from __future__ import annotations

import os
import ssl
from typing import Any, Protocol

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import httpx

from harness.models import (
    CacheScope,
    InferenceGenerateResponse,
    PolicyAuthorizeResponse,
    PolicyReleaseResponse,
)
from harness.strict_json import StrictJSONError, loads_strict_object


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
            prompt = str(payload.get("prompt", ""))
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
            if payload.get("subject") == payload.get("actor"):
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
        output = str(payload.get("output", ""))
        if "BEGIN PRIVATE KEY" in output or "AKIA" in output:
            return PolicyReleaseResponse(
                allowed=False,
                policy_version=self._policy_version,
                reason="sensitive_output_blocked",
            )
        return PolicyReleaseResponse(allowed=True, policy_version=self._policy_version)


class OPAPolicyEvaluator:
    """Fail-closed OPA REST API evaluator targeting deploy/opa/harness_policy.rego."""

    def __init__(self, opa_base_url: str, *, timeout_seconds: float = 3.0) -> None:
        self._client = httpx.Client(
            base_url=opa_base_url.rstrip("/"),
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
    """HTTPS adapter calling OpenAI Chat Completions API (no automatic retries)."""

    def __init__(self, api_key: str, *, base_url: str = "https://api.openai.com/v1") -> None:
        self._api_key = api_key
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            timeout=httpx.Timeout(connect=3.0, read=20.0, write=5.0, pool=3.0),
            follow_redirects=False,
            trust_env=False,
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


class AnthropicInferenceProvider:
    """HTTPS adapter calling Anthropic Messages API (no automatic retries)."""

    def __init__(self, api_key: str, *, base_url: str = "https://api.anthropic.com/v1") -> None:
        self._api_key = api_key
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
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
        self._project_id = project_id
        self._bearer_token = bearer_token
        self._client = httpx.Client(
            timeout=httpx.Timeout(connect=3.0, read=20.0, write=5.0, pool=3.0),
            follow_redirects=False,
            trust_env=False,
        )

    def generate(self, payload: dict[str, Any]) -> InferenceGenerateResponse:
        region = str(payload["region"])
        model = str(payload["model"])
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

    app = FastAPI(title="AI Harness Reference Policy & Inference Boundary", version="1.0.0")

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "role": "boundary-policy"}

    @app.post("/v1/policy/authorize")
    async def authorize(request: Request) -> JSONResponse:
        try:
            body = loads_strict_object(await request.body())
        except StrictJSONError as exc:
            return JSONResponse(status_code=400, content={"error": "invalid_json", "detail": str(exc)})
        decision = active_eval.authorize(body)
        return JSONResponse(status_code=200, content=decision.model_dump(mode="json"))

    @app.post("/v1/inference/generate")
    async def generate(request: Request) -> JSONResponse:
        try:
            body = loads_strict_object(await request.body())
        except StrictJSONError as exc:
            return JSONResponse(status_code=400, content={"error": "invalid_json", "detail": str(exc)})
        resp = active_provider.generate(body)
        return JSONResponse(status_code=200, content=resp.model_dump(mode="json"))

    @app.post("/v1/policy/release")
    async def release(request: Request) -> JSONResponse:
        try:
            body = loads_strict_object(await request.body())
        except StrictJSONError as exc:
            return JSONResponse(status_code=400, content={"error": "invalid_json", "detail": str(exc)})
        decision = active_eval.release(body)
        return JSONResponse(status_code=200, content=decision.model_dump(mode="json"))

    return app


def main() -> None:
    import uvicorn

    opa_url = os.environ.get("OPA_BASE_URL", "").strip()
    evaluator: PolicyEvaluator = OPAPolicyEvaluator(opa_url) if opa_url else StaticRulePolicyEvaluator()
    provider_kind = os.environ.get("INFERENCE_PROVIDER", "mock").strip().lower()
    if provider_kind == "openai":
        provider: InferenceProvider = OpenAIInferenceProvider(os.environ["OPENAI_API_KEY"])
    elif provider_kind == "anthropic":
        provider = AnthropicInferenceProvider(os.environ["ANTHROPIC_API_KEY"])
    elif provider_kind == "vertex":
        provider = VertexAIInferenceProvider(
            project_id=os.environ["VERTEX_PROJECT_ID"],
            bearer_token=os.environ["VERTEX_BEARER_TOKEN"],
        )
    else:
        provider = DeterministicMockProvider()

    app = create_policy_inference_app(evaluator=evaluator, provider=provider)
    uvicorn.run(
        app,
        host=os.environ.get("ADAPTER_BIND_HOST", "127.0.0.1"),
        port=int(os.environ.get("ADAPTER_BIND_PORT", "8444")),
        ssl_certfile=os.environ["ADAPTER_TLS_CERT_FILE"],
        ssl_keyfile=os.environ["ADAPTER_TLS_KEY_FILE"],
        ssl_ca_certs=os.environ.get("ADAPTER_TLS_CA_FILE"),
        ssl_cert_reqs=ssl.CERT_REQUIRED if os.environ.get("ADAPTER_TLS_CA_FILE") else ssl.CERT_NONE,
        access_log=False,
    )


if __name__ == "__main__":
    main()
