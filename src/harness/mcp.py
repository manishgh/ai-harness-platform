"""Stateless Streamable HTTP MCP (Model Context Protocol) facade and RFC 9728 metadata.

Exposes two governed write-control tools over ``POST /mcp`` (JSON-RPC 2.0):
  - ``propose_private_note`` — delegates directly to the API's intake-pause check,
    live policy authorization, AES-256-GCM encryption, and transactional ledger proposal
  - ``get_action_status`` — returns tenant-scoped status, fingerprint, receipt_id,
    and timestamps (never returning decrypted note contents to agent loops)

Also builds RFC 9728 OAuth 2.0 Protected Resource Metadata for
``GET /.well-known/oauth-protected-resource``.
"""

from __future__ import annotations

from collections.abc import Callable
import json
from typing import Any

from harness.models import ActionProposalRequest, INTERNAL_NOTE_ACTION

MCP_PROTOCOL_VERSION: str = "2026-07-28"
MCP_SERVER_NAME: str = "ai-harness-platform"
MCP_SERVER_VERSION: str = "2.0.0"

MCP_TOOLS_CATALOG: list[dict[str, Any]] = [
    {
        "name": "propose_private_note",
        "description": (
            "Propose a private helpdesk internal note (helpdesk.internal_note.v1) for independent human review. "
            "Bound to a stable business idempotency_key, target ticket_id, and ticket_revision."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["run_id", "idempotency_key", "target_id", "ticket_revision", "note"],
            "properties": {
                "run_id": {"type": "string", "minLength": 1, "maxLength": 256},
                "idempotency_key": {"type": "string", "minLength": 1, "maxLength": 256},
                "target_id": {"type": "string", "minLength": 1, "maxLength": 256},
                "ticket_revision": {"type": "string", "minLength": 1, "maxLength": 256},
                "note": {"type": "string", "minLength": 1, "maxLength": 32768},
            },
        },
    },
    {
        "name": "get_action_status",
        "description": (
            "Check the current lifecycle status, effect_fingerprint, and confirmed downstream receipt_id "
            "of a previously proposed action without exposing decrypted note text."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["action_id"],
            "properties": {
                "action_id": {"type": "string", "minLength": 1, "maxLength": 256},
            },
        },
    },
]


def build_oauth_protected_resource_metadata(
    *,
    resource: str,
    authorization_server: str,
) -> dict[str, Any]:
    """Build RFC 9728 OAuth 2.0 Protected Resource Metadata JSON."""
    return {
        "resource": resource,
        "authorization_servers": [authorization_server],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [
            "harness:inference:read",
            "harness:actions:propose",
            "harness:actions:read",
            "harness:actions:review",
        ],
        "resource_signing_alg_values_supported": ["RS256"],
    }


def _jsonrpc_error(req_id: Any, code: int, message: str, *, data: dict[str, Any] | None = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def handle_mcp_jsonrpc(
    body: dict[str, Any],
    *,
    propose_fn: Callable[[ActionProposalRequest], tuple[int, dict[str, Any]]],
    status_fn: Callable[[str], tuple[int, dict[str, Any]]],
) -> tuple[int, dict[str, Any]]:
    """Process a single stateless JSON-RPC 2.0 MCP request."""
    if body.get("jsonrpc") != "2.0":
        return 400, _jsonrpc_error(body.get("id"), -32600, "Invalid Request: jsonrpc must equal '2.0'")

    req_id = body.get("id")
    method = body.get("method")
    if not isinstance(method, str) or not method:
        return 400, _jsonrpc_error(req_id, -32600, "Invalid Request: method must be a non-empty string")

    params = body.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return 400, _jsonrpc_error(req_id, -32602, "Invalid params: expected JSON object")

    if method == "initialize":
        return 200, _jsonrpc_result(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": MCP_SERVER_NAME,
                    "version": MCP_SERVER_VERSION,
                },
            },
        )

    if method == "notifications/initialized":
        return 200, _jsonrpc_result(req_id, {"acknowledged": True})

    if method == "tools/list":
        return 200, _jsonrpc_result(req_id, {"tools": MCP_TOOLS_CATALOG})

    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments")
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            return 200, _jsonrpc_error(req_id, -32602, "tools/call requires string 'name' and object 'arguments'")

        if tool_name == "propose_private_note":
            try:
                proposal_req = ActionProposalRequest(
                    run_id=arguments.get("run_id"),
                    idempotency_key=arguments.get("idempotency_key"),
                    action_type=INTERNAL_NOTE_ACTION,
                    target_id=arguments.get("target_id"),
                    ticket_revision=arguments.get("ticket_revision"),
                    note=arguments.get("note"),
                )
            except Exception:
                return 200, _jsonrpc_error(
                    req_id,
                    -32602,
                    "Invalid arguments for propose_private_note",
                )

            http_code, payload = propose_fn(proposal_req)
            is_err = http_code >= 400
            return 200, _jsonrpc_result(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
                    "structuredContent": payload,
                    "isError": is_err,
                },
            )

        if tool_name == "get_action_status":
            action_id = arguments.get("action_id")
            if not isinstance(action_id, str) or not action_id.strip():
                return 200, _jsonrpc_error(req_id, -32602, "get_action_status requires non-empty action_id")
            http_code, payload = status_fn(action_id)
            is_err = http_code >= 400
            return 200, _jsonrpc_result(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
                    "structuredContent": payload,
                    "isError": is_err,
                },
            )

        return 200, _jsonrpc_error(req_id, -32601, f"Unknown MCP tool: {tool_name}")

    return 200, _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


__all__ = [
    "MCP_PROTOCOL_VERSION",
    "MCP_SERVER_NAME",
    "MCP_SERVER_VERSION",
    "MCP_TOOLS_CATALOG",
    "build_oauth_protected_resource_metadata",
    "handle_mcp_jsonrpc",
]
