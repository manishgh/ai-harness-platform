"""Human Reviewer CLI and zero-CDN local Web UI for AI Harness Platform (Release 1).

Enables independent reviewers to:
  1. Inspect pending proposals via GET /v1/actions/{action_id}
  2. Verify the decrypted internal note, target ticket, ticket_revision, actor,
     policy_version, effect_fingerprint, and 15-minute expiry window
  3. Submit bound approve/reject reviews via POST /v1/actions/{action_id}/reviews

Security invariants:
  - Always requires HTTPS when communicating with the Harness API
  - Never persists Bearer tokens to disk, cookies, or browser localStorage
  - Local Web UI binds strictly to 127.0.0.1, enforces Host/Origin/Sec-Fetch-Site
    CSRF/DNS-rebinding checks, sets strict CSP, and sets Cache-Control: no-store
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import getpass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import ssl
import sys
from typing import Any
from urllib.parse import quote

import httpx

from harness.config import validate_https_url
from harness.strict_json import PayloadTooLargeError, StrictJSONError, loads_strict_object

INSPECT_MAX_RESPONSE_BYTES: int = 131_072
PROXY_MAX_REQUEST_BYTES: int = 65_536

REVIEWER_HTML: str = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>AI Harness — Independent Action Reviewer</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 780px; margin: 2rem auto; padding: 0 1rem; color: #0f172a; background: #f8fafc; }
    h1 { font-size: 1.4rem; margin-bottom: 0.25rem; }
    .sub { color: #475569; margin-bottom: 1.25rem; font-size: 0.92rem; }
    .card { background: #fff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 1rem 1.25rem; margin-bottom: 1rem; }
    label { display: block; font-weight: 600; font-size: 0.85rem; margin: 0.6rem 0 0.25rem; }
    input, textarea { width: 100%; box-sizing: border-box; padding: 0.5rem; border: 1px solid #cbd5e1; border-radius: 6px; font-family: inherit; }
    pre { background: #0f172a; color: #e2e8f0; padding: 0.75rem; border-radius: 6px; overflow-x: auto; white-space: pre-wrap; }
    .row { display: flex; gap: 0.75rem; margin-top: 0.9rem; }
    button { padding: 0.55rem 1rem; border: 0; border-radius: 6px; font-weight: 600; cursor: pointer; }
    .btn-primary { background: #0f766e; color: #fff; }
    .btn-approve { background: #15803d; color: #fff; }
    .btn-reject { background: #b91c1c; color: #fff; }
    .meta { display: grid; grid-template-columns: 160px 1fr; gap: 0.35rem 0.75rem; font-size: 0.9rem; }
    .k { font-weight: 600; color: #334155; }
    .mono { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 0.85rem; word-break: break-all; }
    #status { margin-top: 0.75rem; font-weight: 600; }
  </style>
</head>
<body>
  <h1>AI Harness — Independent Action Reviewer</h1>
  <p class="sub">Bearer token stays in memory only (never stored in cookies or localStorage). Review binds exact effect fingerprint and policy version.</p>

  <div class="card">
    <label for="token">Reviewer RS256 Bearer Token (short-lived &le; 5m)</label>
    <input id="token" type="password" autocomplete="off" placeholder="eyJhbGciOiJSUzI1NiIs..." />
    <div class="row">
      <button class="btn-primary" onclick="loadInbox('pending')">Load Pending Inbox</button>
      <button class="btn-primary" onclick="loadInbox('manual')">Load Manual Cases</button>
    </div>
    <div id="inbox" style="margin-top:0.75rem;"></div>
    <label for="actionId">Or Inspect by Action ID</label>
    <input id="actionId" type="text" placeholder="act_..." />
    <div class="row">
      <button class="btn-primary" onclick="inspectAction()">Inspect Proposal</button>
    </div>
  </div>

  <div id="detail" class="card" style="display:none;">
    <div class="meta">
      <div class="k">Status</div><div id="m_status"></div>
      <div class="k">Target Ticket</div><div id="m_target"></div>
      <div class="k">Ticket Revision</div><div id="m_rev"></div>
      <div class="k">Proposing Actor</div><div id="m_actor"></div>
      <div class="k">Policy Version</div><div id="m_policy" class="mono"></div>
      <div class="k">Effect Fingerprint</div><div id="m_fp" class="mono"></div>
      <div class="k">Expires At (UTC)</div><div id="m_exp"></div>
    </div>
    <label>Decrypted Internal Note</label>
    <pre id="m_note"></pre>
    <label for="reason">Review Reason (optional)</label>
    <input id="reason" type="text" placeholder="Verified ticket revision and customer context" />
    <div class="row">
      <button class="btn-approve" onclick="submitReview('approve')">Approve (Bind Fingerprint)</button>
      <button class="btn-reject" onclick="submitReview('reject')">Reject</button>
    </div>
  </div>

  <div id="status"></div>

  <script>
    let currentAction = null;
    async function loadInbox(statusFilter) {
      const token = document.getElementById('token').value.trim();
      document.getElementById('status').textContent = 'Loading ' + statusFilter + ' inbox...';
      const resp = await fetch('/proxy/list', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({token, status: statusFilter, limit: 50})
      });
      const data = await resp.json();
      if (!resp.ok) {
        document.getElementById('status').textContent = 'Error ' + resp.status + ': ' + JSON.stringify(data);
        return;
      }
      const box = document.getElementById('inbox');
      box.replaceChildren();
      if (!data.items || data.items.length === 0) {
        box.textContent = 'No ' + statusFilter + ' actions found.';
      } else {
        for (const item of data.items) {
          const btn = document.createElement('button');
          btn.style.margin = '0.2rem 0.4rem 0.2rem 0';
          btn.style.background = '#e2e8f0';
          btn.style.color = '#0f172a';
          btn.textContent = item.action_id + ' | ' + item.target_id + ' (' + item.status + ')';
          btn.onclick = () => {
            document.getElementById('actionId').value = item.action_id;
            inspectAction();
          };
          box.appendChild(btn);
        }
      }
      document.getElementById('status').textContent = 'Loaded ' + (data.items ? data.items.length : 0) + ' ' + statusFilter + ' items.';
    }

    async function inspectAction() {
      const token = document.getElementById('token').value.trim();
      const actionId = document.getElementById('actionId').value.trim();
      document.getElementById('status').textContent = 'Loading...';
      const resp = await fetch('/proxy/inspect', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({token, action_id: actionId})
      });
      const data = await resp.json();
      if (!resp.ok) {
        document.getElementById('detail').style.display = 'none';
        document.getElementById('status').textContent = 'Error ' + resp.status + ': ' + JSON.stringify(data);
        return;
      }
      currentAction = data;
      document.getElementById('m_status').textContent = data.status;
      document.getElementById('m_target').textContent = data.target_id;
      document.getElementById('m_rev').textContent = data.ticket_revision;
      document.getElementById('m_actor').textContent = data.actor;
      document.getElementById('m_policy').textContent = data.policy_version;
      document.getElementById('m_fp').textContent = data.effect_fingerprint;
      document.getElementById('m_exp').textContent = data.expires_at;
      document.getElementById('m_note').textContent = data.note;
      document.getElementById('detail').style.display = 'block';
      document.getElementById('status').textContent = 'Loaded proposal ' + data.action_id;
    }

    async function submitReview(decision) {
      if (!currentAction) return;
      const token = document.getElementById('token').value.trim();
      const reason = document.getElementById('reason').value.trim() || null;
      const resp = await fetch('/proxy/review', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          token,
          action_id: currentAction.action_id,
          decision,
          effect_fingerprint: currentAction.effect_fingerprint,
          policy_version: currentAction.policy_version,
          reason
        })
      });
      const data = await resp.json();
      document.getElementById('status').textContent =
        (resp.ok ? 'Success: ' : 'Error ' + resp.status + ': ') + JSON.stringify(data);
      if (resp.ok) {
        document.getElementById('m_status').textContent = data.status;
      }
    }
  </script>
</body>
</html>
"""


class ReviewerAPIClient:
    """Thin HTTPS client for reviewer inspection and bound approval/rejection."""

    def __init__(
        self,
        api_base_url: str,
        *,
        ca_file: str | None = None,
        timeout_seconds: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url = validate_https_url(api_base_url, "api_base_url")
        if transport is not None:
            self._client = httpx.Client(
                base_url=self._base_url,
                transport=transport,
                timeout=timeout_seconds,
                follow_redirects=False,
                trust_env=False,
            )
        else:
            ctx = ssl.create_default_context(cafile=ca_file)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            self._client = httpx.Client(
                base_url=self._base_url,
                verify=ctx,
                timeout=timeout_seconds,
                follow_redirects=False,
                trust_env=False,
            )

    def close(self) -> None:
        self._client.close()

    def list_actions(
        self,
        token: str,
        *,
        status: str | None = "pending",
        limit: int = 50,
        cursor: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        params: dict[str, Any] = {"limit": limit}
        if status:
            params["status"] = status
        if cursor:
            params["cursor"] = cursor
        r = self._client.get(
            "/v1/actions",
            params=params,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        )
        return r.status_code, loads_strict_object(r.content, max_bytes=INSPECT_MAX_RESPONSE_BYTES)

    def inspect(self, action_id: str, token: str) -> tuple[int, dict[str, Any]]:
        r = self._client.get(
            f"/v1/actions/{quote(action_id, safe='')}",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        )
        return r.status_code, loads_strict_object(r.content, max_bytes=INSPECT_MAX_RESPONSE_BYTES)

    def review(
        self,
        *,
        action_id: str,
        token: str,
        decision: str,
        effect_fingerprint: str,
        policy_version: str,
        reason: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        payload: dict[str, Any] = {
            "decision": decision,
            "effect_fingerprint": effect_fingerprint,
            "policy_version": policy_version,
        }
        if reason is not None:
            payload["reason"] = reason
        r = self._client.post(
            f"/v1/actions/{quote(action_id, safe='')}/reviews",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            json=payload,
        )
        return r.status_code, loads_strict_object(r.content, max_bytes=INSPECT_MAX_RESPONSE_BYTES)

    def resolve_manual(
        self,
        *,
        action_id: str,
        token: str,
        outcome: str,
        effect_fingerprint: str,
        resolution_note: str,
        receipt_id: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        payload: dict[str, Any] = {
            "outcome": outcome,
            "effect_fingerprint": effect_fingerprint,
            "resolution_note": resolution_note,
        }
        if receipt_id is not None:
            payload["receipt_id"] = receipt_id
        r = self._client.post(
            f"/v1/actions/{quote(action_id, safe='')}/resolve",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            json=payload,
        )
        return r.status_code, loads_strict_object(r.content, max_bytes=INSPECT_MAX_RESPONSE_BYTES)


class LocalReviewerUIServer:
    """Zero-CDN local Web UI bound strictly to 127.0.0.1 for human approvers."""

    def __init__(self, api_client: ReviewerAPIClient, *, port: int = 8090) -> None:
        self._api_client = api_client
        self._port = port
        self._server: ThreadingHTTPServer | None = None

    @property
    def server_address(self) -> tuple[str, int]:
        if self._server is None:
            return ("127.0.0.1", self._port)
        host, port = self._server.server_address[:2]
        return (str(host), int(port))

    def start(self) -> None:
        import threading

        api_client = self._api_client
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _is_allowed_host(self) -> bool:
                host_hdr = (self.headers.get("Host") or "").strip().lower()
                _, bound_port = outer.server_address
                return host_hdr in {
                    f"127.0.0.1:{bound_port}",
                    f"localhost:{bound_port}",
                    "127.0.0.1",
                    "localhost",
                }

            def _is_allowed_origin(self) -> bool:
                sec_fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
                if sec_fetch_site and sec_fetch_site not in {"same-origin", "none"}:
                    return False
                origin = (self.headers.get("Origin") or "").strip().lower()
                if not origin:
                    return True
                _, bound_port = outer.server_address
                return origin in {
                    f"http://127.0.0.1:{bound_port}",
                    f"http://localhost:{bound_port}",
                }

            def do_GET(self) -> None:  # noqa: N802
                if not self._is_allowed_host():
                    self._send(403, "application/json", b'{"error":"invalid_host"}')
                    return
                if self.path == "/":
                    self._send(200, "text/html; charset=utf-8", REVIEWER_HTML.encode("utf-8"))
                else:
                    self._send(404, "application/json", b'{"error":"not_found"}')

            def do_POST(self) -> None:  # noqa: N802
                if not self._is_allowed_host() or not self._is_allowed_origin():
                    self._send(403, "application/json", b'{"error":"cross_origin_forbidden"}')
                    return
                raw_len = self.headers.get("Content-Length", "0")
                try:
                    length = int(raw_len)
                except ValueError:
                    self._send(400, "application/json", b'{"error":"invalid_content_length"}')
                    return
                if length < 0:
                    self._send(400, "application/json", b'{"error":"invalid_content_length"}')
                    return
                if length > PROXY_MAX_REQUEST_BYTES:
                    self._send(413, "application/json", b'{"error":"payload_too_large"}')
                    return

                raw = self.rfile.read(length)
                try:
                    req = loads_strict_object(raw, max_bytes=PROXY_MAX_REQUEST_BYTES)
                except PayloadTooLargeError:
                    self._send(413, "application/json", b'{"error":"payload_too_large"}')
                    return
                except StrictJSONError:
                    self._send(400, "application/json", b'{"error":"invalid_json"}')
                    return

                token = str(req.get("token", "")).strip()
                if not token:
                    self._send(400, "application/json", b'{"error":"missing_token"}')
                    return

                try:
                    if self.path == "/proxy/list":
                        status_code, body = api_client.list_actions(
                            token,
                            status=req.get("status"),
                            limit=int(req.get("limit", 50)),
                            cursor=req.get("cursor"),
                        )
                        self._send(status_code, "application/json", json.dumps(body).encode("utf-8"))
                        return

                    action_id = str(req.get("action_id", "")).strip()
                    if not action_id:
                        self._send(400, "application/json", b'{"error":"missing_action_id"}')
                        return

                    if self.path == "/proxy/inspect":
                        status, body = api_client.inspect(action_id, token)
                        self._send(status, "application/json", json.dumps(body).encode("utf-8"))
                    elif self.path == "/proxy/review":
                        status, body = api_client.review(
                            action_id=action_id,
                            token=token,
                            decision=str(req.get("decision", "")),
                            effect_fingerprint=str(req.get("effect_fingerprint", "")),
                            policy_version=str(req.get("policy_version", "")),
                            reason=req.get("reason"),
                        )
                        self._send(status, "application/json", json.dumps(body).encode("utf-8"))
                    elif self.path == "/proxy/resolve":
                        status, body = api_client.resolve_manual(
                            action_id=action_id,
                            token=token,
                            outcome=str(req.get("outcome", "")),
                            effect_fingerprint=str(req.get("effect_fingerprint", "")),
                            resolution_note=str(req.get("resolution_note", "")),
                            receipt_id=req.get("receipt_id"),
                        )
                        self._send(status, "application/json", json.dumps(body).encode("utf-8"))
                    else:
                        self._send(404, "application/json", b'{"error":"not_found"}')
                except (httpx.HTTPError, StrictJSONError, PayloadTooLargeError, ValueError):
                    self._send(502, "application/json", b'{"error":"upstream_harness_api_error"}')

            def _send(self, code: int, content_type: str, body: bytes) -> None:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Pragma", "no-cache")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                    "connect-src 'self'; frame-ancestors 'none'",
                )
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", self._port), _Handler)
        threading.Thread(
            target=self._server.serve_forever, name="harness-reviewer-ui", daemon=True
        ).start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None


def _resolve_cli_token(args: argparse.Namespace) -> str:
    if getattr(args, "token", None):
        return str(args.token).strip()
    env_name = getattr(args, "token_env", "HARNESS_REVIEWER_TOKEN")
    env_val = os.environ.get(env_name, "").strip()
    if env_val:
        return env_val
    if not sys.stdin.isatty():
        return sys.stdin.read().strip()
    return getpass.getpass("Reviewer RS256 Bearer Token: ").strip()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI Harness Independent Reviewer CLI & Local Web UI")
    parser.add_argument("--api-url", required=True, help="HTTPS URL of Harness API")
    parser.add_argument("--ca-file", default=None, help="Optional CA bundle PEM path")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_insp = sub.add_parser("inspect", help="Inspect a pending action proposal")
    p_insp.add_argument("--action-id", required=True)
    p_insp.add_argument("--token", default=None, help="Bearer token (prefer --token-env or prompt)")
    p_insp.add_argument("--token-env", default="HARNESS_REVIEWER_TOKEN")

    for dec in ("approve", "reject"):
        p_dec = sub.add_parser(dec, help=f"Submit a bound {dec} decision")
        p_dec.add_argument("--action-id", required=True)
        p_dec.add_argument("--token", default=None, help="Bearer token (prefer --token-env or prompt)")
        p_dec.add_argument("--token-env", default="HARNESS_REVIEWER_TOKEN")
        p_dec.add_argument("--fingerprint", required=True)
        p_dec.add_argument("--policy-version", required=True)
        p_dec.add_argument("--reason", default=None)

    p_ui = sub.add_parser("serve-ui", help="Run local 127.0.0.1 Reviewer Web UI")
    p_ui.add_argument("--port", type=int, default=8090)

    args = parser.parse_args(argv)
    client = ReviewerAPIClient(args.api_url, ca_file=args.ca_file)
    try:
        if args.cmd == "inspect":
            token = _resolve_cli_token(args)
            code, body = client.inspect(args.action_id, token)
            print(json.dumps({"status_code": code, "body": body}, indent=2))
            return 0 if code == 200 else 1
        if args.cmd in ("approve", "reject"):
            token = _resolve_cli_token(args)
            code, body = client.review(
                action_id=args.action_id,
                token=token,
                decision=args.cmd,
                effect_fingerprint=args.fingerprint,
                policy_version=args.policy_version,
                reason=args.reason,
            )
            print(json.dumps({"status_code": code, "body": body}, indent=2))
            return 0 if code == 200 else 1
        ui = LocalReviewerUIServer(client, port=args.port)
        ui.start()
        host, port = ui.server_address
        print(f"Reviewer UI listening on http://{host}:{port} (Ctrl+C to stop)")
        try:
            import time

            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            ui.stop()
        return 0
    finally:
        client.close()


__all__ = [
    "LocalReviewerUIServer",
    "REVIEWER_HTML",
    "ReviewerAPIClient",
    "main",
]
