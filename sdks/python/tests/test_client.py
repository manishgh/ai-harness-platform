"""Comprehensive verification suite for ``ai-harness-sdk`` (Release 1).

Exercises real TLS 1.2+ and mutual-TLS (mTLS) loopback ``ThreadingHTTPServer``
instances with dynamically generated X.509 certificates to verify:
  - Zero third-party runtime dependencies in ``pyproject.toml`` and ``src/``
  - All URL, TLS/mTLS, timeout, size, and token configuration rejections
  - 32 KiB outbound request byte cap prior to network transmission
  - Strict JSON parsing (UTF-8/UTF-16 BOM, invalid UTF-8, duplicate keys at any
    depth, NaN/Infinity, unknown fields, trailing data)
  - HTTP 3xx redirect rejection with zero redirect following
  - ``Cache-Control: no-store`` enforcement on protected ``/v1/*`` 2xx responses
  - Streaming ``max_response_bytes`` enforcement (declared and undeclared)
  - All 4 governed HTTPS operations + 201/200 idempotent replay + 2 probes
  - Mutual TLS client certificate enforcement (valid, missing, untrusted)
  - Typed ``HarnessAPIError`` parsing with zero Bearer/JWT/prompt/note/CRLF leakage
  - Deterministic socket timeout with zero automatic retries
"""

from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import FrozenInstanceError, dataclass
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import ssl
import sys
import threading
import time
import tomllib
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import pytest

from ai_harness_sdk import (
    DEFAULT_MAX_RESPONSE_BYTES,
    INTERNAL_NOTE_ACTION,
    KNOWLEDGE_ROUTE,
    MAX_REQUEST_BYTES,
    ActionInspectionResponse,
    ActionProposalRequest,
    ActionProposalResponse,
    ActionReviewRequest,
    ActionReviewResponse,
    ActionStatus,
    ClientConfig,
    HarnessAPIError,
    HarnessClient,
    HarnessConfigError,
    HarnessError,
    HarnessTransportError,
    HarnessValidationError,
    HealthResponse,
    InferenceRequest,
    InferenceResponse,
    ReadinessResponse,
    ReviewDecision,
    __version__,
    dumps_bounded_json,
    loads_strict_object,
    redact_sensitive_text,
    validate_https_base_url,
)

SDK_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_JWT = (
    "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleS0yMDI2LTAxIiwidHlwIjoiSldUIn0."
    "eyJpc3MiOiJodHRwczovL2lkcC5jb3JwLmludGVybmFsIiwic3ViIjoiYWdlbnQtMDEifQ."
    "c2lnbmF0dXJlX3BsYWNlaG9sZGVyX3ZhbHVlXzEyMzQ1Njc4OTA"
)


# ---------------------------------------------------------------------------
# Dynamic X.509 Certificate & Loopback TLS / mTLS Server Fixtures
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CertBundle:
    ca_file: Path
    ca_pem: str
    server_cert: Path
    server_key: Path
    client_cert: Path
    client_key: Path
    untrusted_ca_file: Path
    untrusted_client_cert: Path
    untrusted_client_key: Path


def _write_pem_pair(
    directory: Path,
    name: str,
    key: rsa.RSAPrivateKey,
    cert: x509.Certificate,
) -> tuple[Path, Path]:
    cert_path = directory / f"{name}.crt"
    key_path = directory / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _make_ca(cn: str, now: datetime) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _make_leaf(
    cn: str,
    ca_key: rsa.RSAPrivateKey,
    ca_cert: x509.Certificate,
    now: datetime,
    *,
    is_server: bool,
) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
    )
    if is_server:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        ).add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
    else:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
    return key, builder.sign(ca_key, hashes.SHA256())


@pytest.fixture(scope="module")
def certs(tmp_path_factory: pytest.TempPathFactory) -> CertBundle:
    cert_dir = tmp_path_factory.mktemp("sdk_tls_certs")
    now = datetime.now(timezone.utc)

    ca_key, ca_cert = _make_ca("Harness SDK Test Root CA", now)
    ca_pem_bytes = ca_cert.public_bytes(serialization.Encoding.PEM)
    ca_file = cert_dir / "ca.crt"
    ca_file.write_bytes(ca_pem_bytes)

    srv_key, srv_cert = _make_leaf(
        "127.0.0.1", ca_key, ca_cert, now, is_server=True
    )
    server_cert, server_key = _write_pem_pair(cert_dir, "server", srv_key, srv_cert)

    cli_key, cli_cert = _make_leaf(
        "sdk-client", ca_key, ca_cert, now, is_server=False
    )
    client_cert, client_key = _write_pem_pair(cert_dir, "client", cli_key, cli_cert)

    rogue_ca_key, rogue_ca_cert = _make_ca("Rogue Untrusted CA", now)
    untrusted_ca_file = cert_dir / "rogue_ca.crt"
    untrusted_ca_file.write_bytes(
        rogue_ca_cert.public_bytes(serialization.Encoding.PEM)
    )
    rogue_cli_key, rogue_cli_cert = _make_leaf(
        "rogue-client", rogue_ca_key, rogue_ca_cert, now, is_server=False
    )
    untrusted_client_cert, untrusted_client_key = _write_pem_pair(
        cert_dir, "rogue_client", rogue_cli_key, rogue_cli_cert
    )

    return CertBundle(
        ca_file=ca_file,
        ca_pem=ca_pem_bytes.decode("ascii"),
        server_cert=server_cert,
        server_key=server_key,
        client_cert=client_cert,
        client_key=client_key,
        untrusted_ca_file=untrusted_ca_file,
        untrusted_client_cert=untrusted_client_cert,
        untrusted_client_key=untrusted_client_key,
    )


@dataclass
class RecordedRequest:
    method: str
    path: str
    headers: dict[str, str]
    body: bytes


@dataclass
class MockResponseSpec:
    status: int = 200
    headers: dict[str, str] | list[tuple[str, str]] | None = None
    body: bytes = b"{}"
    omit_content_length: bool = False
    delay_seconds: float = 0.0


RouteHandler = Callable[[RecordedRequest], MockResponseSpec]


class LocalTLSServer:
    """Real loopback TLS 1.2+ / mTLS ``ThreadingHTTPServer`` test harness."""

    def __init__(
        self,
        bundle: CertBundle,
        handler_fn: RouteHandler,
        *,
        require_client_cert: bool = False,
    ) -> None:
        self.bundle = bundle
        self.handler_fn = handler_fn
        self.require_client_cert = require_client_cert
        self.requests: list[RecordedRequest] = []
        self._lock = threading.Lock()

        outer = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _dispatch(self) -> None:
                raw_len = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(raw_len) if raw_len > 0 else b""
                header_Snapshot = {k.lower(): v for k, v in self.headers.items()}
                recorded = RecordedRequest(
                    method=self.command,
                    path=self.path,
                    headers=header_Snapshot,
                    body=body,
                )
                with outer._lock:
                    outer.requests.append(recorded)

                spec = outer.handler_fn(recorded)
                if spec.delay_seconds > 0:
                    time.sleep(spec.delay_seconds)

                self.send_response(spec.status)
                header_items: list[tuple[str, str]] = []
                if isinstance(spec.headers, dict):
                    header_items = list(spec.headers.items())
                elif isinstance(spec.headers, list):
                    header_items = list(spec.headers)

                has_ct = any(k.lower() == "content-type" for k, _ in header_items)
                if not has_ct:
                    self.send_header("Content-Type", "application/json")
                for k, v in header_items:
                    self.send_header(k, v)
                if not spec.omit_content_length:
                    self.send_header("Content-Length", str(len(spec.body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if spec.body:
                    self.wfile.write(spec.body)
                self.wfile.flush()

            def do_GET(self) -> None:  # noqa: N802
                self._dispatch()

            def do_POST(self) -> None:  # noqa: N802
                self._dispatch()

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._httpd.daemon_threads = True

        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        srv_ctx.load_cert_chain(
            certfile=str(bundle.server_cert),
            keyfile=str(bundle.server_key),
        )
        if require_client_cert:
            srv_ctx.load_verify_locations(cafile=str(bundle.ca_file))
            srv_ctx.verify_mode = ssl.CERT_REQUIRED

        self._httpd.socket = srv_ctx.wrap_socket(self._httpd.socket, server_side=True)
        self.port: int = int(self._httpd.server_address[1])
        self.base_url: str = f"https://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def request_count(self) -> int:
        with self._lock:
            return len(self.requests)

    def __enter__(self) -> LocalTLSServer:
        self._thread.start()
        return self

    def __exit__(self, *_: Any) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3.0)


# ---------------------------------------------------------------------------
# 1. Packaging, Zero-External-Dependency, and Frozen Model Invariants
# ---------------------------------------------------------------------------


def test_zero_external_runtime_dependencies_and_packaging() -> None:
    assert __version__ == "1.0.0"
    assert MAX_REQUEST_BYTES == 32 * 1024
    assert DEFAULT_MAX_RESPONSE_BYTES == 128 * 1024

    pyproject_data = tomllib.loads(
        (SDK_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    )
    project = pyproject_data["project"]
    assert project["name"] == "ai-harness-sdk"
    assert project["version"] == "1.0.0"
    assert project["requires-python"] == ">=3.12"
    assert project["dependencies"] == []

    stdlib_names = sys.stdlib_module_names | {"ai_harness_sdk"}
    src_files = sorted((SDK_ROOT / "src" / "ai_harness_sdk").glob("*.py"))
    assert len(src_files) >= 5

    for py_file in src_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_mod = alias.name.split(".")[0]
                    assert top_mod in stdlib_names, (
                        f"Third-party import {top_mod!r} found in {py_file.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                top_mod = node.module.split(".")[0]
                assert top_mod in stdlib_names, (
                    f"Third-party import {top_mod!r} found in {py_file.name}"
                )


def test_frozen_dataclasses_and_secret_free_repr() -> None:
    secret_prompt = "TOP_SECRET_PROMPT_99123"
    secret_note = "CONFIDENTIAL_NOTE_88412"
    secret_reason = "SENSITIVE_REASON_77119"
    fake_pem = "-----BEGIN CERTIFICATE-----\nSECRET_CA_MATERIAL\n-----END CERTIFICATE-----"

    infer_req = InferenceRequest(run_id="run-1", prompt=secret_prompt)
    assert infer_req.route == KNOWLEDGE_ROUTE
    assert infer_req.prompt == secret_prompt
    assert secret_prompt not in repr(infer_req)
    with pytest.raises(FrozenInstanceError):
        infer_req.run_id = "mutated"  # type: ignore[misc]

    prop_req = ActionProposalRequest(
        run_id="run-1",
        idempotency_key="idem-1",
        target_id="ticket-1",
        ticket_revision="rev-1",
        note=secret_note,
    )
    assert prop_req.action_type == INTERNAL_NOTE_ACTION
    assert prop_req.note == secret_note
    assert secret_note not in repr(prop_req)

    review_req = ActionReviewRequest(
        decision=ReviewDecision.APPROVE,
        effect_fingerprint="fp-1",
        policy_version="pv-1",
        reason=secret_reason,
    )
    assert secret_reason not in repr(review_req)

    cfg = ClientConfig(
        base_url="https://127.0.0.1:8443",
        ca_pem=fake_pem,
    )
    assert "SECRET_CA_MATERIAL" not in repr(cfg)


# ---------------------------------------------------------------------------
# 2. Configuration, URL, TLS/mTLS, and Token Provider Rejections
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "http://127.0.0.1:8443",
        "http://localhost:8443",
        "http://harness.corp.internal",
        "ws://harness.corp.internal",
        "ftp://harness.corp.internal",
        "https://",
        "https://user:SuperSecretPass123@harness.corp.internal",
        "https://token@harness.corp.internal",
        "https://harness.corp.internal#frag",
        "https://harness.corp.internal#",
        "https://harness.corp.internal?env=prod",
        "https://harness.corp.internal?",
        "https://harness.corp.internal/v1\\actions",
        "https://harness.corp.internal:0",
        "https://harness.corp.internal:65536",
        "https://harness.corp.internal:abc",
        "https://harness.corp.internal:",
        "https://harness.corp.internal/../admin",
        "https://harness.corp.internal/./v1",
        "https://harness.corp.internal/%2e%2e/admin",
        "https://harness.corp.internal//double",
        " https://harness.corp.internal",
        "https://harness.corp.internal ",
        "https://harness.corp.internal\r\nX-Injected: 1",
        "https://example.invalid",
        "https://service.invalid:8443",
        "https://replace-me",
        "https://replace_me.corp.internal",
        "https://placeholder.corp.internal",
        "https://todo.corp.internal",
        "https://changeme",
        "https://tbd",
    ],
)
def test_validate_https_base_url_rejects_insecure_or_malformed_urls(
    bad_url: str,
) -> None:
    with pytest.raises(HarnessConfigError) as exc_info:
        validate_https_base_url(bad_url)
    assert "SuperSecretPass123" not in str(exc_info.value)


def test_validate_https_base_url_normalizes_valid_https_origins() -> None:
    assert validate_https_base_url("https://127.0.0.1:8443/") == "https://127.0.0.1:8443"
    assert validate_https_base_url("https://localhost:9443") == "https://localhost:9443"
    assert (
        validate_https_base_url("https://harness.corp.internal/gateway/")
        == "https://harness.corp.internal/gateway"
    )
    assert validate_https_base_url("https://[::1]:8443/") == "https://[::1]:8443"


def test_client_config_rejections_and_hardened_ssl_context(
    certs: CertBundle,
    tmp_path: Path,
) -> None:
    # Plain HTTP rejected on client construction
    with pytest.raises(HarnessConfigError):
        HarnessClient(ClientConfig(base_url="http://127.0.0.1:8443"))

    # Unpaired mTLS cert_file / key_file rejected
    with pytest.raises(HarnessConfigError):
        HarnessClient(
            ClientConfig(
                base_url="https://127.0.0.1:8443",
                ca_file=certs.ca_file,
                cert_file=certs.client_cert,
                key_file=None,
            )
        )
    with pytest.raises(HarnessConfigError):
        HarnessClient(
            ClientConfig(
                base_url="https://127.0.0.1:8443",
                ca_file=certs.ca_file,
                cert_file=None,
                key_file=certs.client_key,
            )
        )

    # Nonexistent files rejected
    with pytest.raises(HarnessConfigError):
        HarnessClient(
            ClientConfig(
                base_url="https://127.0.0.1:8443",
                ca_file=tmp_path / "missing_ca.crt",
            )
        )

    # Malformed inline ca_pem rejected
    with pytest.raises(HarnessConfigError):
        HarnessClient(
            ClientConfig(
                base_url="https://127.0.0.1:8443",
                ca_pem="not-a-valid-pem-bundle",
            )
        )

    # Invalid timeout_seconds, max_response_bytes, require_no_store, token_provider, user_agent
    for invalid_timeout in (0, -1.5, float("nan"), float("inf"), True):
        with pytest.raises(HarnessConfigError):
            HarnessClient(
                ClientConfig(
                    base_url="https://127.0.0.1:8443",
                    timeout_seconds=invalid_timeout,  # type: ignore[arg-type]
                )
            )

    for invalid_max_bytes in (0, -100, True, "1024"):
        with pytest.raises(HarnessConfigError):
            HarnessClient(
                ClientConfig(
                    base_url="https://127.0.0.1:8443",
                    max_response_bytes=invalid_max_bytes,  # type: ignore[arg-type]
                )
            )

    with pytest.raises(HarnessConfigError):
        HarnessClient(
            ClientConfig(
                base_url="https://127.0.0.1:8443",
                require_no_store="yes",  # type: ignore[arg-type]
            )
        )

    with pytest.raises(HarnessConfigError):
        HarnessClient(
            ClientConfig(
                base_url="https://127.0.0.1:8443",
                token_provider="static-string-not-callable",  # type: ignore[arg-type]
            )
        )

    with pytest.raises(HarnessConfigError):
        HarnessClient(
            ClientConfig(
                base_url="https://127.0.0.1:8443",
                user_agent="bad-agent\r\nX-Injected: true",
            )
        )

    # Verify hardened SSLContext attributes on valid mTLS client
    valid_client = HarnessClient(
        ClientConfig(
            base_url="https://127.0.0.1:8443",
            token_provider=lambda: SAMPLE_JWT,
            ca_pem=certs.ca_pem.encode("ascii"),
            cert_file=certs.client_cert,
            key_file=certs.client_key,
        )
    )
    ctx = valid_client.ssl_context
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert bool(ctx.options & ssl.OP_NO_COMPRESSION)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    valid_client.close()


# ---------------------------------------------------------------------------
# 3. Strict JSON & >32 KiB Client-Side Request Cap Verification
# ---------------------------------------------------------------------------


def test_strict_json_rejects_bom_invalid_utf8_duplicates_nan_and_trailing_data() -> None:
    # UTF-8 & UTF-16 BOM rejected
    with pytest.raises(HarnessValidationError, match="BOM"):
        loads_strict_object(b'\xef\xbb\xbf{"status":"ok"}')
    with pytest.raises(HarnessValidationError, match="BOM"):
        loads_strict_object("\ufeff{\"status\":\"ok\"}")
    with pytest.raises(HarnessValidationError, match="BOM"):
        loads_strict_object(b'\xff\xfe{"status":"ok"}')

    # Invalid UTF-8 rejected
    with pytest.raises(HarnessValidationError, match="UTF-8"):
        loads_strict_object(b'{"status":"\xff\xfe"}')

    # Duplicate keys rejected at top-level, nested objects, and inside arrays
    with pytest.raises(HarnessValidationError, match="Duplicate"):
        loads_strict_object(b'{"a":1,"a":2}')
    with pytest.raises(HarnessValidationError, match="Duplicate"):
        loads_strict_object(b'{"outer":{"inner":1,"inner":2}}')
    with pytest.raises(HarnessValidationError, match="Duplicate"):
        loads_strict_object(b'{"items":[{"k":"v1"},{"x":0,"k":"v2","x":1}]}')

    # NaN, Infinity, -Infinity rejected
    for bad_num in (b'{"v":NaN}', b'{"v":Infinity}', b'{"v":-Infinity}'):
        with pytest.raises(HarnessValidationError, match="Non-standard"):
            loads_strict_object(bad_num)

    # Top-level non-object & trailing garbage rejected
    with pytest.raises(HarnessValidationError, match="object"):
        loads_strict_object(b'[{"a":1}]')
    with pytest.raises(HarnessValidationError, match="Malformed"):
        loads_strict_object(b'{"a":1}{"b":2}')

    # Outbound dumps_bounded_json rejects NaN and >32 KiB
    with pytest.raises(HarnessValidationError):
        dumps_bounded_json({"x": float("nan")})
    with pytest.raises(HarnessValidationError, match="exceeds"):
        dumps_bounded_json({"blob": "a" * (MAX_REQUEST_BYTES + 1)})


def test_client_enforces_32kib_cap_and_request_validation_before_network(
    certs: CertBundle,
) -> None:
    def _unexpected_handler(_req: RecordedRequest) -> MockResponseSpec:
        raise AssertionError("Server must not be contacted when client validation fails")

    with LocalTLSServer(certs, _unexpected_handler) as server:
        client = HarnessClient(
            base_url=server.base_url,
            token_provider=lambda: SAMPLE_JWT,
            ca_file=certs.ca_file,
        )

        # 1. >32 KiB via 32,768 ASCII chars + JSON envelope overhead (> 32,768 total UTF-8 bytes)
        with pytest.raises(HarnessValidationError, match="32768"):
            client.infer(
                InferenceRequest(
                    run_id="run-oversized-ascii",
                    route=KNOWLEDGE_ROUTE,
                    prompt="A" * 32_750,
                )
            )

        # 2. >32 KiB via multi-byte UTF-8 code points (12,000 3-byte chars = 36,000 UTF-8 bytes,
        # even though len(prompt) == 12,000 <= 32,768 character limit!)
        with pytest.raises(HarnessValidationError, match="32768"):
            client.propose_action(
                ActionProposalRequest(
                    run_id="run-oversized-utf8",
                    idempotency_key="idem-utf8",
                    action_type=INTERNAL_NOTE_ACTION,
                    target_id="ticket-100",
                    ticket_revision="rev-1",
                    note="\u20ac" * 12_000,
                )
            )

        # 3. Unknown field in request mapping rejected
        with pytest.raises(HarnessValidationError, match="Unknown"):
            client.infer(
                {
                    "run_id": "run-1",
                    "route": KNOWLEDGE_ROUTE,
                    "prompt": "Hello",
                    "unexpected_field": True,
                }
            )

        # 4. Invalid route / action_type / decision / path traversal action_id
        with pytest.raises(HarnessValidationError):
            client.infer(
                InferenceRequest(run_id="run-1", route="ungoverned.v2", prompt="Hello")
            )
        with pytest.raises(HarnessValidationError):
            client.propose_action(
                ActionProposalRequest(
                    run_id="run-1",
                    idempotency_key="idem-1",
                    action_type="helpdesk.delete_ticket.v1",
                    target_id="t-1",
                    ticket_revision="r-1",
                    note="Note",
                )
            )
        for bad_id in ("", "   ", "../admin", "act/123", "act?x=1", "act%2f123", " leading"):
            with pytest.raises(HarnessValidationError):
                client.inspect_action(bad_id)

        with pytest.raises(HarnessValidationError):
            client.review_action(
                "act_123",
                ActionReviewRequest(
                    decision="maybe",  # type: ignore[arg-type]
                    effect_fingerprint="fp-1",
                    policy_version="pv-1",
                ),
            )

        # 5. Invalid token from token_provider rejected before socket connection
        for bad_token in ("", "   ", "tok with spaces", "tok\r\nX-Evil: 1"):
            bad_tok_client = HarnessClient(
                base_url=server.base_url,
                token_provider=lambda tok=bad_token: tok,
                ca_file=certs.ca_file,
            )
            with pytest.raises(HarnessConfigError):
                bad_tok_client.infer(
                    InferenceRequest(run_id="run-1", prompt="Valid prompt")
                )

        assert server.request_count == 0


# ---------------------------------------------------------------------------
# 4. All 4 Governed Operations + 201/200 Replay + Health/Readiness Probes
# ---------------------------------------------------------------------------


def test_all_four_operations_idempotent_replay_and_probes_end_to_end(
    certs: CertBundle,
) -> None:
    proposal_calls = 0

    def _router(req: RecordedRequest) -> MockResponseSpec:
        nonlocal proposal_calls
        assert req.headers.get("accept") == "application/json"
        assert req.headers.get("accept-encoding") == "identity"

        if req.path == "/healthz" and req.method == "GET":
            assert "authorization" not in req.headers
            return MockResponseSpec(
                status=200,
                body=json.dumps({"status": "ok", "role": "api"}).encode("utf-8"),
            )

        if req.path == "/readyz" and req.method == "GET":
            assert "authorization" not in req.headers
            return MockResponseSpec(
                status=200,
                body=json.dumps({"status": "ready"}).encode("utf-8"),
            )

        # Protected /v1/* endpoints must carry Bearer JWT
        assert req.headers.get("authorization") == f"Bearer {SAMPLE_JWT}"
        no_store = {"Cache-Control": "no-store"}

        if req.path == "/v1/inference" and req.method == "POST":
            payload = loads_strict_object(req.body)
            assert payload == {
                "run_id": "run_001",
                "route": "knowledge.v1",
                "prompt": "How do we rotate tenant signing keys?",
            }
            return MockResponseSpec(
                status=200,
                headers=no_store,
                body=json.dumps(
                    {
                        "run_id": "run_001",
                        "route": "knowledge.v1",
                        "output": "Follow KMS runbook section 4.2.",
                        "policy_version": "pol_2026_12",
                        "provider": "corp-llm",
                        "model": "enterprise-instruct-v1",
                        "region": "us-east-1",
                        "data_classification": "internal",
                        "cached": False,
                    }
                ).encode("utf-8"),
            )

        if req.path == "/v1/actions" and req.method == "POST":
            proposal_calls += 1
            payload = loads_strict_object(req.body)
            assert payload["action_type"] == INTERNAL_NOTE_ACTION
            status_code = 201 if proposal_calls == 1 else 200
            return MockResponseSpec(
                status=status_code,
                headers=no_store,
                body=json.dumps(
                    {
                        "action_id": "act_9f8e7d6c",
                        "idempotency_key": payload["idempotency_key"],
                        "status": "pending",
                        "action_type": "helpdesk.internal_note.v1",
                        "target_id": payload["target_id"],
                        "ticket_revision": payload["ticket_revision"],
                        "actor": "agent-triage-01",
                        "policy_version": "pol_2026_12",
                        "effect_fingerprint": "sha256:abcdef0123456789",
                        "expires_at": "2026-12-30T23:00:00Z",
                        "created_at": "2026-12-30T22:45:00Z",
                    }
                ).encode("utf-8"),
            )

        if req.path == "/v1/actions/act_9f8e7d6c" and req.method == "GET":
            return MockResponseSpec(
                status=200,
                headers=no_store,
                body=json.dumps(
                    {
                        "action_id": "act_9f8e7d6c",
                        "idempotency_key": "idem_42",
                        "status": "pending",
                        "action_type": "helpdesk.internal_note.v1",
                        "target_id": "ticket_4821",
                        "ticket_revision": "rev_3",
                        "note": "Verified identity reset factors.",
                        "actor": "agent-triage-01",
                        "reviewer": None,
                        "policy_version": "pol_2026_12",
                        "effect_fingerprint": "sha256:abcdef0123456789",
                        "receipt_id": None,
                        "reason": None,
                        "expires_at": "2026-12-30T23:00:00Z",
                        "created_at": "2026-12-30T22:45:00Z",
                        "updated_at": "2026-12-30T22:45:00Z",
                    }
                ).encode("utf-8"),
            )

        if req.path == "/v1/actions/act_9f8e7d6c/reviews" and req.method == "POST":
            payload = loads_strict_object(req.body)
            assert payload == {
                "decision": "approve",
                "effect_fingerprint": "sha256:abcdef0123456789",
                "policy_version": "pol_2026_12",
                "reason": "Independently verified ticket revision rev_3.",
            }
            return MockResponseSpec(
                status=200,
                headers=no_store,
                body=json.dumps(
                    {
                        "action_id": "act_9f8e7d6c",
                        "status": "queued",
                        "reviewer": "secops-reviewer-02",
                        "policy_version": "pol_2026_12",
                        "effect_fingerprint": "sha256:abcdef0123456789",
                        "reviewed_at": "2026-12-30T22:46:10Z",
                    }
                ).encode("utf-8"),
            )

        return MockResponseSpec(status=404, headers=no_store)

    with LocalTLSServer(certs, _router) as server:
        # Probe client without token_provider using inline ca_pem
        probe_client = HarnessClient(
            ClientConfig(base_url=server.base_url, ca_pem=certs.ca_pem)
        )
        health = probe_client.healthz()
        assert isinstance(health, HealthResponse)
        assert health.status == "ok"
        assert health.role == "api"

        ready = probe_client.readyz()
        assert isinstance(ready, ReadinessResponse)
        assert ready.status == "ready"

        # Protected operations without token_provider fail closed
        with pytest.raises(HarnessConfigError):
            probe_client.inspect_action("act_9f8e7d6c")

        with HarnessClient(
            ClientConfig(
                base_url=server.base_url,
                token_provider=lambda: SAMPLE_JWT,
                ca_file=certs.ca_file,
            )
        ) as client:
            inf = client.infer(
                InferenceRequest(
                    run_id="run_001",
                    route=KNOWLEDGE_ROUTE,
                    prompt="How do we rotate tenant signing keys?",
                )
            )
            assert isinstance(inf, InferenceResponse)
            assert inf.output == "Follow KMS runbook section 4.2."
            assert inf.cached is False

            proposal_req = ActionProposalRequest(
                run_id="run_001",
                idempotency_key="idem_42",
                action_type=INTERNAL_NOTE_ACTION,
                target_id="ticket_4821",
                ticket_revision="rev_3",
                note="Verified identity reset factors.",
            )
            first_prop = client.propose_action(proposal_req)
            assert isinstance(first_prop, ActionProposalResponse)
            assert first_prop.created is True
            assert first_prop.status is ActionStatus.PENDING

            replay_prop = client.propose_action(proposal_req)
            assert replay_prop.created is False
            assert replay_prop.action_id == first_prop.action_id

            inspected = client.inspect_action(first_prop.action_id)
            assert isinstance(inspected, ActionInspectionResponse)
            assert inspected.note == "Verified identity reset factors."
            assert inspected.reviewer is None

            reviewed = client.review_action(
                first_prop.action_id,
                ActionReviewRequest(
                    decision=ReviewDecision.APPROVE,
                    effect_fingerprint=inspected.effect_fingerprint,
                    policy_version=inspected.policy_version,
                    reason="Independently verified ticket revision rev_3.",
                ),
            )
            assert isinstance(reviewed, ActionReviewResponse)
            assert reviewed.status is ActionStatus.QUEUED
            assert reviewed.reviewer == "secops-reviewer-02"

        # Closed client rejects subsequent requests fail-closed
        with pytest.raises(HarnessTransportError, match="closed"):
            client.healthz()


# ---------------------------------------------------------------------------
# 5. Mutual TLS (mTLS) Client Certificate Enforcement
# ---------------------------------------------------------------------------


def test_mtls_enforces_valid_client_certificate_and_rejects_missing_or_untrusted(
    certs: CertBundle,
) -> None:
    def _handler(_req: RecordedRequest) -> MockResponseSpec:
        return MockResponseSpec(
            status=200,
            body=json.dumps({"status": "ok", "role": "api"}).encode("utf-8"),
        )

    with LocalTLSServer(certs, _handler, require_client_cert=True) as mtls_server:
        # 1. Valid client certificate + trusted CA succeeds
        valid_mtls = HarnessClient(
            ClientConfig(
                base_url=mtls_server.base_url,
                ca_file=certs.ca_file,
                cert_file=certs.client_cert,
                key_file=certs.client_key,
                timeout_seconds=5.0,
            )
        )
        assert valid_mtls.healthz().status == "ok"

        # 2. Missing client certificate rejected
        no_client_cert = HarnessClient(
            ClientConfig(
                base_url=mtls_server.base_url,
                ca_file=certs.ca_file,
                timeout_seconds=5.0,
            )
        )
        with pytest.raises(HarnessTransportError):
            no_client_cert.healthz()

        # 3. Untrusted client certificate (signed by rogue CA) rejected
        rogue_client_cert = HarnessClient(
            ClientConfig(
                base_url=mtls_server.base_url,
                ca_file=certs.ca_file,
                cert_file=certs.untrusted_client_cert,
                key_file=certs.untrusted_client_key,
                timeout_seconds=5.0,
            )
        )
        with pytest.raises(HarnessTransportError):
            rogue_client_cert.healthz()

        # 4. Untrusted server CA rejected by client verification
        wrong_server_ca = HarnessClient(
            ClientConfig(
                base_url=mtls_server.base_url,
                ca_file=certs.untrusted_ca_file,
                cert_file=certs.client_cert,
                key_file=certs.client_key,
                timeout_seconds=5.0,
            )
        )
        with pytest.raises(HarnessTransportError):
            wrong_server_ca.healthz()


# ---------------------------------------------------------------------------
# 6. Redirects, Cache-Control: no-store, Oversized & Malformed Responses
# ---------------------------------------------------------------------------


def test_rejects_redirects_missing_no_store_oversized_and_malformed_responses(
    certs: CertBundle,
) -> None:
    mode = "redirect_302"

    valid_inf_dict = {
        "run_id": "run_1",
        "route": "knowledge.v1",
        "output": "Safe output",
        "policy_version": "pv_1",
        "provider": "p1",
        "model": "m1",
        "region": "us-east-1",
        "data_classification": "internal",
        "cached": True,
    }

    def _handler(req: RecordedRequest) -> MockResponseSpec:
        if req.path == "/redirect-target":
            raise AssertionError("Client must NEVER follow 3xx redirect Location")

        if mode == "redirect_302":
            return MockResponseSpec(
                status=302,
                headers={"Location": "/redirect-target", "Cache-Control": "no-store"},
                body=b"",
            )
        if mode == "redirect_307":
            return MockResponseSpec(
                status=307,
                headers={"Location": "https://127.0.0.1/redirect-target"},
                body=b"",
            )
        if mode == "missing_no_store":
            return MockResponseSpec(
                status=200,
                headers={"Cache-Control": "private, max-age=60"},
                body=json.dumps(valid_inf_dict).encode("utf-8"),
            )
        if mode == "oversized_declared":
            big = dict(valid_inf_dict, output="X" * 4096)
            return MockResponseSpec(
                status=200,
                headers={"Cache-Control": "no-store"},
                body=json.dumps(big).encode("utf-8"),
            )
        if mode == "oversized_stream":
            big = dict(valid_inf_dict, output="Y" * 4096)
            return MockResponseSpec(
                status=200,
                headers={"Cache-Control": "no-store"},
                body=json.dumps(big).encode("utf-8"),
                omit_content_length=True,
            )
        if mode == "compressed_gzip":
            return MockResponseSpec(
                status=200,
                headers={"Cache-Control": "no-store", "Content-Encoding": "gzip"},
                body=json.dumps(valid_inf_dict).encode("utf-8"),
            )
        if mode == "duplicate_keys":
            raw = (
                b'{"run_id":"run_1","route":"knowledge.v1","output":"ok",'
                b'"policy_version":"pv_1","provider":"p1","model":"m1",'
                b'"region":"r1","data_classification":"internal","cached":true,"cached":false}'
            )
            return MockResponseSpec(
                status=200,
                headers={"Cache-Control": "no-store"},
                body=raw,
            )
        if mode == "bom_response":
            return MockResponseSpec(
                status=200,
                headers={"Cache-Control": "no-store"},
                body=b"\xef\xbb\xbf" + json.dumps(valid_inf_dict).encode("utf-8"),
            )
        if mode == "unknown_field":
            extra = dict(valid_inf_dict, sneaky_extra="surprise")
            return MockResponseSpec(
                status=200,
                headers={"Cache-Control": "no-store"},
                body=json.dumps(extra).encode("utf-8"),
            )
        if mode == "non_bool_cached":
            bad_bool = dict(valid_inf_dict, cached=1)
            return MockResponseSpec(
                status=200,
                headers={"Cache-Control": "no-store"},
                body=json.dumps(bad_bool).encode("utf-8"),
            )
        return MockResponseSpec(status=500)

    with LocalTLSServer(certs, _handler) as server:
        client = HarnessClient(
            ClientConfig(
                base_url=server.base_url,
                token_provider=lambda: SAMPLE_JWT,
                ca_file=certs.ca_file,
                max_response_bytes=1024,
                require_no_store=True,
            )
        )
        sample_req = InferenceRequest(run_id="run_1", prompt="Check policies")

        mode = "redirect_302"
        with pytest.raises(HarnessTransportError) as exc302:
            client.infer(sample_req)
        assert exc302.value.status_code == 302

        mode = "redirect_307"
        with pytest.raises(HarnessTransportError) as exc307:
            client.infer(sample_req)
        assert exc307.value.status_code == 307

        mode = "missing_no_store"
        with pytest.raises(HarnessTransportError, match="no-store"):
            client.infer(sample_req)

        # Opting out of require_no_store explicitly allows missing Cache-Control: no-store
        relaxed_client = HarnessClient(
            ClientConfig(
                base_url=server.base_url,
                token_provider=lambda: SAMPLE_JWT,
                ca_file=certs.ca_file,
                require_no_store=False,
            )
        )
        assert relaxed_client.infer(sample_req).cached is True

        for failure_mode in (
            "oversized_declared",
            "oversized_stream",
            "compressed_gzip",
            "duplicate_keys",
            "bom_response",
            "unknown_field",
            "non_bool_cached",
        ):
            mode = failure_mode
            with pytest.raises(HarnessTransportError):
                client.infer(sample_req)


# ---------------------------------------------------------------------------
# 7. Typed API Errors & Zero Secret / Prompt / Note / JWT / Control Leakage
# ---------------------------------------------------------------------------


def test_typed_api_errors_scrub_tokens_jwts_prompts_notes_and_control_chars(
    certs: CertBundle,
) -> None:
    secret_prompt = "PATIENT_SSN_000_11_2222_CONFIDENTIAL"
    secret_note = "INTERNAL_INCIDENT_ROOT_KEY_COMPROMISE_NOTE"
    other_jwt = (
        "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsyIn0."
        "eyJzdWIiOiJvdGhlci11c2VyIiwidGVuYW50IjoidDEifQ."
        "YW5vdGhlcl9zaWduYXR1cmVfMTIzNDU2Nzg5MA"
    )

    def _handler(req: RecordedRequest) -> MockResponseSpec:
        if req.path == "/v1/inference":
            # Simulate a buggy proxy/server echoing prompt, active Bearer token,
            # another compact JWT, and CRLF control characters inside a 422 payload
            body = json.dumps(
                {
                    "error": "validation_error\r\nFake-Log-Entry: injected",
                    "detail": [
                        {
                            "loc": ["body", "prompt"],
                            "msg": (
                                f"Rejected {secret_prompt} with Bearer {SAMPLE_JWT} "
                                f"and upstream {other_jwt}"
                            ),
                            "type": "value_error",
                            "input": secret_prompt,
                            "ctx": {"raw": secret_prompt, "token": SAMPLE_JWT},
                        }
                    ],
                }
            ).encode("utf-8")
            return MockResponseSpec(
                status=422,
                headers={"Cache-Control": "no-store"},
                body=body,
            )

        if req.path == "/v1/actions":
            body = json.dumps(
                {
                    "error": "policy_denied",
                    "detail": f"Denied note {secret_note} for token {SAMPLE_JWT}\x00\x07",
                }
            ).encode("utf-8")
            return MockResponseSpec(
                status=403,
                headers={"Cache-Control": "no-store"},
                body=body,
            )

        if req.path == "/readyz":
            return MockResponseSpec(
                status=503,
                body=json.dumps({"status": "not_ready"}).encode("utf-8"),
            )

        return MockResponseSpec(status=500, body=b"<html>raw unparsed crash</html>")

    with LocalTLSServer(certs, _handler) as server:
        client = HarnessClient(
            ClientConfig(
                base_url=server.base_url,
                token_provider=lambda: SAMPLE_JWT,
                ca_file=certs.ca_file,
            )
        )

        with pytest.raises(HarnessAPIError) as exc_422:
            client.infer(InferenceRequest(run_id="run_sec", prompt=secret_prompt))

        err_422 = exc_422.value
        assert isinstance(err_422, HarnessError)
        assert err_422.status_code == 422
        serialized_422 = json.dumps(err_422.to_dict())
        for forbidden in (secret_prompt, SAMPLE_JWT, other_jwt, "\r", "\n", "\x00"):
            assert forbidden not in str(err_422)
            assert forbidden not in repr(err_422)
            assert forbidden not in err_422.error_code
            assert forbidden not in serialized_422
        assert isinstance(err_422.detail, list)
        assert "input" not in err_422.detail[0]
        assert "ctx" not in err_422.detail[0]

        with pytest.raises(HarnessAPIError) as exc_403:
            client.propose_action(
                ActionProposalRequest(
                    run_id="run_sec",
                    idempotency_key="idem_sec",
                    target_id="ticket_9",
                    ticket_revision="rev_1",
                    note=secret_note,
                )
            )
        err_403 = exc_403.value
        assert err_403.status_code == 403
        assert err_403.code == "policy_denied"
        serialized_403 = json.dumps(err_403.to_dict())
        for forbidden in (secret_note, SAMPLE_JWT, "\x00", "\x07"):
            assert forbidden not in str(err_403)
            assert forbidden not in serialized_403

        # 503 readiness failure maps status -> error_code="not_ready"
        with pytest.raises(HarnessAPIError) as exc_503:
            client.readyz()
        assert exc_503.value.status_code == 503
        assert exc_503.value.error_code == "not_ready"

        # Non-JSON 500 body never reflects raw HTML
        with pytest.raises(HarnessAPIError) as exc_500:
            client.inspect_action("act_missing_html")
        assert exc_500.value.status_code == 500
        assert "<html>" not in str(exc_500.value)

    # Direct unit check on redact_sensitive_text
    scrubbed = redact_sensitive_text(
        f"Authorization: Bearer super_secret_tok_123 and {other_jwt}\r\n\x00"
    )
    assert "super_secret_tok_123" not in scrubbed
    assert other_jwt not in scrubbed
    assert "\r" not in scrubbed and "\n" not in scrubbed and "\x00" not in scrubbed


# ---------------------------------------------------------------------------
# 8. Socket Timeout with Zero Automatic Retries
# ---------------------------------------------------------------------------


def test_timeout_enforced_with_zero_automatic_retries(certs: CertBundle) -> None:
    def _slow_handler(_req: RecordedRequest) -> MockResponseSpec:
        return MockResponseSpec(
            status=200,
            headers={"Cache-Control": "no-store"},
            body=b'{"status":"ok"}',
            delay_seconds=0.8,
        )

    with LocalTLSServer(certs, _slow_handler) as server:
        client = HarnessClient(
            ClientConfig(
                base_url=server.base_url,
                token_provider=lambda: SAMPLE_JWT,
                ca_file=certs.ca_file,
                timeout_seconds=0.2,
            )
        )

        with pytest.raises(HarnessTransportError) as exc_info:
            client.infer(
                InferenceRequest(
                    run_id="run_timeout",
                    route=KNOWLEDGE_ROUTE,
                    prompt="Ensure single attempt on timeout.",
                )
            )

        assert exc_info.value.retryable is True
        # Zero retries: server received strictly 1 request
        assert server.request_count == 1


# ---------------------------------------------------------------------------
# 9. Release 2: Reviewer Inbox, Dual-Control Resolution & Audit Events
# ---------------------------------------------------------------------------


def test_release2_list_actions_resolve_manual_and_list_audit_events(
    certs: CertBundle,
) -> None:
    from ai_harness_sdk import (
        ActionListResponse,
        ActionResolveRequest,
        ActionResolveResponse,
        AuditEventListResponse,
        ManualResolutionOutcome,
    )

    no_store = {"Cache-Control": "no-store"}
    secret_res_note = "CONFIDENTIAL_OPS_EVIDENCE_TICKET_9941"
    leaked_mode = False

    def _router(req: RecordedRequest) -> MockResponseSpec:
        if req.method == "GET" and req.path.startswith("/v1/actions?"):
            item: dict[str, Any] = {
                "action_id": "act_manual_1",
                "idempotency_key": "idem_m1",
                "status": "manual",
                "action_type": "helpdesk.internal_note.v1",
                "target_id": "ticket_77",
                "ticket_revision": "rev_9",
                "actor": "agent-svc",
                "reviewer": "rev-1",
                "policy_version": "pv_2",
                "effect_fingerprint": "sha256:abcdef",
                "receipt_id": None,
                "reason": "reconciliation_inconclusive_escalated_to_manual",
                "reconcile_attempts": 4,
                "manual_resolver_1": "op-1",
                "manual_resolver_2": None,
                "expires_at": "2026-12-31T01:15:00Z",
                "dispatch_expires_at": "2026-12-31T01:30:00Z",
                "created_at": "2026-12-31T01:00:00Z",
                "updated_at": "2026-12-31T01:05:00Z",
            }
            if leaked_mode:
                item["note"] = "LEAKED_PLAINTEXT_NOTE"
            return MockResponseSpec(
                status=200,
                headers=no_store,
                body=json.dumps({"items": [item], "next_cursor": "cur_next_1"}).encode("utf-8"),
            )

        if req.method == "POST" and req.path == "/v1/actions/act_manual_1/resolve":
            body = json.loads(req.body.decode("utf-8"))
            if body["outcome"] == "confirmed_not_applied":
                return MockResponseSpec(
                    status=200,
                    headers=no_store,
                    body=json.dumps(
                        {
                            "action_id": "act_manual_1",
                            "status": "resolved_not_applied",
                            "manual_resolver_1": "op-1",
                            "manual_resolver_2": "op-2",
                            "receipt_id": None,
                            "resolution_note": body["resolution_note"],
                            "awaiting_second_operator": False,
                            "updated_at": "2026-12-31T01:10:00Z",
                        }
                    ).encode("utf-8"),
                )
            return MockResponseSpec(
                status=403,
                headers=no_store,
                body=json.dumps(
                    {
                        "error": "dual_control_violation",
                        "detail": f"Denied {secret_res_note} for {SAMPLE_JWT}",
                    }
                ).encode("utf-8"),
            )

        if req.method == "GET" and req.path.startswith("/v1/audit-events"):
            return MockResponseSpec(
                status=200,
                headers=no_store,
                body=json.dumps(
                    {
                        "items": [
                            {
                                "event_id": 42,
                                "event_uuid": "evt_42",
                                "occurred_at": "2026-12-31T01:10:00Z",
                                "tenant": "tenant_a",
                                "actor_role": "api",
                                "event_type": "action.manual_resolved",
                                "run_id": None,
                                "action_id": "act_manual_1",
                                "subject": "op-2",
                                "policy_version": "pv_2",
                                "effect_fingerprint": "sha256:abcdef",
                                "outcome": "resolved_not_applied",
                                "metadata": {"resolver_1": "op-1", "resolver_2": "op-2"},
                            }
                        ],
                        "next_since_event_id": 42,
                    }
                ).encode("utf-8"),
            )

        return MockResponseSpec(status=404, headers=no_store)

    with LocalTLSServer(certs, _router) as server:
        client = HarnessClient(
            ClientConfig(
                base_url=server.base_url,
                token_provider=lambda: SAMPLE_JWT,
                ca_file=certs.ca_file,
            )
        )

        # 1. Reviewer Inbox pagination & status filter
        inbox = client.list_actions(status=ActionStatus.MANUAL, limit=25, cursor="cur_0")
        assert isinstance(inbox, ActionListResponse)
        assert len(inbox.items) == 1
        assert inbox.items[0].status is ActionStatus.MANUAL
        assert inbox.items[0].reconcile_attempts == 4
        assert inbox.items[0].dispatch_expires_at == "2026-12-31T01:30:00Z"
        assert inbox.next_cursor == "cur_next_1"

        # Fail closed if server ever leaks 'note' into list view
        leaked_mode = True
        with pytest.raises(HarnessTransportError, match="Unknown field"):
            client.list_actions(status="manual", limit=10)
        leaked_mode = False

        # Validation on bad limit
        with pytest.raises(HarnessValidationError):
            client.list_actions(limit=201)

        # 2. Dual-control resolution
        res = client.resolve_manual_action(
            "act_manual_1",
            ActionResolveRequest(
                outcome=ManualResolutionOutcome.CONFIRMED_NOT_APPLIED,
                effect_fingerprint="sha256:abcdef",
                resolution_note=secret_res_note,
            ),
        )
        assert isinstance(res, ActionResolveResponse)
        assert res.status is ActionStatus.RESOLVED_NOT_APPLIED
        assert res.awaiting_second_operator is False
        assert res.manual_resolver_2 == "op-2"
        assert secret_res_note not in repr(res)

        # Resolution error scrubs resolution_note and JWT
        with pytest.raises(HarnessAPIError) as exc_403:
            client.resolve_manual_action(
                "act_manual_1",
                ActionResolveRequest(
                    outcome=ManualResolutionOutcome.CONFIRMED_APPLIED,
                    effect_fingerprint="sha256:abcdef",
                    receipt_id="rcpt_1",
                    resolution_note=secret_res_note,
                ),
            )
        assert exc_403.value.status_code == 403
        assert secret_res_note not in str(exc_403.value)
        assert SAMPLE_JWT not in str(exc_403.value)

        # 3. Paged audit events
        audit_page = client.list_audit_events(since_event_id=10, limit=50, action_id="act_manual_1")
        assert isinstance(audit_page, AuditEventListResponse)
        assert len(audit_page.items) == 1
        assert audit_page.items[0].event_id == 42
        assert audit_page.items[0].metadata["resolver_2"] == "op-2"
        assert audit_page.next_since_event_id == 42
