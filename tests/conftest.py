"""Shared fixtures for AI Harness Platform (Release 1) verification suites.

Provides deterministic clocks, RSA-2048 JWT signing helpers, self-signed CA +
server + client X.509 certificates for real mTLS loopback and Uvicorn HTTPS
tests, simulated customer policy/inference/connector services, and migrated
SQLite ledgers.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import httpx
import jwt
import pytest

from harness.api import create_app
from harness.config import APIConfig, DatabaseConfig, JWTConfig, WorkerConfig
from harness.crypto import NoteCipher, generate_encryption_key_b64
from harness.ledger import Ledger
from harness.migrate import apply_migrations
from harness.strict_json import loads_strict_object
from harness.transport import ConnectorClient, PolicyInferenceClient
from harness.worker import ActionWorker


class MutableClock:
    """Deterministic UTC clock for time-travel tests (JWT, cache TTL, expiry, stale claims)."""

    def __init__(self, initial: datetime | None = None) -> None:
        self._now = initial or datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)

    def now(self) -> datetime:
        return self._now

    def epoch(self) -> float:
        return self._now.timestamp()

    def advance(self, seconds: float) -> datetime:
        self._now = self._now + timedelta(seconds=seconds)
        return self._now


@dataclass
class RSAKeyMaterial:
    kid: str
    private_pem: str
    public_pem: str


def generate_rsa_keypair(kid: str = "key-2026-01") -> RSAKeyMaterial:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    public_pem = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )
    return RSAKeyMaterial(kid=kid, private_pem=private_pem, public_pem=public_pem)


@dataclass
class MTLSCertBundle:
    ca_file: Path
    server_cert: Path
    server_key: Path
    client_cert: Path
    client_key: Path
    untrusted_client_cert: Path
    untrusted_client_key: Path


def _write_key_and_cert(
    directory: Path,
    prefix: str,
    key: rsa.RSAPrivateKey,
    cert: x509.Certificate,
) -> tuple[Path, Path]:
    cert_path = directory / f"{prefix}.crt"
    key_path = directory / f"{prefix}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def generate_mtls_bundle(cert_dir: Path) -> MTLSCertBundle:
    """Create a complete self-signed CA, server, client, and untrusted-client cert set."""
    cert_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)

    def _make_ca(cn: str) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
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
        *,
        server: bool,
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
        if server:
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
        cert = builder.sign(ca_key, hashes.SHA256())
        return key, cert

    ca_key, ca_cert = _make_ca("Harness Test CA")
    ca_file = cert_dir / "ca.crt"
    ca_file.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    srv_key, srv_cert = _make_leaf("127.0.0.1", ca_key, ca_cert, server=True)
    server_cert, server_key = _write_key_and_cert(cert_dir, "server", srv_key, srv_cert)

    cli_key, cli_cert = _make_leaf("harness-client", ca_key, ca_cert, server=False)
    client_cert, client_key = _write_key_and_cert(cert_dir, "client", cli_key, cli_cert)

    rogue_ca_key, rogue_ca_cert = _make_ca("Untrusted Rogue CA")
    rogue_cli_key, rogue_cli_cert = _make_leaf(
        "rogue-client", rogue_ca_key, rogue_ca_cert, server=False
    )
    untrusted_client_cert, untrusted_client_key = _write_key_and_cert(
        cert_dir, "untrusted-client", rogue_cli_key, rogue_cli_cert
    )

    return MTLSCertBundle(
        ca_file=ca_file,
        server_cert=server_cert,
        server_key=server_key,
        client_cert=client_cert,
        client_key=client_key,
        untrusted_client_cert=untrusted_client_cert,
        untrusted_client_key=untrusted_client_key,
    )


@dataclass
class SimulatedExternalServices:
    """Programmable in-process mock for Policy, Inference, and Connector HTTPS endpoints."""

    policy_version: str = "pol-v1"
    policy_generation: str = "gen-1"
    release_policy_version: str | None = None
    allow_authorize: bool = True
    allow_release: bool = True
    include_cache_scope: bool = True
    fail_generate: bool = False
    connector_mode: str = "commit"  # commit | deny | lost_reply | bad_fingerprint
    status_mode: str = "committed"  # committed | not_found | error | bad_fingerprint

    authorize_calls: list[dict[str, Any]] = field(default_factory=list)
    generate_calls: list[dict[str, Any]] = field(default_factory=list)
    release_calls: list[dict[str, Any]] = field(default_factory=list)
    execute_calls: list[dict[str, Any]] = field(default_factory=list)
    status_calls: list[dict[str, Any]] = field(default_factory=list)
    committed_receipts: dict[str, dict[str, Any]] = field(default_factory=dict)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/v1/policy/authorize":
            body = loads_strict_object(request.content)
            self.authorize_calls.append(body)
            if not self.allow_authorize:
                return httpx.Response(
                    200,
                    json={
                        "allowed": False,
                        "policy_version": self.policy_version,
                        "policy_generation": self.policy_generation,
                        "reason": "policy_denied_by_test",
                    },
                )
            resp: dict[str, Any] = {
                "allowed": True,
                "policy_version": self.policy_version,
                "policy_generation": self.policy_generation,
                "provider": "approved-llm",
                "model": "knowledge-large-v1",
                "region": "eu-west-1",
                "data_classification": "internal",
            }
            if self.include_cache_scope:
                resp["cache_scope"] = {
                    "entitlements": ["kb:read", f"tenant:{body['tenant']}"],
                    "model_revision": "model-rev-2026-12",
                    "data_revisions": {"kb": "rev-42"},
                }
            return httpx.Response(200, json=resp)

        if path == "/v1/inference/generate":
            body = loads_strict_object(request.content)
            self.generate_calls.append(body)
            if self.fail_generate:
                return httpx.Response(503, json={"error": "provider_error"})
            return httpx.Response(
                200,
                json={
                    "output": f"Answer #{len(self.generate_calls)} for {body['tenant']}: verified knowledge.",
                    "provider": body["provider"],
                    "model": body["model"],
                    "region": body["region"],
                },
            )

        if path == "/v1/policy/release":
            body = loads_strict_object(request.content)
            self.release_calls.append(body)
            effective_ver = self.release_policy_version or self.policy_version
            return httpx.Response(
                200,
                json={
                    "allowed": self.allow_release,
                    "policy_version": effective_ver,
                    "reason": None if self.allow_release else "release_blocked_by_test",
                },
            )

        if path == "/v1/connector/execute":
            body = loads_strict_object(request.content)
            self.execute_calls.append(body)
            idem = body["idempotency_key"]
            if self.connector_mode == "deny":
                return httpx.Response(
                    200,
                    json={"status": "denied", "reason": "permission_revoked_at_destination"},
                )
            receipt = self.committed_receipts.get(idem)
            if receipt is None:
                receipt = {
                    "status": "committed",
                    "action_id": body["action_id"],
                    "idempotency_key": idem,
                    "effect_fingerprint": body["effect_fingerprint"],
                    "receipt_id": f"rcpt_{len(self.committed_receipts) + 1}",
                }
                self.committed_receipts[idem] = receipt

            if self.connector_mode == "lost_reply":
                raise httpx.ReadTimeout("Simulated lost reply after destination commit")
            if self.connector_mode == "bad_fingerprint":
                return httpx.Response(
                    200,
                    json={**receipt, "effect_fingerprint": "sha256:" + ("0" * 64)},
                )
            return httpx.Response(200, json=receipt)

        if path == "/v1/connector/status":
            qs = parse_qs(urlsplit(str(request.url)).query)
            idem = qs.get("idempotency_key", [""])[0]
            self.status_calls.append({"idempotency_key": idem, "query": qs})
            if self.status_mode == "error":
                raise httpx.ConnectError("Simulated connector status lookup outage")
            if self.status_mode == "not_found":
                return httpx.Response(200, json={"status": "not_found"})
            receipt = self.committed_receipts.get(idem)
            if receipt is None:
                return httpx.Response(200, json={"status": "not_found"})
            if self.status_mode == "bad_fingerprint":
                return httpx.Response(
                    200,
                    json={**receipt, "effect_fingerprint": "sha256:" + ("f" * 64)},
                )
            return httpx.Response(200, json=receipt)

        return httpx.Response(404, json={"error": "unknown_mock_path"})

    def make_transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle_request)


@pytest.fixture(scope="session")
def rsa_keys() -> RSAKeyMaterial:
    return generate_rsa_keypair("kid-primary")


@pytest.fixture(scope="session")
def mtls_certs(tmp_path_factory: pytest.TempPathFactory) -> MTLSCertBundle:
    return generate_mtls_bundle(tmp_path_factory.mktemp("mtls_certs"))


@pytest.fixture()
def clock() -> MutableClock:
    return MutableClock()


@pytest.fixture()
def mint_jwt(rsa_keys: RSAKeyMaterial, clock: MutableClock):
    def _mint(
        *,
        tenant: str = "tenant-a",
        app: str = "helpdesk-agent",
        sub: str = "actor-1",
        iss: str = "https://idp.corp.internal",
        aud: str = "ai-harness-api",
        kid: str | None = None,
        lifetime_seconds: int = 120,
        iat_offset_seconds: int = 0,
        alg: str = "RS256",
        extra_headers: dict[str, Any] | None = None,
        extra_claims: dict[str, Any] | None = None,
        signing_key: str | None = None,
    ) -> str:
        now = int(clock.epoch())
        iat = now + iat_offset_seconds
        exp = iat + lifetime_seconds
        headers: dict[str, Any] = {"kid": kid if kid is not None else rsa_keys.kid, "typ": "at+jwt"}
        if extra_headers:
            headers.update(extra_headers)
        payload: dict[str, Any] = {
            "iss": iss,
            "aud": aud,
            "tenant": tenant,
            "app": app,
            "sub": sub,
            "iat": iat,
            "exp": exp,
        }
        if extra_claims:
            payload.update(extra_claims)
        return jwt.encode(
            payload,
            signing_key if signing_key is not None else rsa_keys.private_pem,
            algorithm=alg,
            headers=headers,
        )

    return _mint


@pytest.fixture()
def harness_env(tmp_path: Path, rsa_keys: RSAKeyMaterial, clock: MutableClock):
    """Build a complete local harness environment (migrated SQLite, API app, worker, mocks)."""
    db_file = tmp_path / "harness.sqlite3"
    dsn = f"sqlite:///{db_file.as_posix()}"

    # Apply migrations twice to prove idempotency (v1 + v2)
    mig_cfg = DatabaseConfig(dsn=dsn, role="migration", require_tls=False, allow_sqlite=True)
    assert apply_migrations(mig_cfg) == ["v1", "v2"]
    assert apply_migrations(mig_cfg) == ["v1", "v2"]

    enc_key_b64 = generate_encryption_key_b64()
    externals = SimulatedExternalServices()
    mock_transport = externals.make_transport()

    def build_stack(
        *,
        daily_inference_limit: int = 100,
        cache_capacity: int = 0,
        cache_ttl_seconds: int = 30,
        daily_write_limit: int = 100,
        stale_sending_seconds: int = 90,
        review_window_seconds: int = 900,
        fail_api_audit: bool = False,
        fail_worker_audit: bool = False,
    ) -> dict[str, Any]:
        api_cfg = APIConfig(
            db=DatabaseConfig(dsn=dsn, role="api", require_tls=False, allow_sqlite=True),
            jwt=JWTConfig(
                issuer="https://idp.corp.internal",
                audience="ai-harness-api",
                trusted_public_keys={rsa_keys.kid: rsa_keys.public_pem},
            ),
            policy_base_url="https://policy.corp.internal",
            inference_base_url="https://inference.corp.internal",
            encryption_key_id="enc-k1",
            encryption_key_b64=enc_key_b64,
            daily_inference_limit=daily_inference_limit,
            cache_capacity=cache_capacity,
            cache_ttl_seconds=cache_ttl_seconds,
            review_window_seconds=review_window_seconds,
        )
        worker_cfg = WorkerConfig(
            worker_id="worker-1",
            db=DatabaseConfig(dsn=dsn, role="worker", require_tls=False, allow_sqlite=True),
            connector_base_url="https://connector.corp.internal",
            encryption_key_id="enc-k1",
            encryption_key_b64=enc_key_b64,
            daily_write_limit=daily_write_limit,
            stale_sending_seconds=stale_sending_seconds,
        )
        api_ledger = Ledger(api_cfg.db, clock=clock.now, fail_audit_writes=fail_api_audit)
        worker_ledger = Ledger(worker_cfg.db, clock=clock.now, fail_audit_writes=fail_worker_audit)
        policy_client = PolicyInferenceClient.from_config(
            api_cfg,
            policy_transport=mock_transport,
            inference_transport=mock_transport,
        )
        connector_client = ConnectorClient.from_config(worker_cfg, transport=mock_transport)
        app = create_app(
            api_cfg,
            ledger=api_ledger,
            policy_client=policy_client,
            clock=clock.now,
        )
        worker = ActionWorker(
            worker_cfg,
            worker_ledger,
            connector_client,
            NoteCipher(worker_cfg.encryption_key_id, worker_cfg.encryption_key_b64),
            clock=clock.now,
        )
        return {
            "dsn": dsn,
            "db_file": db_file,
            "enc_key_b64": enc_key_b64,
            "api_cfg": api_cfg,
            "worker_cfg": worker_cfg,
            "api_ledger": api_ledger,
            "worker_ledger": worker_ledger,
            "policy_client": policy_client,
            "connector_client": connector_client,
            "app": app,
            "worker": worker,
            "externals": externals,
            "mock_transport": mock_transport,
        }

    return build_stack
