"""Fail-closed configuration models and URL/DSN validators for AI Harness Platform.

Enforces strict role separation (api vs worker vs migration), HTTPS-only URLs
with placeholder host rejection, PostgreSQL TLS verification, and bounded
JWT lifetimes.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import math
from pathlib import Path
import shlex
from typing import Any, Literal
from urllib.parse import parse_qs, urlsplit

DatabaseRole = Literal["api", "worker", "migration", "metrics"]

_VALID_DB_ROLES: frozenset[str] = frozenset({"api", "worker", "migration", "metrics"})
_PLACEHOLDER_HOSTS: frozenset[str] = frozenset(
    {
        "example.invalid",
        "replace-me",
        "replace_me",
        "changeme",
        "placeholder",
        "todo",
        "tbd",
    }
)
_PLACEHOLDER_LABELS: frozenset[str] = frozenset(
    {
        "replace-me",
        "replace_me",
        "changeme",
        "placeholder",
        "todo",
    }
)
_APPROVED_PG_SSLMODES: frozenset[str] = frozenset({"verify-full", "verify-ca"})


class ConfigError(ValueError):
    """Raised when service, transport, auth, or database configuration is invalid."""


def _require_non_empty_str(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{name} must be a string")
    if not value.strip():
        raise ConfigError(f"{name} must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ConfigError(f"{name} must not contain control characters")
    return value


def _require_int(
    value: Any,
    name: str,
    *,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{name} must be an integer")
    if min_value is not None and value < min_value:
        raise ConfigError(f"{name} must be >= {min_value}")
    if max_value is not None and value > max_value:
        raise ConfigError(f"{name} must be <= {max_value}")
    return value


def _require_positive_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{name} must be a positive number")
    fval = float(value)
    if not math.isfinite(fval) or fval <= 0.0:
        raise ConfigError(f"{name} must be a finite number > 0")
    return fval


def _reject_unknown_keys(data: Mapping[str, Any], allowed: frozenset[str], context: str) -> None:
    unknown = sorted(set(data.keys()) - allowed)
    if unknown:
        raise ConfigError(f"Unknown configuration fields in {context}: {', '.join(unknown)}")


def validate_https_url(url: str, name: str) -> str:
    """Validate that ``url`` is a strict ``https://`` URL without credentials or placeholder hosts.

    Plain ``http://`` (including ``http://127.0.0.1`` and ``http://localhost``) is
    unconditionally rejected with :class:`ConfigError`. ``https://127.0.0.1`` and
    ``https://localhost`` are permitted for local mutual-TLS testing.
    """
    if not isinstance(url, str) or not url.strip():
        raise ConfigError(f"{name} must be a non-empty URL string")
    if url != url.strip() or any(ord(ch) <= 32 or ord(ch) == 127 for ch in url):
        raise ConfigError(f"{name} must not contain whitespace or control characters")

    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme == "http":
        raise ConfigError(f"{name} must use https://; plain http:// is prohibited")
    if scheme != "https":
        raise ConfigError(f"{name} must use https:// scheme")

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ConfigError(f"{name} must not embed credentials in URL")

    if parsed.fragment:
        raise ConfigError(f"{name} must not contain a URL fragment")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ConfigError(f"{name} contains an invalid TCP port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ConfigError(f"{name} port must be between 1 and 65535")

    host = parsed.hostname
    if not host:
        raise ConfigError(f"{name} must include a non-empty host")

    host_norm = host.lower().rstrip(".")
    if not host_norm:
        raise ConfigError(f"{name} must include a valid host")

    labels = host_norm.split(".")
    if (
        host_norm in _PLACEHOLDER_HOSTS
        or host_norm.endswith(".invalid")
        or any(label in _PLACEHOLDER_LABELS for label in labels)
    ):
        raise ConfigError(f"{name} uses an unconfigured placeholder host ({host!r})")

    if not parsed.query and parsed.path in ("", "/"):
        return url.rstrip("/")
    return url


def _validate_postgres_tls(sslmodes: list[str]) -> None:
    if len(sslmodes) != 1:
        raise ConfigError(
            "PostgreSQL DSN must specify sslmode=verify-full or sslmode=verify-ca when require_tls=True"
        )
    if sslmodes[0] not in _APPROVED_PG_SSLMODES:
        raise ConfigError(
            f"PostgreSQL DSN sslmode={sslmodes[0]!r} is rejected; "
            "must be 'verify-full' or 'verify-ca' when require_tls=True"
        )


def _validate_database_dsn(dsn: str, *, require_tls: bool, allow_sqlite: bool = True) -> None:
    _require_non_empty_str(dsn, "dsn")
    if dsn != dsn.strip():
        raise ConfigError("dsn must not have leading or trailing whitespace")

    if dsn.startswith("sqlite:///"):
        if not allow_sqlite:
            raise ConfigError("SQLite DSNs are prohibited when allow_sqlite=False")
        target = dsn[len("sqlite:///") :]
        if not target:
            raise ConfigError("SQLite DSN must specify a database path or :memory:")
        return

    parsed = urlsplit(dsn)
    scheme = parsed.scheme.lower()
    if scheme in {"postgres", "postgresql", "postgresql+psycopg"}:
        if not parsed.hostname and "host=" not in parsed.query:
            raise ConfigError("PostgreSQL URI DSN must specify a host")
        if require_tls:
            params = parse_qs(parsed.query, keep_blank_values=True)
            _validate_postgres_tls(params.get("sslmode", []))
        return

    # Support libpq key=value conninfo strings (e.g. "host=... dbname=... sslmode=verify-full")
    if "=" in dsn and "://" not in dsn:
        try:
            tokens = shlex.split(dsn)
        except ValueError as exc:
            raise ConfigError("Malformed PostgreSQL key-value DSN") from exc
        kv_pairs: dict[str, list[str]] = {}
        for token in tokens:
            if "=" not in token:
                raise ConfigError("Malformed token in PostgreSQL key-value DSN")
            key, val = token.split("=", 1)
            kv_pairs.setdefault(key.strip().lower(), []).append(val.strip())
        if not ({"host", "dbname"} & set(kv_pairs.keys())):
            raise ConfigError("PostgreSQL key-value DSN must include host or dbname")
        if require_tls:
            _validate_postgres_tls(kv_pairs.get("sslmode", []))
        return

    raise ConfigError(
        "Unsupported database DSN format; expected postgresql://... or sqlite:///..."
    )


def _validate_key_id(key_id: str, name: str = "encryption_key_id") -> str:
    validated = _require_non_empty_str(key_id, name)
    if validated != validated.strip() or ":" in validated or any(ch.isspace() for ch in validated):
        raise ConfigError(f"{name} must not contain whitespace or ':'")
    return validated


@dataclass(frozen=True)
class MTLSConfig:
    """Mutual TLS client and CA certificate paths."""

    ca_file: str
    cert_file: str
    key_file: str

    def __post_init__(self) -> None:
        _require_non_empty_str(self.ca_file, "mtls.ca_file")
        _require_non_empty_str(self.cert_file, "mtls.cert_file")
        _require_non_empty_str(self.key_file, "mtls.key_file")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MTLSConfig:
        if not isinstance(data, Mapping):
            raise ConfigError("mtls must be a mapping")
        _reject_unknown_keys(data, frozenset({"ca_file", "cert_file", "key_file"}), "mtls")
        return cls(
            ca_file=data.get("ca_file", ""),
            cert_file=data.get("cert_file", ""),
            key_file=data.get("key_file", ""),
        )


@dataclass(frozen=True)
class DatabaseConfig:
    """Database connection, bounded pooling, and role isolation settings."""

    dsn: str = field(repr=False)
    role: DatabaseRole
    connect_timeout_seconds: int = 3
    statement_timeout_ms: int = 5000
    lock_timeout_ms: int = 2000
    idle_in_transaction_session_timeout_ms: int = 10000
    pool_min_size: int = 1
    pool_max_size: int = 10
    require_tls: bool = True
    allow_sqlite: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.require_tls, bool):
            raise ConfigError("db.require_tls must be a boolean")
        if not isinstance(self.allow_sqlite, bool):
            raise ConfigError("db.allow_sqlite must be a boolean")
        if not isinstance(self.role, str) or self.role not in _VALID_DB_ROLES:
            raise ConfigError(f"db.role must be one of {sorted(_VALID_DB_ROLES)}")
        _require_int(self.connect_timeout_seconds, "db.connect_timeout_seconds", min_value=1)
        _require_int(self.statement_timeout_ms, "db.statement_timeout_ms", min_value=1)
        _require_int(self.lock_timeout_ms, "db.lock_timeout_ms", min_value=1)
        _require_int(
            self.idle_in_transaction_session_timeout_ms,
            "db.idle_in_transaction_session_timeout_ms",
            min_value=1,
        )
        _require_int(self.pool_min_size, "db.pool_min_size", min_value=1, max_value=100)
        _require_int(
            self.pool_max_size,
            "db.pool_max_size",
            min_value=self.pool_min_size,
            max_value=200,
        )
        _validate_database_dsn(
            self.dsn,
            require_tls=self.require_tls,
            allow_sqlite=self.allow_sqlite,
        )

    @property
    def is_sqlite(self) -> bool:
        return self.dsn.startswith("sqlite:///")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, default_role: DatabaseRole | None = None) -> DatabaseConfig:
        if not isinstance(data, Mapping):
            raise ConfigError("db must be a mapping")
        _reject_unknown_keys(
            data,
            frozenset(
                {
                    "dsn",
                    "role",
                    "connect_timeout_seconds",
                    "statement_timeout_ms",
                    "lock_timeout_ms",
                    "idle_in_transaction_session_timeout_ms",
                    "pool_min_size",
                    "pool_max_size",
                    "require_tls",
                    "allow_sqlite",
                }
            ),
            "db",
        )
        role = data.get("role", default_role)
        return cls(
            dsn=data.get("dsn", ""),
            role=role,
            connect_timeout_seconds=data.get("connect_timeout_seconds", 3),
            statement_timeout_ms=data.get("statement_timeout_ms", 5000),
            lock_timeout_ms=data.get("lock_timeout_ms", 2000),
            idle_in_transaction_session_timeout_ms=data.get(
                "idle_in_transaction_session_timeout_ms", 10000
            ),
            pool_min_size=data.get("pool_min_size", 1),
            pool_max_size=data.get("pool_max_size", 10),
            require_tls=data.get("require_tls", True),
            allow_sqlite=data.get("allow_sqlite", True),
        )


@dataclass(frozen=True)
class JWTConfig:
    """RFC 8725 RS256 JWT validation configuration with optional live JWKS refresh."""

    issuer: str
    audience: str
    trusted_public_keys: dict[str, str] = field(repr=False)
    max_lifetime_seconds: int = 300
    clock_skew_seconds: int = 5
    jwks_url: str | None = None
    jwks_refresh_seconds: int = 300

    def __post_init__(self) -> None:
        _require_non_empty_str(self.issuer, "jwt.issuer")
        _require_non_empty_str(self.audience, "jwt.audience")
        _require_int(
            self.max_lifetime_seconds,
            "jwt.max_lifetime_seconds",
            min_value=1,
            max_value=300,
        )
        _require_int(
            self.clock_skew_seconds,
            "jwt.clock_skew_seconds",
            min_value=0,
            max_value=60,
        )
        if self.jwks_url is not None:
            validated_jwks = validate_https_url(self.jwks_url, "jwt.jwks_url")
            object.__setattr__(self, "jwks_url", validated_jwks)
        _require_int(
            self.jwks_refresh_seconds,
            "jwt.jwks_refresh_seconds",
            min_value=10,
            max_value=86400,
        )
        if not isinstance(self.trusted_public_keys, dict) or not self.trusted_public_keys:
            raise ConfigError("jwt.trusted_public_keys must be a non-empty dict of kid -> PEM")

        copied_keys: dict[str, str] = {}
        for kid, pem in self.trusted_public_keys.items():
            if not isinstance(kid, str) or not kid.strip() or kid != kid.strip():
                raise ConfigError("jwt.trusted_public_keys contains an invalid kid")
            if not isinstance(pem, str) or not pem.strip():
                raise ConfigError(f"jwt.trusted_public_keys[{kid!r}] must be a non-empty PEM string")
            copied_keys[kid] = pem
        object.__setattr__(self, "trusted_public_keys", copied_keys)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> JWTConfig:
        if not isinstance(data, Mapping):
            raise ConfigError("jwt must be a mapping")
        _reject_unknown_keys(
            data,
            frozenset(
                {
                    "issuer",
                    "audience",
                    "trusted_public_keys",
                    "max_lifetime_seconds",
                    "clock_skew_seconds",
                    "jwks_url",
                    "jwks_refresh_seconds",
                }
            ),
            "jwt",
        )
        raw_keys = data.get("trusted_public_keys")
        keys_dict = dict(raw_keys) if isinstance(raw_keys, Mapping) else raw_keys
        return cls(
            issuer=data.get("issuer", ""),
            audience=data.get("audience", ""),
            trusted_public_keys=keys_dict,
            max_lifetime_seconds=data.get("max_lifetime_seconds", 300),
            clock_skew_seconds=data.get("clock_skew_seconds", 5),
            jwks_url=data.get("jwks_url"),
            jwks_refresh_seconds=data.get("jwks_refresh_seconds", 300),
        )


def _validate_previous_encryption_keys(raw: Any, active_key_id: str) -> dict[str, str]:
    if not isinstance(raw, Mapping):
        raise ConfigError("previous_encryption_keys must be a mapping of key_id -> base64 key")
    cleaned: dict[str, str] = {}
    for kid, kb64 in raw.items():
        valid_kid = _validate_key_id(kid, "previous_encryption_keys key_id")
        if valid_kid == active_key_id:
            raise ConfigError("previous_encryption_keys must not repeat active encryption_key_id")
        cleaned[valid_kid] = _require_non_empty_str(
            kb64, f"previous_encryption_keys[{valid_kid!r}]"
        )
    return cleaned


@dataclass(frozen=True)
class APIConfig:
    """Configuration for the synchronous API role."""

    db: DatabaseConfig
    jwt: JWTConfig
    policy_base_url: str
    inference_base_url: str
    encryption_key_id: str
    encryption_key_b64: str = field(repr=False)
    previous_encryption_keys: dict[str, str] = field(default_factory=dict, repr=False)
    mtls: MTLSConfig | None = None
    daily_inference_limit: int = 1000
    cache_capacity: int = 0
    cache_ttl_seconds: int = 30
    max_output_bytes: int = 65536
    review_window_seconds: int = 900
    dispatch_window_seconds: int = 1800
    approval_signing_key_id: str | None = None
    approval_signing_key_b64: str | None = field(default=None, repr=False)
    mcp_enabled: bool = True
    public_base_url: str | None = None
    request_timeout_seconds: float = 10.0
    metrics_host: str = "127.0.0.1"
    metrics_port: int = 9109
    role: Literal["api"] = "api"

    def __post_init__(self) -> None:
        if self.role != "api":
            raise ConfigError("APIConfig.role must be 'api'")
        if not isinstance(self.db, DatabaseConfig):
            raise ConfigError("APIConfig.db must be a DatabaseConfig instance")
        if self.db.role != "api":
            raise ConfigError(
                f"APIConfig requires db.role == 'api' for strict role separation (got {self.db.role!r})"
            )
        if not isinstance(self.jwt, JWTConfig):
            raise ConfigError("APIConfig.jwt must be a JWTConfig instance")
        if self.mtls is not None and not isinstance(self.mtls, MTLSConfig):
            raise ConfigError("APIConfig.mtls must be an MTLSConfig instance or None")

        validated_policy_url = validate_https_url(self.policy_base_url, "policy_base_url")
        validated_inference_url = validate_https_url(self.inference_base_url, "inference_base_url")
        object.__setattr__(self, "policy_base_url", validated_policy_url)
        object.__setattr__(self, "inference_base_url", validated_inference_url)

        _validate_key_id(self.encryption_key_id, "encryption_key_id")
        _require_non_empty_str(self.encryption_key_b64, "encryption_key_b64")
        object.__setattr__(
            self,
            "previous_encryption_keys",
            _validate_previous_encryption_keys(self.previous_encryption_keys, self.encryption_key_id),
        )
        _require_non_empty_str(self.metrics_host, "metrics_host")
        _require_int(self.metrics_port, "metrics_port", min_value=1, max_value=65535)

        _require_int(self.daily_inference_limit, "daily_inference_limit", min_value=0)
        _require_int(self.cache_capacity, "cache_capacity", min_value=0)
        _require_int(self.cache_ttl_seconds, "cache_ttl_seconds", min_value=1)
        _require_int(self.max_output_bytes, "max_output_bytes", min_value=1)
        _require_int(self.review_window_seconds, "review_window_seconds", min_value=1)
        _require_int(self.dispatch_window_seconds, "dispatch_window_seconds", min_value=1)
        if (self.approval_signing_key_id is None) != (self.approval_signing_key_b64 is None):
            raise ConfigError(
                "approval_signing_key_id and approval_signing_key_b64 must be configured together"
            )
        if self.approval_signing_key_id is not None:
            _validate_key_id(self.approval_signing_key_id, "approval_signing_key_id")
            _require_non_empty_str(self.approval_signing_key_b64, "approval_signing_key_b64")
        if not isinstance(self.mcp_enabled, bool):
            raise ConfigError("mcp_enabled must be a boolean")
        if self.public_base_url is not None:
            object.__setattr__(
                self, "public_base_url", validate_https_url(self.public_base_url, "public_base_url")
            )
        timeout = _require_positive_float(self.request_timeout_seconds, "request_timeout_seconds")
        object.__setattr__(self, "request_timeout_seconds", timeout)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> APIConfig:
        if not isinstance(data, Mapping):
            raise ConfigError("APIConfig root must be a mapping")
        _reject_unknown_keys(
            data,
            frozenset(
                {
                    "role",
                    "db",
                    "jwt",
                    "policy_base_url",
                    "inference_base_url",
                    "mtls",
                    "encryption_key_id",
                    "encryption_key_b64",
                    "previous_encryption_keys",
                    "daily_inference_limit",
                    "cache_capacity",
                    "cache_ttl_seconds",
                    "max_output_bytes",
                    "review_window_seconds",
                    "dispatch_window_seconds",
                    "approval_signing_key_id",
                    "approval_signing_key_b64",
                    "mcp_enabled",
                    "public_base_url",
                    "request_timeout_seconds",
                    "metrics_host",
                    "metrics_port",
                }
            ),
            "APIConfig",
        )
        mtls_raw = data.get("mtls")
        return cls(
            role=data.get("role", "api"),
            db=DatabaseConfig.from_dict(data.get("db"), default_role="api"),
            jwt=JWTConfig.from_dict(data.get("jwt")),
            policy_base_url=data.get("policy_base_url", ""),
            inference_base_url=data.get("inference_base_url", ""),
            mtls=MTLSConfig.from_dict(mtls_raw) if mtls_raw is not None else None,
            encryption_key_id=data.get("encryption_key_id", ""),
            encryption_key_b64=data.get("encryption_key_b64", ""),
            previous_encryption_keys=dict(data.get("previous_encryption_keys") or {}),
            daily_inference_limit=data.get("daily_inference_limit", 1000),
            cache_capacity=data.get("cache_capacity", 0),
            cache_ttl_seconds=data.get("cache_ttl_seconds", 30),
            max_output_bytes=data.get("max_output_bytes", 65536),
            review_window_seconds=data.get("review_window_seconds", 900),
            dispatch_window_seconds=data.get("dispatch_window_seconds", 1800),
            approval_signing_key_id=data.get("approval_signing_key_id"),
            approval_signing_key_b64=data.get("approval_signing_key_b64"),
            mcp_enabled=data.get("mcp_enabled", True),
            public_base_url=data.get("public_base_url"),
            request_timeout_seconds=data.get("request_timeout_seconds", 10.0),
            metrics_host=data.get("metrics_host", "127.0.0.1"),
            metrics_port=data.get("metrics_port", 9109),
        )


@dataclass(frozen=True)
class WorkerConfig:
    """Configuration for the asynchronous action execution worker role."""

    worker_id: str
    db: DatabaseConfig
    connector_base_url: str
    encryption_key_id: str
    encryption_key_b64: str = field(repr=False)
    previous_encryption_keys: dict[str, str] = field(default_factory=dict, repr=False)
    mtls: MTLSConfig | None = None
    daily_write_limit: int = 0
    poll_interval_seconds: float = 0.5
    stale_sending_seconds: int = 90
    approval_verify_keys: dict[str, str] = field(default_factory=dict, repr=False)
    require_approval_signature: bool = False
    worker_concurrency: int = 6
    connector_max_writes_per_second: float = 0.0
    listen_notifications: bool = True
    reconcile_backoff_seconds: tuple[int, ...] = (10, 30, 120, 300)
    metrics_host: str = "127.0.0.1"
    metrics_port: int = 9108
    request_timeout_seconds: float = 15.0
    role: Literal["worker"] = "worker"

    def __post_init__(self) -> None:
        if self.role != "worker":
            raise ConfigError("WorkerConfig.role must be 'worker'")
        _require_non_empty_str(self.worker_id, "worker_id")
        if self.worker_id != self.worker_id.strip():
            raise ConfigError("worker_id must not have leading or trailing whitespace")
        if not isinstance(self.db, DatabaseConfig):
            raise ConfigError("WorkerConfig.db must be a DatabaseConfig instance")
        if self.db.role != "worker":
            raise ConfigError(
                f"WorkerConfig requires db.role == 'worker' for strict role separation (got {self.db.role!r})"
            )
        if self.mtls is not None and not isinstance(self.mtls, MTLSConfig):
            raise ConfigError("WorkerConfig.mtls must be an MTLSConfig instance or None")

        validated_connector_url = validate_https_url(self.connector_base_url, "connector_base_url")
        object.__setattr__(self, "connector_base_url", validated_connector_url)

        _validate_key_id(self.encryption_key_id, "encryption_key_id")
        _require_non_empty_str(self.encryption_key_b64, "encryption_key_b64")
        object.__setattr__(
            self,
            "previous_encryption_keys",
            _validate_previous_encryption_keys(self.previous_encryption_keys, self.encryption_key_id),
        )

        _require_int(self.daily_write_limit, "daily_write_limit", min_value=0)
        poll = _require_positive_float(self.poll_interval_seconds, "poll_interval_seconds")
        object.__setattr__(self, "poll_interval_seconds", poll)
        _require_int(self.stale_sending_seconds, "stale_sending_seconds", min_value=1)
        if not isinstance(self.require_approval_signature, bool):
            raise ConfigError("require_approval_signature must be a boolean")
        if not isinstance(self.approval_verify_keys, Mapping):
            raise ConfigError("approval_verify_keys must be a mapping of key_id -> public_key_b64")
        clean_verify: dict[str, str] = {}
        for kid, pub_b64 in self.approval_verify_keys.items():
            clean_verify[_validate_key_id(kid, "approval_verify_keys key_id")] = _require_non_empty_str(
                pub_b64, f"approval_verify_keys[{kid!r}]"
            )
        object.__setattr__(self, "approval_verify_keys", clean_verify)
        if self.require_approval_signature and not clean_verify:
            raise ConfigError(
                "approval_verify_keys must be non-empty when require_approval_signature=True"
            )
        _require_int(self.worker_concurrency, "worker_concurrency", min_value=1, max_value=20)
        if (
            isinstance(self.connector_max_writes_per_second, bool)
            or not isinstance(self.connector_max_writes_per_second, (int, float))
            or not math.isfinite(float(self.connector_max_writes_per_second))
            or float(self.connector_max_writes_per_second) < 0.0
        ):
            raise ConfigError("connector_max_writes_per_second must be a finite number >= 0")
        object.__setattr__(
            self, "connector_max_writes_per_second", float(self.connector_max_writes_per_second)
        )
        if not isinstance(self.listen_notifications, bool):
            raise ConfigError("listen_notifications must be a boolean")
        backoff = tuple(int(x) for x in self.reconcile_backoff_seconds)
        if not backoff or any(x < 1 for x in backoff):
            raise ConfigError("reconcile_backoff_seconds must be a non-empty sequence of positive ints")
        object.__setattr__(self, "reconcile_backoff_seconds", backoff)
        _require_non_empty_str(self.metrics_host, "metrics_host")
        _require_int(self.metrics_port, "metrics_port", min_value=1, max_value=65535)
        timeout = _require_positive_float(self.request_timeout_seconds, "request_timeout_seconds")
        object.__setattr__(self, "request_timeout_seconds", timeout)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WorkerConfig:
        if not isinstance(data, Mapping):
            raise ConfigError("WorkerConfig root must be a mapping")
        _reject_unknown_keys(
            data,
            frozenset(
                {
                    "role",
                    "worker_id",
                    "db",
                    "connector_base_url",
                    "mtls",
                    "encryption_key_id",
                    "encryption_key_b64",
                    "previous_encryption_keys",
                    "daily_write_limit",
                    "poll_interval_seconds",
                    "stale_sending_seconds",
                    "approval_verify_keys",
                    "require_approval_signature",
                    "worker_concurrency",
                    "connector_max_writes_per_second",
                    "listen_notifications",
                    "reconcile_backoff_seconds",
                    "metrics_host",
                    "metrics_port",
                    "request_timeout_seconds",
                }
            ),
            "WorkerConfig",
        )
        mtls_raw = data.get("mtls")
        return cls(
            role=data.get("role", "worker"),
            worker_id=data.get("worker_id", ""),
            db=DatabaseConfig.from_dict(data.get("db"), default_role="worker"),
            connector_base_url=data.get("connector_base_url", ""),
            mtls=MTLSConfig.from_dict(mtls_raw) if mtls_raw is not None else None,
            encryption_key_id=data.get("encryption_key_id", ""),
            encryption_key_b64=data.get("encryption_key_b64", ""),
            previous_encryption_keys=dict(data.get("previous_encryption_keys") or {}),
            daily_write_limit=data.get("daily_write_limit", 0),
            poll_interval_seconds=data.get("poll_interval_seconds", 0.5),
            stale_sending_seconds=data.get("stale_sending_seconds", 90),
            approval_verify_keys=dict(data.get("approval_verify_keys") or {}),
            require_approval_signature=data.get("require_approval_signature", False),
            worker_concurrency=data.get("worker_concurrency", 6),
            connector_max_writes_per_second=data.get("connector_max_writes_per_second", 0.0),
            listen_notifications=data.get("listen_notifications", True),
            reconcile_backoff_seconds=tuple(data.get("reconcile_backoff_seconds") or (10, 30, 120, 300)),
            metrics_host=data.get("metrics_host", "127.0.0.1"),
            metrics_port=data.get("metrics_port", 9108),
            request_timeout_seconds=data.get("request_timeout_seconds", 15.0),
        )


def load_yaml_mapping(path: str | Path) -> dict[str, Any]:
    """Load a YAML configuration file strictly, rejecting duplicate mapping keys."""
    import yaml

    class _StrictUniqueKeyLoader(yaml.SafeLoader):
        pass

    def _construct_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        mapping: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if key in mapping:
                raise ConfigError(f"Duplicate YAML configuration key rejected: {key!r}")
            mapping[key] = loader.construct_object(value_node, deep=deep)
        return mapping

    _StrictUniqueKeyLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
        _construct_mapping,
    )

    cfg_path = Path(path)
    try:
        raw_text = cfg_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"Unable to read configuration file {cfg_path}: {exc}") from exc

    try:
        loaded = yaml.load(raw_text, Loader=_StrictUniqueKeyLoader)
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML syntax in {cfg_path}") from exc

    if not isinstance(loaded, dict):
        raise ConfigError(f"Configuration file {cfg_path} must contain a top-level YAML mapping")
    return loaded


__all__ = [
    "APIConfig",
    "ConfigError",
    "DatabaseConfig",
    "DatabaseRole",
    "JWTConfig",
    "MTLSConfig",
    "WorkerConfig",
    "load_yaml_mapping",
    "validate_https_url",
]
