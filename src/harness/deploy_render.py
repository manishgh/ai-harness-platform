"""Fail-closed Kubernetes manifest renderer for AI Harness Platform (Release 1).

Validates site configuration strictly (rejecting placeholder endpoints/digests,
plain HTTP URLs, weak PostgreSQL TLS modes, shared role secrets, wildcard CIDRs,
and unsafe replica/PDB/JWT bounds) and renders the 16 hardened Kubernetes
objects across three staged manifest bundles:
  - 01-base.yaml      (8 objects: ServiceAccounts, ConfigMap, NetworkPolicies)
  - 02-migration.yaml (1 object:  Database schema migration Job)
  - 03-runtime.yaml   (7 objects: API & Worker Deployments, Services, HPA, PDBs)
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import copy
from dataclasses import dataclass
import ipaddress
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit

import yaml

from harness.config import ConfigError

_PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "example.invalid",
    "replace_me",
    "replace-me",
    "placeholder",
    "todo",
    "changeme",
)

_IMAGE_DIGEST_RE = re.compile(r"^[^\s@]+@sha256:[0-9a-f]{64}$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
_DNS_SUBDOMAIN_RE = re.compile(
    r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$"
)
_APPROVED_PG_SSLMODES: frozenset[str] = frozenset({"verify-full", "verify-ca"})
_IPV4_LINK_LOCAL = ipaddress.IPv4Network("169.254.0.0/16")
_IPV6_LINK_LOCAL = ipaddress.IPv6Network("fe80::/10")

_NON_ROOT_UID = 10001
_NON_ROOT_GID = 10001
_API_PORT = 8443
_API_METRICS_PORT = 9109
_WORKER_METRICS_PORT = 9108


class SiteConfigError(ConfigError):
    """Raised when a site deployment configuration is incomplete or unsafe."""


def _require_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise SiteConfigError(f"{field_name} must be a string")
    if not value.strip() or value != value.strip():
        raise SiteConfigError(
            f"{field_name} must be a non-empty string without surrounding whitespace"
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise SiteConfigError(f"{field_name} must not contain control characters")
    return value


def _reject_placeholders(value: str, field_name: str) -> None:
    lowered = value.lower()
    for marker in _PLACEHOLDER_MARKERS:
        if marker in lowered:
            raise SiteConfigError(
                f"{field_name} contains unconfigured placeholder marker {marker!r}: {value!r}"
            )
    if lowered.endswith(".invalid"):
        raise SiteConfigError(f"{field_name} uses reserved .invalid domain: {value!r}")


def _require_int(
    value: Any,
    field_name: str,
    *,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SiteConfigError(f"{field_name} must be an integer")
    if min_value is not None and value < min_value:
        raise SiteConfigError(f"{field_name} must be >= {min_value} (got {value})")
    if max_value is not None and value > max_value:
        raise SiteConfigError(f"{field_name} must be <= {max_value} (got {value})")
    return value


def _validate_k8s_dns_label(value: Any, field_name: str) -> str:
    text = _require_str(value, field_name)
    _reject_placeholders(text, field_name)
    if len(text) > 63 or not _DNS_LABEL_RE.fullmatch(text):
        raise SiteConfigError(
            f"{field_name} must be a valid Kubernetes DNS-1123 label (got {text!r})"
        )
    return text


def _validate_k8s_resource_name(value: Any, field_name: str) -> str:
    text = _require_str(value, field_name)
    _reject_placeholders(text, field_name)
    if len(text) > 253 or not _DNS_SUBDOMAIN_RE.fullmatch(text):
        raise SiteConfigError(
            f"{field_name} must be a valid Kubernetes DNS-1123 subdomain name (got {text!r})"
        )
    return text


def _validate_site_https_url(value: Any, field_name: str) -> str:
    text = _require_str(value, field_name)
    _reject_placeholders(text, field_name)
    if any(ch.isspace() for ch in text):
        raise SiteConfigError(f"{field_name} must not contain whitespace")

    parsed = urlsplit(text)
    if parsed.scheme.lower() != "https" or not text.startswith("https://"):
        raise SiteConfigError(f"{field_name} must use https:// (plain http:// is prohibited)")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SiteConfigError(f"{field_name} must not embed credentials in URL")
    if parsed.query or parsed.fragment:
        raise SiteConfigError(f"{field_name} must not include URL query parameters or fragments")
    try:
        port = parsed.port
    except ValueError as exc:
        raise SiteConfigError(f"{field_name} contains an invalid TCP port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise SiteConfigError(f"{field_name} TCP port must be between 1 and 65535")

    host = parsed.hostname
    if not host:
        raise SiteConfigError(f"{field_name} must include a non-empty hostname")
    host_norm = host.lower().rstrip(".")
    if not host_norm or host_norm.endswith(".invalid"):
        raise SiteConfigError(f"{field_name} uses an invalid or placeholder hostname ({host!r})")
    if parsed.path in ("", "/"):
        return text.rstrip("/")
    return text


def _validate_postgres_host(value: Any, field_name: str = "postgres_host") -> str:
    host = _require_str(value, field_name)
    _reject_placeholders(host, field_name)
    if any(ch.isspace() for ch in host) or "://" in host or "/" in host or "@" in host:
        raise SiteConfigError(f"{field_name} must be a valid hostname or IP address")
    if host.lower().rstrip(".").endswith(".invalid"):
        raise SiteConfigError(f"{field_name} uses reserved .invalid domain: {host!r}")
    return host


def _validate_image_digest(value: Any, field_name: str = "image") -> str:
    image = _require_str(value, field_name)
    _reject_placeholders(image, field_name)
    if not _IMAGE_DIGEST_RE.fullmatch(image):
        raise SiteConfigError(
            f"{field_name} must be pinned to an immutable lowercase sha256 digest "
            f"matching '^.+@sha256:[0-9a-f]{{64}}$' (got {image!r})"
        )
    return image


def _validate_cidrs(value: Any, field_name: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise SiteConfigError(f"{field_name} must be a non-empty list of CIDR strings")
    if len(value) == 0:
        raise SiteConfigError(f"{field_name} must contain at least one explicit CIDR")

    normalized: list[str] = []
    for idx, item in enumerate(value):
        entry_name = f"{field_name}[{idx}]"
        raw = _require_str(item, entry_name)
        _reject_placeholders(raw, entry_name)
        if "/" not in raw:
            raise SiteConfigError(
                f"{entry_name} must include an explicit prefix length (e.g. '/32'): {raw!r}"
            )
        try:
            network = ipaddress.ip_network(raw, strict=True)
        except ValueError as exc:
            raise SiteConfigError(f"{entry_name} is not a valid strict CIDR ({raw!r}): {exc}") from exc

        if network.prefixlen == 0:
            raise SiteConfigError(
                f"{entry_name} wildcard CIDR {str(network)!r} is prohibited; specify explicit boundary CIDRs"
            )
        if network.network_address.is_unspecified:
            raise SiteConfigError(
                f"{entry_name} unspecified network address {str(network)!r} is prohibited"
            )
        link_local_net: ipaddress.IPv4Network | ipaddress.IPv6Network = (
            _IPV4_LINK_LOCAL if network.version == 4 else _IPV6_LINK_LOCAL
        )
        if network.is_link_local or network.overlaps(link_local_net):
            raise SiteConfigError(
                f"{entry_name} link-local / cloud IMDS CIDR {str(network)!r} is prohibited"
            )
        canonical = str(network)
        if canonical not in normalized:
            normalized.append(canonical)

    return tuple(normalized)


@dataclass(frozen=True)
class PeerSelector:
    """Kubernetes NetworkPolicy peer namespace and pod label selector."""

    namespace: str
    match_labels: dict[str, str]

    def __post_init__(self) -> None:
        ns = _validate_k8s_dns_label(self.namespace, "selector.namespace")
        object.__setattr__(self, "namespace", ns)

        if not isinstance(self.match_labels, Mapping) or len(self.match_labels) == 0:
            raise SiteConfigError("selector.matchLabels must be a non-empty string mapping")

        cleaned: dict[str, str] = {}
        for raw_key, raw_val in self.match_labels.items():
            key = _require_str(raw_key, "selector.matchLabels key")
            val = _require_str(raw_val, f"selector.matchLabels[{key!r}]")
            _reject_placeholders(key, "selector.matchLabels key")
            _reject_placeholders(val, f"selector.matchLabels[{key!r}]")
            cleaned[key] = val
        object.__setattr__(self, "match_labels", cleaned)

    @property
    def matchLabels(self) -> dict[str, str]:  # noqa: N802 - Kubernetes camelCase compatibility
        """Return a copy of the pod matchLabels dictionary."""
        return dict(self.match_labels)

    @classmethod
    def from_mapping(cls, data: Any, field_name: str) -> PeerSelector:
        if isinstance(data, PeerSelector):
            return data
        if not isinstance(data, Mapping):
            raise SiteConfigError(f"{field_name} must be a mapping with 'namespace' and 'matchLabels'")

        allowed_keys = {"namespace", "matchLabels", "match_labels"}
        unknown = sorted(set(data.keys()) - allowed_keys)
        if unknown:
            raise SiteConfigError(f"Unknown keys in {field_name}: {', '.join(unknown)}")

        if "namespace" not in data:
            raise SiteConfigError(f"{field_name}.namespace is required")

        has_camel = "matchLabels" in data
        has_snake = "match_labels" in data
        if not has_camel and not has_snake:
            raise SiteConfigError(f"{field_name}.matchLabels is required")
        if has_camel and has_snake and data["matchLabels"] != data["match_labels"]:
            raise SiteConfigError(
                f"{field_name} specifies conflicting 'matchLabels' and 'match_labels'"
            )

        raw_labels = data["matchLabels"] if has_camel else data["match_labels"]
        if not isinstance(raw_labels, Mapping):
            raise SiteConfigError(f"{field_name}.matchLabels must be a non-empty mapping")

        return cls(
            namespace=data["namespace"],
            match_labels=dict(raw_labels),
        )


@dataclass(frozen=True)
class SiteConfig:
    """Validated, fail-closed site configuration for Kubernetes manifest rendering."""

    image: str
    policy_base_url: str
    inference_base_url: str
    connector_base_url: str
    postgres_host: str
    api_secret_name: str
    worker_secret_name: str
    migration_secret_name: str
    database_cidrs: tuple[str, ...] | Sequence[str]
    policy_inference_cidrs: tuple[str, ...] | Sequence[str]
    connector_cidrs: tuple[str, ...] | Sequence[str]
    gateway_selector: PeerSelector | Mapping[str, Any]
    metrics_selector: PeerSelector | Mapping[str, Any]
    namespace: str = "ai-harness"
    daily_write_limit: int = 0
    cache_capacity: int = 0
    daily_inference_limit: int = 1000
    jwt_max_lifetime_seconds: int = 300
    postgres_port: int = 5432
    postgres_db: str = "harness"
    postgres_sslmode: str = "verify-full"
    postgres_connect_timeout: int = 3
    postgres_statement_timeout_ms: int = 5000
    api_tls_secret_name: str = "harness-api-tls"
    worker_tls_secret_name: str = "harness-worker-tls"
    db_ca_secret_name: str | None = None
    api_min_replicas: int = 3
    api_max_replicas: int = 12
    api_cpu_target_percent: int = 65
    worker_replicas: int = 3
    pdb_min_available: int = 2

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "namespace", _validate_k8s_dns_label(self.namespace, "namespace")
        )
        object.__setattr__(self, "image", _validate_image_digest(self.image, "image"))

        object.__setattr__(
            self,
            "policy_base_url",
            _validate_site_https_url(self.policy_base_url, "policy_base_url"),
        )
        object.__setattr__(
            self,
            "inference_base_url",
            _validate_site_https_url(self.inference_base_url, "inference_base_url"),
        )
        object.__setattr__(
            self,
            "connector_base_url",
            _validate_site_https_url(self.connector_base_url, "connector_base_url"),
        )

        object.__setattr__(
            self, "postgres_host", _validate_postgres_host(self.postgres_host, "postgres_host")
        )
        _require_int(self.postgres_port, "postgres_port", min_value=1, max_value=65535)
        pg_db = _require_str(self.postgres_db, "postgres_db")
        _reject_placeholders(pg_db, "postgres_db")
        object.__setattr__(self, "postgres_db", pg_db)

        sslmode = _require_str(self.postgres_sslmode, "postgres_sslmode")
        if sslmode not in _APPROVED_PG_SSLMODES:
            raise SiteConfigError(
                f"postgres_sslmode must be one of {sorted(_APPROVED_PG_SSLMODES)} (got {sslmode!r})"
            )
        _require_int(
            self.postgres_connect_timeout,
            "postgres_connect_timeout",
            min_value=1,
            max_value=5,
        )
        _require_int(
            self.postgres_statement_timeout_ms,
            "postgres_statement_timeout_ms",
            min_value=1,
            max_value=10000,
        )

        api_sec = _validate_k8s_resource_name(self.api_secret_name, "api_secret_name")
        worker_sec = _validate_k8s_resource_name(self.worker_secret_name, "worker_secret_name")
        mig_sec = _validate_k8s_resource_name(self.migration_secret_name, "migration_secret_name")
        api_tls_sec = _validate_k8s_resource_name(self.api_tls_secret_name, "api_tls_secret_name")
        worker_tls_sec = _validate_k8s_resource_name(
            self.worker_tls_secret_name, "worker_tls_secret_name"
        )
        db_ca_sec: str | None = None
        if self.db_ca_secret_name is not None:
            db_ca_sec = _validate_k8s_resource_name(self.db_ca_secret_name, "db_ca_secret_name")

        object.__setattr__(self, "api_secret_name", api_sec)
        object.__setattr__(self, "worker_secret_name", worker_sec)
        object.__setattr__(self, "migration_secret_name", mig_sec)
        object.__setattr__(self, "api_tls_secret_name", api_tls_sec)
        object.__setattr__(self, "worker_tls_secret_name", worker_tls_sec)
        object.__setattr__(self, "db_ca_secret_name", db_ca_sec)

        if len({api_sec, worker_sec, mig_sec}) != 3:
            raise SiteConfigError(
                "api_secret_name, worker_secret_name, and migration_secret_name must be distinct"
            )
        all_secret_names = {api_sec, worker_sec, mig_sec, api_tls_sec, worker_tls_sec}
        expected_distinct = 5
        if db_ca_sec is not None:
            all_secret_names.add(db_ca_sec)
            expected_distinct = 6
        if len(all_secret_names) != expected_distinct:
            raise SiteConfigError(
                "Role credential secrets, mTLS certificate secrets, and DB CA secret must all be distinct"
            )

        object.__setattr__(
            self, "database_cidrs", _validate_cidrs(self.database_cidrs, "database_cidrs")
        )
        object.__setattr__(
            self,
            "policy_inference_cidrs",
            _validate_cidrs(self.policy_inference_cidrs, "policy_inference_cidrs"),
        )
        object.__setattr__(
            self, "connector_cidrs", _validate_cidrs(self.connector_cidrs, "connector_cidrs")
        )

        object.__setattr__(
            self,
            "gateway_selector",
            PeerSelector.from_mapping(self.gateway_selector, "gateway_selector"),
        )
        object.__setattr__(
            self,
            "metrics_selector",
            PeerSelector.from_mapping(self.metrics_selector, "metrics_selector"),
        )

        _require_int(self.api_min_replicas, "api_min_replicas", min_value=3)
        _require_int(
            self.api_max_replicas,
            "api_max_replicas",
            min_value=self.api_min_replicas,
            max_value=50,
        )
        _require_int(
            self.api_cpu_target_percent,
            "api_cpu_target_percent",
            min_value=10,
            max_value=90,
        )
        _require_int(self.worker_replicas, "worker_replicas", min_value=3)
        _require_int(self.pdb_min_available, "pdb_min_available", min_value=2)
        if self.pdb_min_available >= self.api_min_replicas:
            raise SiteConfigError(
                f"pdb_min_available ({self.pdb_min_available}) must be < api_min_replicas ({self.api_min_replicas})"
            )
        if self.pdb_min_available >= self.worker_replicas:
            raise SiteConfigError(
                f"pdb_min_available ({self.pdb_min_available}) must be < worker_replicas ({self.worker_replicas})"
            )

        _require_int(self.daily_write_limit, "daily_write_limit", min_value=0)
        _require_int(self.daily_inference_limit, "daily_inference_limit", min_value=0)
        _require_int(self.cache_capacity, "cache_capacity", min_value=0)
        _require_int(
            self.jwt_max_lifetime_seconds,
            "jwt_max_lifetime_seconds",
            min_value=1,
            max_value=300,
        )


_REQUIRED_SITE_KEYS: frozenset[str] = frozenset(
    {
        "image",
        "policy_base_url",
        "inference_base_url",
        "connector_base_url",
        "postgres_host",
        "api_secret_name",
        "worker_secret_name",
        "migration_secret_name",
        "database_cidrs",
        "policy_inference_cidrs",
        "connector_cidrs",
        "gateway_selector",
        "metrics_selector",
    }
)

_ALLOWED_SITE_KEYS: frozenset[str] = _REQUIRED_SITE_KEYS | frozenset(
    {
        "namespace",
        "daily_write_limit",
        "cache_capacity",
        "daily_inference_limit",
        "jwt_max_lifetime_seconds",
        "postgres_port",
        "postgres_db",
        "postgres_sslmode",
        "postgres_connect_timeout",
        "postgres_statement_timeout_ms",
        "api_tls_secret_name",
        "worker_tls_secret_name",
        "db_ca_secret_name",
        "api_min_replicas",
        "api_max_replicas",
        "api_cpu_target_percent",
        "worker_replicas",
        "pdb_min_available",
    }
)


def validate_site_config(data: Mapping[str, Any]) -> SiteConfig:
    """Validate a raw site configuration mapping and return a :class:`SiteConfig`."""
    if not isinstance(data, Mapping):
        raise SiteConfigError("Site configuration root must be a mapping")

    unknown = sorted(set(data.keys()) - _ALLOWED_SITE_KEYS)
    if unknown:
        raise SiteConfigError(f"Unknown site configuration keys: {', '.join(unknown)}")

    missing = sorted(_REQUIRED_SITE_KEYS - set(data.keys()))
    if missing:
        raise SiteConfigError(f"Missing required site configuration keys: {', '.join(missing)}")

    kwargs: dict[str, Any] = {key: data[key] for key in data}
    return SiteConfig(**kwargs)


def load_site_config(path: str | Path) -> SiteConfig:
    """Load and strictly validate a YAML site configuration file (rejecting duplicate keys)."""

    class _StrictUniqueKeyLoader(yaml.SafeLoader):
        pass

    def _construct_mapping(
        loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False
    ) -> dict[Any, Any]:
        mapping: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if key in mapping:
                raise SiteConfigError(f"Duplicate key in site configuration YAML: {key!r}")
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
        raise SiteConfigError(f"Unable to read site configuration file {cfg_path}: {exc}") from exc

    try:
        loaded = yaml.load(raw_text, Loader=_StrictUniqueKeyLoader)
    except yaml.YAMLError as exc:
        raise SiteConfigError(f"Invalid YAML syntax in {cfg_path}") from exc

    if not isinstance(loaded, Mapping):
        raise SiteConfigError(f"Site configuration file {cfg_path} must contain a YAML mapping")

    return validate_site_config(loaded)


@dataclass(frozen=True)
class RenderedManifests:
    """Ordered Kubernetes manifests split into base, migration, and runtime stages."""

    base: list[dict[str, Any]]
    migration: list[dict[str, Any]]
    runtime: list[dict[str, Any]]

    def all_objects(self) -> list[dict[str, Any]]:
        """Return all 16 rendered Kubernetes objects in exact apply order."""
        return [*self.base, *self.migration, *self.runtime]


def _common_labels(component: str | None = None) -> dict[str, str]:
    labels: dict[str, str] = {
        "app.kubernetes.io/name": "ai-harness",
        "app.kubernetes.io/part-of": "ai-harness-platform",
        "app.kubernetes.io/managed-by": "harness-deploy-render",
    }
    if component is not None:
        labels["app.kubernetes.io/component"] = component
    return labels


def _pod_security_context() -> dict[str, Any]:
    return {
        "runAsNonRoot": True,
        "runAsUser": _NON_ROOT_UID,
        "runAsGroup": _NON_ROOT_GID,
        "fsGroup": _NON_ROOT_GID,
        "seccompProfile": {"type": "RuntimeDefault"},
    }


def _container_security_context() -> dict[str, Any]:
    return {
        "runAsNonRoot": True,
        "runAsUser": _NON_ROOT_UID,
        "runAsGroup": _NON_ROOT_GID,
        "readOnlyRootFilesystem": True,
        "allowPrivilegeEscalation": False,
        "capabilities": {"drop": ["ALL"]},
        "seccompProfile": {"type": "RuntimeDefault"},
    }


def _standard_resources() -> dict[str, dict[str, str]]:
    return {
        "requests": {"cpu": "250m", "memory": "256Mi"},
        "limits": {"cpu": "1", "memory": "512Mi"},
    }


def _kube_dns_egress_rule() -> dict[str, Any]:
    return {
        "to": [
            {
                "namespaceSelector": {
                    "matchLabels": {"kubernetes.io/metadata.name": "kube-system"}
                },
                "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
            }
        ],
        "ports": [
            {"protocol": "UDP", "port": 53},
            {"protocol": "TCP", "port": 53},
        ],
    }


def _https_url_port(url: str) -> int:
    return urlsplit(url).port or 443


def _cidr_egress_rule(cidrs: Sequence[str], ports: Sequence[int]) -> dict[str, Any]:
    unique_ports = sorted(set(ports))
    return {
        "to": [{"ipBlock": {"cidr": cidr}} for cidr in cidrs],
        "ports": [{"protocol": "TCP", "port": port} for port in unique_ports],
    }


def _topology_spread_constraints(component: str) -> list[dict[str, Any]]:
    return [
        {
            "maxSkew": 1,
            "topologyKey": "topology.kubernetes.io/zone",
            "whenUnsatisfiable": "DoNotSchedule",
            "labelSelector": {
                "matchLabels": {"app.kubernetes.io/component": component}
            },
            "matchLabelKeys": ["pod-template-hash"],
        }
    ]


def _render_service_account(name: str, component: str, namespace: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": _common_labels(component),
        },
        "automountServiceAccountToken": False,
    }


def render_manifests(site: SiteConfig) -> RenderedManifests:
    """Render all 16 hardened Kubernetes objects across base, migration, and runtime."""
    if not isinstance(site, SiteConfig):
        raise SiteConfigError("render_manifests requires a validated SiteConfig instance")

    assert isinstance(site.gateway_selector, PeerSelector)
    assert isinstance(site.metrics_selector, PeerSelector)

    ns = site.namespace

    # --- Stage 1: Base (8 objects) ---
    sa_api = _render_service_account("harness-api", "api", ns)
    sa_worker = _render_service_account("harness-worker", "worker", ns)
    sa_migration = _render_service_account("harness-migration", "migration", ns)

    config_map: dict[str, Any] = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": "harness-config",
            "namespace": ns,
            "labels": _common_labels(),
        },
        "data": {
            "HARNESS_NAMESPACE": ns,
            "POLICY_BASE_URL": site.policy_base_url,
            "INFERENCE_BASE_URL": site.inference_base_url,
            "CONNECTOR_BASE_URL": site.connector_base_url,
            "DAILY_WRITE_LIMIT": str(site.daily_write_limit),
            "DAILY_INFERENCE_LIMIT": str(site.daily_inference_limit),
            "CACHE_CAPACITY": str(site.cache_capacity),
            "CACHE_TTL_SECONDS": "30",
            "MAX_OUTPUT_BYTES": "65536",
            "REVIEW_WINDOW_SECONDS": "900",
            "API_REQUEST_TIMEOUT_SECONDS": "10.0",
            "WORKER_REQUEST_TIMEOUT_SECONDS": "15.0",
            "WORKER_POLL_INTERVAL_SECONDS": "0.5",
            "WORKER_STALE_SENDING_SECONDS": "90",
            "JWT_MAX_LIFETIME_SECONDS": str(site.jwt_max_lifetime_seconds),
            "JWT_ALLOWED_ALGORITHMS": "RS256",
            "POSTGRES_HOST": site.postgres_host,
            "POSTGRES_PORT": str(site.postgres_port),
            "POSTGRES_DB": site.postgres_db,
            "POSTGRES_SSLMODE": site.postgres_sslmode,
            "POSTGRES_REQUIRE_TLS": "true",
            "POSTGRES_CONNECT_TIMEOUT": str(site.postgres_connect_timeout),
            "POSTGRES_STATEMENT_TIMEOUT_MS": str(site.postgres_statement_timeout_ms),
            "REQUIRE_HTTPS": "true",
            "MTLS_REQUIRED": "true",
            "ALLOW_HTTP_REDIRECTS": "false",
            "MTLS_CA_FILE": "/etc/harness/tls/ca.crt",
            "MTLS_CERT_FILE": "/etc/harness/tls/tls.crt",
            "MTLS_KEY_FILE": "/etc/harness/tls/tls.key",
            "API_BIND_HOST": "0.0.0.0",
            "API_BIND_PORT": str(_API_PORT),
            "API_METRICS_HOST": "0.0.0.0",
            "API_METRICS_PORT": str(_API_METRICS_PORT),
            "WORKER_METRICS_HOST": "0.0.0.0",
            "WORKER_METRICS_PORT": str(_WORKER_METRICS_PORT),
            **(
                {"PGSSLROOTCERT": "/etc/harness/db-ca/ca.crt"}
                if site.db_ca_secret_name is not None
                else {}
            ),
            "API_ROUTES": "/v1/inference,/v1/actions,/v1/actions/{action_id},/v1/actions/{action_id}/reviews,/healthz,/readyz",
            "HEALTHZ_PATH": "/healthz",
            "READYZ_PATH": "/readyz",
            "WORKER_METRICS_PATH": "/metrics",
        },
    }

    policy_inference_ports = sorted(
        {
            _https_url_port(site.policy_base_url),
            _https_url_port(site.inference_base_url),
        }
    )
    connector_ports = [_https_url_port(site.connector_base_url)]

    netpol_default_deny: dict[str, Any] = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": "harness-default-deny",
            "namespace": ns,
            "labels": _common_labels(),
        },
        "spec": {
            "podSelector": {},
            "policyTypes": ["Ingress", "Egress"],
        },
    }

    netpol_api: dict[str, Any] = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": "harness-api-netpol",
            "namespace": ns,
            "labels": _common_labels("api"),
        },
        "spec": {
            "podSelector": {"matchLabels": {"app.kubernetes.io/component": "api"}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [
                {
                    "from": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {
                                    "kubernetes.io/metadata.name": site.gateway_selector.namespace
                                }
                            },
                            "podSelector": {
                                "matchLabels": dict(site.gateway_selector.match_labels)
                            },
                        }
                    ],
                    "ports": [{"protocol": "TCP", "port": _API_PORT}],
                },
                {
                    "from": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {
                                    "kubernetes.io/metadata.name": site.metrics_selector.namespace
                                }
                            },
                            "podSelector": {
                                "matchLabels": dict(site.metrics_selector.match_labels)
                            },
                        }
                    ],
                    "ports": [{"protocol": "TCP", "port": _API_METRICS_PORT}],
                },
            ],
            "egress": [
                _kube_dns_egress_rule(),
                _cidr_egress_rule(site.database_cidrs, [site.postgres_port]),
                _cidr_egress_rule(site.policy_inference_cidrs, policy_inference_ports),
            ],
        },
    }

    netpol_worker: dict[str, Any] = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": "harness-worker-netpol",
            "namespace": ns,
            "labels": _common_labels("worker"),
        },
        "spec": {
            "podSelector": {"matchLabels": {"app.kubernetes.io/component": "worker"}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [
                {
                    "from": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {
                                    "kubernetes.io/metadata.name": site.metrics_selector.namespace
                                }
                            },
                            "podSelector": {
                                "matchLabels": dict(site.metrics_selector.match_labels)
                            },
                        }
                    ],
                    "ports": [{"protocol": "TCP", "port": _WORKER_METRICS_PORT}],
                }
            ],
            "egress": [
                _kube_dns_egress_rule(),
                _cidr_egress_rule(site.database_cidrs, [site.postgres_port]),
                _cidr_egress_rule(site.connector_cidrs, connector_ports),
            ],
        },
    }

    netpol_migration: dict[str, Any] = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": "harness-migration-netpol",
            "namespace": ns,
            "labels": _common_labels("migration"),
        },
        "spec": {
            "podSelector": {"matchLabels": {"app.kubernetes.io/component": "migration"}},
            "policyTypes": ["Ingress", "Egress"],
            "egress": [
                _kube_dns_egress_rule(),
                _cidr_egress_rule(site.database_cidrs, [site.postgres_port]),
            ],
        },
    }

    base_objects: list[dict[str, Any]] = [
        sa_api,
        sa_worker,
        sa_migration,
        config_map,
        netpol_default_deny,
        netpol_api,
        netpol_worker,
        netpol_migration,
    ]

    # --- Stage 2: Migration (1 object) ---
    migration_job: dict[str, Any] = {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": "harness-db-migrate",
            "namespace": ns,
            "labels": _common_labels("migration"),
        },
        "spec": {
            "backoffLimit": 3,
            "activeDeadlineSeconds": 300,
            "ttlSecondsAfterFinished": 86400,
            "template": {
                "metadata": {
                    "labels": _common_labels("migration"),
                },
                "spec": {
                    "serviceAccountName": "harness-migration",
                    "automountServiceAccountToken": False,
                    "restartPolicy": "Never",
                    "securityContext": _pod_security_context(),
                    "containers": [
                        {
                            "name": "migrate",
                            "image": site.image,
                            "imagePullPolicy": "IfNotPresent",
                            "command": ["harness", "migrate"],
                            "env": [{"name": "HARNESS_ROLE", "value": "migration"}],
                            "envFrom": [
                                {"configMapRef": {"name": "harness-config"}},
                                {"secretRef": {"name": site.migration_secret_name}},
                            ],
                            "resources": _standard_resources(),
                            "securityContext": _container_security_context(),
                            "volumeMounts": [
                                {"name": "tmp", "mountPath": "/tmp", "readOnly": False},
                                *(
                                    [
                                        {
                                            "name": "db-ca",
                                            "mountPath": "/etc/harness/db-ca",
                                            "readOnly": True,
                                        }
                                    ]
                                    if site.db_ca_secret_name is not None
                                    else []
                                ),
                            ],
                        }
                    ],
                    "volumes": [
                        {
                            "name": "tmp",
                            "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"},
                        },
                        *(
                            [
                                {
                                    "name": "db-ca",
                                    "secret": {
                                        "secretName": site.db_ca_secret_name,
                                        "defaultMode": 0o440,
                                    },
                                }
                            ]
                            if site.db_ca_secret_name is not None
                            else []
                        ),
                    ],
                },
            },
        },
    }

    migration_objects: list[dict[str, Any]] = [migration_job]

    # --- Stage 3: Runtime (7 objects) ---
    # Note: API inbound port 8443 uses server-side TLS + RS256 Bearer JWT auth
    # (outbound API -> Policy/Inference uses client mTLS certs from mtls-certs),
    # allowing Kubelet HTTPS /healthz and /readyz probes without client certs.
    # Bootstrap replicas match site.api_min_replicas while HPA governs scaling.
    deployment_api: dict[str, Any] = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": "harness-api",
            "namespace": ns,
            "labels": _common_labels("api"),
        },
        "spec": {
            "replicas": site.api_min_replicas,
            "revisionHistoryLimit": 5,
            "strategy": {
                "type": "RollingUpdate",
                "rollingUpdate": {"maxSurge": 1, "maxUnavailable": 0},
            },
            "selector": {"matchLabels": {"app.kubernetes.io/component": "api"}},
            "template": {
                "metadata": {
                    "labels": _common_labels("api"),
                },
                "spec": {
                    "serviceAccountName": "harness-api",
                    "automountServiceAccountToken": False,
                    "terminationGracePeriodSeconds": 30,
                    "topologySpreadConstraints": _topology_spread_constraints("api"),
                    "securityContext": _pod_security_context(),
                    "containers": [
                        {
                            "name": "api",
                            "image": site.image,
                            "imagePullPolicy": "IfNotPresent",
                            "command": ["harness", "api"],
                            "ports": [
                                {
                                    "name": "https",
                                    "containerPort": _API_PORT,
                                    "protocol": "TCP",
                                },
                                {
                                    "name": "metrics",
                                    "containerPort": _API_METRICS_PORT,
                                    "protocol": "TCP",
                                },
                            ],
                            "env": [{"name": "HARNESS_ROLE", "value": "api"}],
                            "envFrom": [
                                {"configMapRef": {"name": "harness-config"}},
                                {"secretRef": {"name": site.api_secret_name}},
                            ],
                            "resources": _standard_resources(),
                            "securityContext": _container_security_context(),
                            "startupProbe": {
                                "httpGet": {
                                    "path": "/healthz",
                                    "port": _API_PORT,
                                    "scheme": "HTTPS",
                                },
                                "periodSeconds": 5,
                                "timeoutSeconds": 2,
                                "failureThreshold": 12,
                            },
                            "livenessProbe": {
                                "httpGet": {
                                    "path": "/healthz",
                                    "port": _API_PORT,
                                    "scheme": "HTTPS",
                                },
                                "periodSeconds": 10,
                                "timeoutSeconds": 2,
                                "failureThreshold": 3,
                            },
                            "readinessProbe": {
                                "httpGet": {
                                    "path": "/readyz",
                                    "port": _API_PORT,
                                    "scheme": "HTTPS",
                                },
                                "periodSeconds": 5,
                                "timeoutSeconds": 2,
                                "failureThreshold": 3,
                            },
                            "lifecycle": {
                                "preStop": {
                                    "exec": {
                                        "command": [
                                            "python",
                                            "-c",
                                            "import time; time.sleep(5)",
                                        ]
                                    }
                                }
                            },
                            "volumeMounts": [
                                {
                                    "name": "mtls-certs",
                                    "mountPath": "/etc/harness/tls",
                                    "readOnly": True,
                                },
                                {"name": "tmp", "mountPath": "/tmp", "readOnly": False},
                                *(
                                    [
                                        {
                                            "name": "db-ca",
                                            "mountPath": "/etc/harness/db-ca",
                                            "readOnly": True,
                                        }
                                    ]
                                    if site.db_ca_secret_name is not None
                                    else []
                                ),
                            ],
                        }
                    ],
                    "volumes": [
                        {
                            "name": "mtls-certs",
                            "secret": {
                                "secretName": site.api_tls_secret_name,
                                "defaultMode": 0o440,
                            },
                        },
                        {
                            "name": "tmp",
                            "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"},
                        },
                        *(
                            [
                                {
                                    "name": "db-ca",
                                    "secret": {
                                        "secretName": site.db_ca_secret_name,
                                        "defaultMode": 0o440,
                                    },
                                }
                            ]
                            if site.db_ca_secret_name is not None
                            else []
                        ),
                    ],
                },
            },
        },
    }

    service_api: dict[str, Any] = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": "harness-api",
            "namespace": ns,
            "labels": _common_labels("api"),
        },
        "spec": {
            "type": "ClusterIP",
            "selector": {"app.kubernetes.io/component": "api"},
            "ports": [
                {
                    "name": "https",
                    "protocol": "TCP",
                    "port": 443,
                    "targetPort": _API_PORT,
                }
            ],
        },
    }

    hpa_api: dict[str, Any] = {
        "apiVersion": "autoscaling/v2",
        "kind": "HorizontalPodAutoscaler",
        "metadata": {
            "name": "harness-api",
            "namespace": ns,
            "labels": _common_labels("api"),
        },
        "spec": {
            "scaleTargetRef": {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "name": "harness-api",
            },
            "minReplicas": site.api_min_replicas,
            "maxReplicas": site.api_max_replicas,
            "metrics": [
                {
                    "type": "Resource",
                    "resource": {
                        "name": "cpu",
                        "target": {
                            "type": "Utilization",
                            "averageUtilization": site.api_cpu_target_percent,
                        },
                    },
                }
            ],
            "behavior": {
                "scaleDown": {
                    "stabilizationWindowSeconds": 300,
                    "policies": [
                        {
                            "type": "Percent",
                            "value": 25,
                            "periodSeconds": 60,
                        }
                    ],
                },
                "scaleUp": {
                    "stabilizationWindowSeconds": 0,
                    "policies": [
                        {
                            "type": "Percent",
                            "value": 100,
                            "periodSeconds": 30,
                        }
                    ],
                },
            },
        },
    }

    pdb_api: dict[str, Any] = {
        "apiVersion": "policy/v1",
        "kind": "PodDisruptionBudget",
        "metadata": {
            "name": "harness-api",
            "namespace": ns,
            "labels": _common_labels("api"),
        },
        "spec": {
            "minAvailable": site.pdb_min_available,
            "selector": {"matchLabels": {"app.kubernetes.io/component": "api"}},
        },
    }

    deployment_worker: dict[str, Any] = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": "harness-worker",
            "namespace": ns,
            "labels": _common_labels("worker"),
        },
        "spec": {
            "replicas": site.worker_replicas,
            "revisionHistoryLimit": 5,
            "strategy": {
                "type": "RollingUpdate",
                "rollingUpdate": {"maxSurge": 1, "maxUnavailable": 0},
            },
            "selector": {"matchLabels": {"app.kubernetes.io/component": "worker"}},
            "template": {
                "metadata": {
                    "labels": _common_labels("worker"),
                },
                "spec": {
                    "serviceAccountName": "harness-worker",
                    "automountServiceAccountToken": False,
                    "terminationGracePeriodSeconds": 45,
                    "topologySpreadConstraints": _topology_spread_constraints("worker"),
                    "securityContext": _pod_security_context(),
                    "containers": [
                        {
                            "name": "worker",
                            "image": site.image,
                            "imagePullPolicy": "IfNotPresent",
                            "command": ["harness", "worker"],
                            "ports": [
                                {
                                    "name": "metrics",
                                    "containerPort": _WORKER_METRICS_PORT,
                                    "protocol": "TCP",
                                }
                            ],
                            "env": [
                                {"name": "HARNESS_ROLE", "value": "worker"},
                                {
                                    "name": "WORKER_ID",
                                    "valueFrom": {
                                        "fieldRef": {"fieldPath": "metadata.name"}
                                    },
                                },
                            ],
                            "envFrom": [
                                {"configMapRef": {"name": "harness-config"}},
                                {"secretRef": {"name": site.worker_secret_name}},
                            ],
                            "resources": _standard_resources(),
                            "securityContext": _container_security_context(),
                            "startupProbe": {
                                "httpGet": {
                                    "path": "/healthz",
                                    "port": _WORKER_METRICS_PORT,
                                    "scheme": "HTTP",
                                },
                                "periodSeconds": 5,
                                "timeoutSeconds": 2,
                                "failureThreshold": 12,
                            },
                            "livenessProbe": {
                                "httpGet": {
                                    "path": "/healthz",
                                    "port": _WORKER_METRICS_PORT,
                                    "scheme": "HTTP",
                                },
                                "periodSeconds": 10,
                                "timeoutSeconds": 2,
                                "failureThreshold": 3,
                            },
                            "readinessProbe": {
                                "httpGet": {
                                    "path": "/readyz",
                                    "port": _WORKER_METRICS_PORT,
                                    "scheme": "HTTP",
                                },
                                "periodSeconds": 5,
                                "timeoutSeconds": 2,
                                "failureThreshold": 3,
                            },
                            "volumeMounts": [
                                {
                                    "name": "mtls-certs",
                                    "mountPath": "/etc/harness/tls",
                                    "readOnly": True,
                                },
                                {"name": "tmp", "mountPath": "/tmp", "readOnly": False},
                                *(
                                    [
                                        {
                                            "name": "db-ca",
                                            "mountPath": "/etc/harness/db-ca",
                                            "readOnly": True,
                                        }
                                    ]
                                    if site.db_ca_secret_name is not None
                                    else []
                                ),
                            ],
                        }
                    ],
                    "volumes": [
                        {
                            "name": "mtls-certs",
                            "secret": {
                                "secretName": site.worker_tls_secret_name,
                                "defaultMode": 0o440,
                            },
                        },
                        {
                            "name": "tmp",
                            "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"},
                        },
                        *(
                            [
                                {
                                    "name": "db-ca",
                                    "secret": {
                                        "secretName": site.db_ca_secret_name,
                                        "defaultMode": 0o440,
                                    },
                                }
                            ]
                            if site.db_ca_secret_name is not None
                            else []
                        ),
                    ],
                },
            },
        },
    }

    service_worker_metrics: dict[str, Any] = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": "harness-worker-metrics",
            "namespace": ns,
            "labels": _common_labels("worker"),
        },
        "spec": {
            "type": "ClusterIP",
            "selector": {"app.kubernetes.io/component": "worker"},
            "ports": [
                {
                    "name": "metrics",
                    "protocol": "TCP",
                    "port": _WORKER_METRICS_PORT,
                    "targetPort": _WORKER_METRICS_PORT,
                }
            ],
        },
    }

    pdb_worker: dict[str, Any] = {
        "apiVersion": "policy/v1",
        "kind": "PodDisruptionBudget",
        "metadata": {
            "name": "harness-worker",
            "namespace": ns,
            "labels": _common_labels("worker"),
        },
        "spec": {
            "minAvailable": site.pdb_min_available,
            "selector": {"matchLabels": {"app.kubernetes.io/component": "worker"}},
        },
    }

    runtime_objects: list[dict[str, Any]] = [
        deployment_api,
        service_api,
        hpa_api,
        pdb_api,
        deployment_worker,
        service_worker_metrics,
        pdb_worker,
    ]

    return RenderedManifests(
        base=copy.deepcopy(base_objects),
        migration=copy.deepcopy(migration_objects),
        runtime=copy.deepcopy(runtime_objects),
    )


def write_rendered_manifests(rendered: RenderedManifests, output_dir: Path | str) -> list[Path]:
    """Write staged Kubernetes manifest YAML bundles using ``yaml.safe_dump_all``."""
    if not isinstance(rendered, RenderedManifests):
        raise SiteConfigError("write_rendered_manifests requires a RenderedManifests instance")
    if (
        len(rendered.base) != 8
        or len(rendered.migration) != 1
        or len(rendered.runtime) != 7
    ):
        raise SiteConfigError(
            "RenderedManifests must contain 8 base, 1 migration, and 7 runtime objects"
        )

    target_dir = Path(output_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    bundles: list[tuple[str, list[dict[str, Any]]]] = [
        ("01-base.yaml", rendered.base),
        ("02-migration.yaml", rendered.migration),
        ("03-runtime.yaml", rendered.runtime),
    ]

    written_paths: list[Path] = []
    for filename, objects in bundles:
        dest = target_dir / filename
        serialized = yaml.safe_dump_all(objects, sort_keys=False)
        dest.write_text(serialized, encoding="utf-8")
        written_paths.append(dest)

    return written_paths


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for rendering validated Kubernetes manifests from a site YAML."""
    parser = argparse.ArgumentParser(
        description="Render hardened AI Harness Platform Kubernetes manifests from site YAML."
    )
    parser.add_argument(
        "--site",
        required=True,
        type=Path,
        help="Path to validated site YAML configuration file",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        type=Path,
        help="Directory where 01-base.yaml, 02-migration.yaml, and 03-runtime.yaml are written",
    )
    args = parser.parse_args(argv)
    site = load_site_config(args.site)
    rendered = render_manifests(site)
    write_rendered_manifests(rendered, args.output_dir)
    return 0


__all__ = [
    "PeerSelector",
    "RenderedManifests",
    "SiteConfig",
    "SiteConfigError",
    "load_site_config",
    "render_manifests",
    "validate_site_config",
    "write_rendered_manifests",
]


if __name__ == "__main__":
    raise SystemExit(main())
