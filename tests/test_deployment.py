"""2+ deployment verification tests matching Release 1 specification (Page 8).

Coverage:
  01. Refusal of incomplete or unsafe site settings (including unmodified site.example.yaml)
  02. Rendered 16 Kubernetes objects across 3 ordered lists (base, migration, runtime),
      role-specific secrets, pod hardening, selectors, probes, NetworkPolicies, and alerts
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from harness.deploy_render import (
    SiteConfigError,
    load_site_config,
    render_manifests,
    validate_site_config,
    write_rendered_manifests,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
VALID_DIGEST = "registry.corp.internal/platform/ai-harness@sha256:" + ("a" * 64)


def _valid_site_dict() -> dict[str, Any]:
    return {
        "namespace": "ai-harness",
        "image": VALID_DIGEST,
        "daily_write_limit": 0,
        "cache_capacity": 0,
        "daily_inference_limit": 1000,
        "jwt_max_lifetime_seconds": 300,
        "policy_base_url": "https://policy.corp.internal",
        "inference_base_url": "https://inference.corp.internal:8443",
        "connector_base_url": "https://connector.corp.internal",
        "postgres_host": "pg-writer.db.corp.internal",
        "postgres_port": 5432,
        "postgres_db": "harness",
        "postgres_sslmode": "verify-full",
        "postgres_connect_timeout": 3,
        "postgres_statement_timeout_ms": 5000,
        "api_secret_name": "harness-api-secrets",
        "worker_secret_name": "harness-worker-secrets",
        "migration_secret_name": "harness-migration-secrets",
        "api_tls_secret_name": "harness-api-tls",
        "worker_tls_secret_name": "harness-worker-tls",
        "database_cidrs": ["10.20.0.10/32"],
        "policy_inference_cidrs": ["10.20.1.10/32"],
        "connector_cidrs": ["10.20.2.10/32"],
        "gateway_selector": {
            "namespace": "ingress-gateway",
            "matchLabels": {"app.kubernetes.io/name": "internal-gateway"},
        },
        "metrics_selector": {
            "namespace": "monitoring",
            "matchLabels": {"app.kubernetes.io/name": "prometheus"},
        },
        "api_min_replicas": 3,
        "api_max_replicas": 12,
        "api_cpu_target_percent": 65,
        "worker_replicas": 3,
        "pdb_min_available": 2,
    }


def test_01_refuses_incomplete_or_unsafe_site_settings() -> None:
    # Unmodified safe starting example site file MUST be refused
    example_path = REPO_ROOT / "deploy" / "site.example.yaml"
    assert example_path.is_file()
    with pytest.raises(SiteConfigError):
        load_site_config(example_path)

    # Plain HTTP endpoint refused
    bad_http = {**_valid_site_dict(), "policy_base_url": "http://policy.corp.internal"}
    with pytest.raises(SiteConfigError):
        validate_site_config(bad_http)

    # Mutable image tag without sha256 digest refused
    bad_img = {**_valid_site_dict(), "image": "registry.corp.internal/platform/ai-harness:latest"}
    with pytest.raises(SiteConfigError):
        validate_site_config(bad_img)

    # Shared secret across API and Worker refused
    bad_sec = {**_valid_site_dict(), "worker_secret_name": "harness-api-secrets"}
    with pytest.raises(SiteConfigError):
        validate_site_config(bad_sec)

    # Wildcard egress CIDR refused
    bad_cidr = {**_valid_site_dict(), "connector_cidrs": ["0.0.0.0/0"]}
    with pytest.raises(SiteConfigError):
        validate_site_config(bad_cidr)

    # Link-local cloud IMDS CIDR refused
    bad_imds = {**_valid_site_dict(), "policy_inference_cidrs": ["169.254.169.254/32"]}
    with pytest.raises(SiteConfigError):
        validate_site_config(bad_imds)

    # Weak PostgreSQL sslmode refused
    bad_pg = {**_valid_site_dict(), "postgres_sslmode": "require"}
    with pytest.raises(SiteConfigError):
        validate_site_config(bad_pg)

    # Unsafe replica / PDB / JWT bounds refused
    with pytest.raises(SiteConfigError):
        validate_site_config({**_valid_site_dict(), "api_min_replicas": 2})
    with pytest.raises(SiteConfigError):
        validate_site_config({**_valid_site_dict(), "pdb_min_available": 3})
    with pytest.raises(SiteConfigError):
        validate_site_config({**_valid_site_dict(), "jwt_max_lifetime_seconds": 301})


def test_02_renders_16_hardened_objects_role_secrets_probes_and_alerts(tmp_path: Path) -> None:
    site = validate_site_config(_valid_site_dict())
    rendered = render_manifests(site)

    # Exact 16 Kubernetes objects across 3 ordered lists (8 + 1 + 7)
    assert len(rendered.base) == 8
    assert len(rendered.migration) == 1
    assert len(rendered.runtime) == 7
    assert len(rendered.all_objects()) == 16

    written = write_rendered_manifests(rendered, tmp_path)
    assert [p.name for p in written] == ["01-base.yaml", "02-migration.yaml", "03-runtime.yaml"]
    round_tripped = sum(len(list(yaml.safe_load_all(p.read_text(encoding="utf-8")))) for p in written)
    assert round_tripped == 16

    by_key = {(o["kind"], o["metadata"]["name"]): o for o in rendered.all_objects()}

    # Role-specific secret isolation
    mig_pod = by_key[("Job", "harness-db-migrate")]["spec"]["template"]["spec"]
    api_pod = by_key[("Deployment", "harness-api")]["spec"]["template"]["spec"]
    wrk_pod = by_key[("Deployment", "harness-worker")]["spec"]["template"]["spec"]

    def _referenced_secrets(pod_spec: dict[str, Any]) -> set[str]:
        names: set[str] = set()
        for c in pod_spec["containers"]:
            for ef in c.get("envFrom", []):
                if "secretRef" in ef:
                    names.add(ef["secretRef"]["name"])
        for v in pod_spec.get("volumes", []):
            if "secret" in v:
                names.add(v["secret"]["secretName"])
        return names

    assert _referenced_secrets(mig_pod) == {"harness-migration-secrets"}
    assert _referenced_secrets(api_pod) == {"harness-api-secrets", "harness-api-tls"}
    assert _referenced_secrets(wrk_pod) == {"harness-worker-secrets", "harness-worker-tls"}

    # Pod hardening across all 3 workload roles
    for pod_spec in (mig_pod, api_pod, wrk_pod):
        assert pod_spec["automountServiceAccountToken"] is False
        assert pod_spec["securityContext"]["runAsNonRoot"] is True
        assert pod_spec["securityContext"]["runAsUser"] == 10001
        assert pod_spec["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
        c = pod_spec["containers"][0]
        assert c["securityContext"]["readOnlyRootFilesystem"] is True
        assert c["securityContext"]["allowPrivilegeEscalation"] is False
        assert c["securityContext"]["capabilities"]["drop"] == ["ALL"]
        assert c["resources"] == {
            "requests": {"cpu": "250m", "memory": "256Mi"},
            "limits": {"cpu": "1", "memory": "512Mi"},
        }

    # Probes, HPA (3-12, 65% CPU), PDB (minAvailable 2), separate worker metrics Service
    api_container = api_pod["containers"][0]
    assert api_container["livenessProbe"]["httpGet"]["path"] == "/healthz"
    assert api_container["readinessProbe"]["httpGet"]["path"] == "/readyz"
    assert api_container["startupProbe"]["httpGet"]["path"] == "/healthz"

    hpa = by_key[("HorizontalPodAutoscaler", "harness-api")]["spec"]
    assert hpa["minReplicas"] == 3
    assert hpa["maxReplicas"] == 12
    assert hpa["metrics"][0]["resource"]["target"]["averageUtilization"] == 65
    assert hpa["behavior"]["scaleDown"]["stabilizationWindowSeconds"] == 300

    assert by_key[("PodDisruptionBudget", "harness-api")]["spec"]["minAvailable"] == 2
    assert by_key[("PodDisruptionBudget", "harness-worker")]["spec"]["minAvailable"] == 2
    assert by_key[("Service", "harness-worker-metrics")]["spec"]["selector"] == {
        "app.kubernetes.io/component": "worker"
    }

    # NetworkPolicies: default-deny + dynamic custom port 8443 derived from inference_base_url
    assert by_key[("NetworkPolicy", "harness-default-deny")]["spec"]["policyTypes"] == [
        "Ingress",
        "Egress",
    ]
    api_netpol = by_key[("NetworkPolicy", "harness-api-netpol")]["spec"]
    api_egress_ports = {p["port"] for rule in api_netpol["egress"] for p in rule["ports"]}
    assert {53, 443, 5432, 8443}.issubset(api_egress_ports)

    # ConfigMap lists exact 4 HTTPS operations without /metrics on API
    cm_routes = by_key[("ConfigMap", "harness-config")]["data"]["API_ROUTES"]
    assert "/v1/inference" in cm_routes
    assert "/v1/actions/{action_id}/reviews" in cm_routes
    assert "/metrics" not in cm_routes

    # Alert rules YAML parses cleanly and guards SLO PromQL against missing timeout series
    alerts_doc = yaml.safe_load((REPO_ROOT / "deploy" / "alerts.yaml").read_text(encoding="utf-8"))
    all_rules = [r for g in alerts_doc["groups"] for r in g["rules"]]
    by_alert = {r["alert"]: r for r in all_rules}
    assert "or vector(0)" in by_alert["HarnessAvailabilitySLOFastBurn"]["expr"]
    assert by_alert["HarnessUnknownReceiptPersisting"]["for"] == "1m"
    assert by_alert["HarnessActionQueueAgeHigh"]["for"] == "2m"
