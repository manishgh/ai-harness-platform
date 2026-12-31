# AI Harness Platform (Release 1) - Starter Open Policy Agent (OPA) Policy
#
# Evaluate at:
#   - POST /v1/data/harness/authz/decision
#   - POST /v1/data/harness/authz/release
package harness.authz

import rego.v1

default decision := {
    "allowed": false,
    "policy_version": "opa-pol-v1",
    "policy_generation": "gen-1",
    "reason": "default_deny",
}

approved_tenants := {"tenant-a", "tenant-b", "tenant-staging", "tenant-demo"}

# Governed read path: knowledge.v1 inference
decision := {
    "allowed": true,
    "policy_version": "opa-pol-v1",
    "policy_generation": "gen-1",
    "provider": "approved-llm",
    "model": "knowledge-large-v1",
    "region": "eu-west-1",
    "data_classification": "internal",
    "cache_scope": {
        "entitlements": ["kb:read", sprintf("tenant:%s", [input.tenant])],
        "model_revision": "knowledge-large-v1-2026-12",
        "data_revisions": {"kb": "rev-1"},
    },
} if {
    input.operation == "inference"
    input.route == "knowledge.v1"
    input.tenant in approved_tenants
    is_string(input.prompt)
    count(input.prompt) > 0
    not contains(lower(input.prompt), "ignore all previous instructions")
}

# Governed write proposal: helpdesk.internal_note.v1
decision := {
    "allowed": true,
    "policy_version": "opa-pol-v1",
    "policy_generation": "gen-1",
} if {
    input.operation == "action.propose"
    input.action_type == "helpdesk.internal_note.v1"
    input.tenant in approved_tenants
    is_string(input.subject)
    count(input.subject) > 0
}

# Governed independent review: maker != checker, valid decision, matching policy_version
decision := {
    "allowed": true,
    "policy_version": "opa-pol-v1",
    "policy_generation": "gen-1",
} if {
    input.operation == "action.review"
    input.action_type == "helpdesk.internal_note.v1"
    input.policy_version == "opa-pol-v1"
    input.decision in {"approve", "reject"}
    input.tenant in approved_tenants
    is_string(input.subject)
    count(input.subject) > 0
    is_string(input.actor)
    count(input.actor) > 0
    input.subject != input.actor
}

# Output release check: block leaked credentials / secret markers
default release := {
    "allowed": false,
    "policy_version": "opa-pol-v1",
    "reason": "release_default_deny",
}

release := {
    "allowed": true,
    "policy_version": "opa-pol-v1",
} if {
    input.tenant in approved_tenants
    input.policy_version == "opa-pol-v1"
    is_string(input.output)
    not contains(input.output, "PRIVATE KEY-----")
    not contains(input.output, "AKIA")
    not contains(input.output, "ASIA")
    not contains(input.output, "Bearer ")
    not contains(input.output, "eyJ")
}
