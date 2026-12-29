package agentshield.authz

import rego.v1

# AgentShield Default Deterministic Authorization Policy (Rego v1)
# Security invariant: default-deny. Every invocation is DENIED unless
# explicitly permitted with zero blocking rules triggered.

default effect := "DENY"

# ------------------------------------------------------------------------------
# Explicit DENY rules (evaluated with highest precedence — cannot be overridden)
# ------------------------------------------------------------------------------

deny_rules contains "RULE_AGENT_INACTIVE" if {
	input.agent.status != "active"
}

deny_rules contains "RULE_TOOL_DISABLED" if {
	not input.tool.enabled
}

deny_rules contains "RULE_DEFAULT_DENY_UNLISTED_TOOL" if {
	not tool_allowlisted
}

deny_rules contains "RULE_TAINTED_EGRESS_BLOCKED" if {
	input.tool.side_effect_type == "external_egress"
	some label in input.session_taint_labels
	label in {"confidential", "restricted"}
}

deny_rules contains "RULE_DELEGATION_DEPTH_EXCEEDED" if {
	input.delegation != null
	input.delegation.delegation_depth > input.delegation.max_depth
}

deny_rules contains "RULE_DELEGATION_TOOL_ESCALATION_BLOCKED" if {
	input.delegation != null
	not (input.tool.name in input.delegation.parent_allowed_tools)
}

deny_rules contains "RULE_ADD_NUMBERS_BOUND_EXCEEDED" if {
	input.tool.name == "AddNumbers"
	not ("high_limit_math" in effective_roles)
	abs(input.canonical_args.a) > 10000
}

deny_rules contains "RULE_ADD_NUMBERS_BOUND_EXCEEDED" if {
	input.tool.name == "AddNumbers"
	not ("high_limit_math" in effective_roles)
	abs(input.canonical_args.b) > 10000
}

deny_rules contains "RULE_CATALOG_LIMIT_EXCEEDED" if {
	input.tool.name == "LookupCatalog"
	not ("catalog_admin" in effective_roles)
	input.canonical_args.limit > 10
}

deny_rules contains "RULE_SANDBOX_ROLE_REQUIRED" if {
	input.tool.name == "RunSandboxedPython"
	not ("sandbox_runner" in effective_roles)
}

# ------------------------------------------------------------------------------
# Human-in-the-Loop (HITL) approval rules (evaluated when no DENY rule triggers)
# ------------------------------------------------------------------------------

approval_rules contains "RULE_DESTRUCTIVE_REQUIRES_APPROVAL" if {
	tool_allowlisted
	input.tool.side_effect_type == "destructive"
}

approval_rules contains "RULE_CRITICAL_RISK_REQUIRES_APPROVAL" if {
	tool_allowlisted
	input.tool.risk_tier == "critical"
}

# ------------------------------------------------------------------------------
# Effective attenuated role set & explicit ALLOW condition
# ------------------------------------------------------------------------------

effective_roles contains role if {
	input.delegation == null
	some role in input.agent.roles
}

effective_roles contains role if {
	not input.delegation
	some role in input.agent.roles
}

effective_roles contains role if {
	input.delegation != null
	some role in input.agent.roles
	role in input.delegation.parent_roles
}

tool_allowlisted if {
	input.tool.name in input.agent.allowed_tools
}

allow if {
	count(deny_rules) == 0
	count(approval_rules) == 0
	input.agent.status == "active"
	input.tool.enabled == true
	tool_allowlisted
}

# ------------------------------------------------------------------------------
# Tri-state effect & structured PolicyDecision output
# ------------------------------------------------------------------------------

effect := "DENY" if {
	count(deny_rules) > 0
} else := "REQUIRE_APPROVAL" if {
	count(approval_rules) > 0
} else := "ALLOW" if {
	allow
}

matched_rule_ids := sort(deny_rules) if {
	count(deny_rules) > 0
} else := sort(approval_rules) if {
	count(approval_rules) > 0
} else := ["RULE_AGENT_TOOL_EXPLICIT_ALLOW"] if {
	allow
} else := ["RULE_DEFAULT_DENY"]

rationale := sprintf("Denied by deterministic policy rules: %v", [matched_rule_ids]) if {
	effect == "DENY"
} else := sprintf("Human approval required by policy rules: %v", [matched_rule_ids]) if {
	effect == "REQUIRE_APPROVAL"
} else := sprintf("Allowed tool '%s' for verified agent '%s'", [input.tool.name, input.agent.name])

obligations := {
	"timeout_ms": 5000,
	"sandbox_profile": "restricted",
	"redact_output": true,
}

decision := {
	"effect": effect,
	"matched_rule_ids": matched_rule_ids,
	"rationale": rationale,
	"obligations": obligations,
}
