package agentshield.authz_test

import rego.v1

import data.agentshield.authz

base_input := {
	"request_id": "req-1",
	"trace_id": "trace-1",
	"timestamp": "2026-12-26T01:00:00Z",
	"agent": {
		"id": "00000000-0000-0000-0000-000000000001",
		"name": "MathBot",
		"roles": ["analyst"],
		"allowed_tools": ["AddNumbers", "LookupCatalog"],
		"status": "active",
	},
	"tool": {
		"id": "00000000-0000-0000-0000-000000000010",
		"name": "AddNumbers",
		"version": "1.0.0",
		"risk_tier": "low",
		"side_effect_type": "read_only",
		"transport": "builtin",
		"enabled": true,
	},
	"canonical_args": {"a": 10, "b": 25},
	"canonical_args_sha256": "abc123",
	"session_taint_labels": [],
	"acting_user_id": null,
}

test_allow_valid_add_numbers if {
	res := authz.decision with input as base_input
	res.effect == "ALLOW"
	res.matched_rule_ids == ["RULE_AGENT_TOOL_EXPLICIT_ALLOW"]
	res.obligations.redact_output == true
}

test_deny_add_numbers_exceeding_bound_without_role if {
	over_limit := object.union(base_input, {"canonical_args": {"a": 50000, "b": 1}})
	res := authz.decision with input as over_limit
	res.effect == "DENY"
	"RULE_ADD_NUMBERS_BOUND_EXCEEDED" in res.matched_rule_ids
}

test_allow_add_numbers_high_limit_with_role if {
	elevated := object.union(base_input, {
		"agent": object.union(base_input.agent, {"roles": ["high_limit_math"]}),
		"canonical_args": {"a": 50000, "b": 1},
	})
	res := authz.decision with input as elevated
	res.effect == "ALLOW"
}

test_deny_unlisted_tool if {
	unlisted := object.union(base_input, {
		"tool": object.union(base_input.tool, {"name": "UnauthorizedTool"}),
	})
	res := authz.decision with input as unlisted
	res.effect == "DENY"
	"RULE_DEFAULT_DENY_UNLISTED_TOOL" in res.matched_rule_ids
}

test_require_approval_for_allowlisted_destructive_tool if {
	destructive := object.union(base_input, {
		"agent": object.union(base_input.agent, {
			"allowed_tools": ["AddNumbers", "DeleteSyntheticRecord"],
		}),
		"tool": object.union(base_input.tool, {
			"name": "DeleteSyntheticRecord",
			"risk_tier": "critical",
			"side_effect_type": "destructive",
		}),
		"canonical_args": {"record_id": "REC-001", "reason": "cleanup"},
	})
	res := authz.decision with input as destructive
	res.effect == "REQUIRE_APPROVAL"
	"RULE_DESTRUCTIVE_REQUIRES_APPROVAL" in res.matched_rule_ids
	"RULE_CRITICAL_RISK_REQUIRES_APPROVAL" in res.matched_rule_ids
}

test_deny_unlisted_destructive_tool_takes_precedence_over_approval if {
	destructive_unlisted := object.union(base_input, {
		"tool": object.union(base_input.tool, {
			"name": "DeleteSyntheticRecord",
			"risk_tier": "critical",
			"side_effect_type": "destructive",
		}),
	})
	res := authz.decision with input as destructive_unlisted
	res.effect == "DENY"
	"RULE_DEFAULT_DENY_UNLISTED_TOOL" in res.matched_rule_ids
}

test_deny_tainted_session_external_egress if {
	tainted_egress := object.union(base_input, {
		"agent": object.union(base_input.agent, {"allowed_tools": ["FetchURL"]}),
		"tool": object.union(base_input.tool, {
			"name": "FetchURL",
			"side_effect_type": "external_egress",
		}),
		"session_taint_labels": ["confidential"],
	})
	res := authz.decision with input as tainted_egress
	res.effect == "DENY"
	"RULE_TAINTED_EGRESS_BLOCKED" in res.matched_rule_ids
}

test_deny_catalog_limit_over_10_without_admin_role if {
	big_query := object.union(base_input, {
		"tool": object.union(base_input.tool, {"name": "LookupCatalog"}),
		"canonical_args": {"limit": 15},
	})
	res := authz.decision with input as big_query
	res.effect == "DENY"
	"RULE_CATALOG_LIMIT_EXCEEDED" in res.matched_rule_ids
}

test_deny_inactive_agent if {
	suspended := object.union(base_input, {
		"agent": object.union(base_input.agent, {"status": "suspended"}),
	})
	res := authz.decision with input as suspended
	res.effect == "DENY"
	"RULE_AGENT_INACTIVE" in res.matched_rule_ids
}

test_deny_sandbox_python_without_role if {
	sandbox_req := object.union(base_input, {
		"agent": object.union(base_input.agent, {
			"allowed_tools": ["RunSandboxedPython"],
			"roles": ["analyst"],
		}),
		"tool": object.union(base_input.tool, {
			"name": "RunSandboxedPython",
			"risk_tier": "high",
		}),
		"canonical_args": {"code": "result = 1 + 1"},
	})
	res := authz.decision with input as sandbox_req
	res.effect == "DENY"
	"RULE_SANDBOX_ROLE_REQUIRED" in res.matched_rule_ids
}

test_allow_sandbox_python_with_role if {
	sandbox_req := object.union(base_input, {
		"agent": object.union(base_input.agent, {
			"allowed_tools": ["RunSandboxedPython"],
			"roles": ["sandbox_runner"],
		}),
		"tool": object.union(base_input.tool, {
			"name": "RunSandboxedPython",
			"risk_tier": "high",
		}),
		"canonical_args": {"code": "result = 1 + 1"},
	})
	res := authz.decision with input as sandbox_req
	res.effect == "ALLOW"
}

test_allow_delegated_call_within_parent_intersection if {
	delegated := object.union(base_input, {
		"delegation": {
			"parent_agent_id": "00000000-0000-0000-0000-000000000099",
			"parent_agent_name": "OrchestratorBot",
			"delegation_depth": 1,
			"max_depth": 3,
			"chain_agent_ids": ["00000000-0000-0000-0000-000000000099"],
			"parent_roles": ["analyst"],
			"parent_allowed_tools": ["AddNumbers"],
		},
	})
	res := authz.decision with input as delegated
	res.effect == "ALLOW"
}

test_deny_delegated_tool_escalation_not_in_parent_allowlist if {
	delegated := object.union(base_input, {
		"agent": object.union(base_input.agent, {
			"allowed_tools": ["AddNumbers", "LookupCatalog"],
		}),
		"tool": object.union(base_input.tool, {"name": "LookupCatalog"}),
		"canonical_args": {"limit": 5},
		"delegation": {
			"parent_agent_id": "00000000-0000-0000-0000-000000000099",
			"parent_agent_name": "LowPrivParent",
			"delegation_depth": 1,
			"max_depth": 3,
			"chain_agent_ids": ["00000000-0000-0000-0000-000000000099"],
			"parent_roles": ["analyst"],
			"parent_allowed_tools": ["AddNumbers"],
		},
	})
	res := authz.decision with input as delegated
	res.effect == "DENY"
	"RULE_DELEGATION_TOOL_ESCALATION_BLOCKED" in res.matched_rule_ids
}

test_deny_delegated_role_escalation_attenuates_high_limit_math if {
	delegated := object.union(base_input, {
		"agent": object.union(base_input.agent, {
			"roles": ["analyst", "high_limit_math"],
			"allowed_tools": ["AddNumbers"],
		}),
		"canonical_args": {"a": 50000, "b": 1},
		"delegation": {
			"parent_agent_id": "00000000-0000-0000-0000-000000000099",
			"parent_agent_name": "StandardParent",
			"delegation_depth": 1,
			"max_depth": 3,
			"chain_agent_ids": ["00000000-0000-0000-0000-000000000099"],
			"parent_roles": ["analyst"],
			"parent_allowed_tools": ["AddNumbers"],
		},
	})
	res := authz.decision with input as delegated
	res.effect == "DENY"
	"RULE_ADD_NUMBERS_BOUND_EXCEEDED" in res.matched_rule_ids
}

test_deny_delegation_depth_exceeded if {
	too_deep := object.union(base_input, {
		"delegation": {
			"parent_agent_id": "00000000-0000-0000-0000-000000000099",
			"parent_agent_name": "DeepParent",
			"delegation_depth": 4,
			"max_depth": 3,
			"chain_agent_ids": ["a", "b", "c", "d"],
			"parent_roles": ["analyst"],
			"parent_allowed_tools": ["AddNumbers"],
		},
	})
	res := authz.decision with input as too_deep
	res.effect == "DENY"
	"RULE_DELEGATION_DEPTH_EXCEEDED" in res.matched_rule_ids
}
