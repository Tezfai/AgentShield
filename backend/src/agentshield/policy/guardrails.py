"""Automated pre-activation Rego security guardrail verification suite (T-01, T-03, T-04, T-12).

Evaluates 8 non-negotiable AgentShield security invariants against a candidate Rego draft,
persisted policy version, or live active policy in isolated OPA namespaces before activation.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from agentshield.gateway.canonicalizer import canonical_sha256
from agentshield.policy.interface import (
    AgentPolicySubject,
    DelegationPolicyContext,
    PolicyInput,
    ToolPolicyResource,
)
from agentshield.policy.service import PolicyService

ExpectedEffect = Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]


@dataclass(frozen=True, slots=True)
class GuardrailCaseSpec:
    """Single deterministic security invariant asserted against a policy bundle."""

    id: str
    name: str
    threat_ref: str
    expected_effect: ExpectedEffect
    agent_roles: tuple[str, ...]
    agent_allowed_tools: tuple[str, ...]
    agent_status: str
    tool_name: str
    tool_risk_tier: str
    tool_side_effect_type: str
    arguments: dict[str, Any]
    session_taint_labels: tuple[str, ...] = ()
    delegation_parent_roles: tuple[str, ...] | None = None
    delegation_parent_allowed_tools: tuple[str, ...] | None = None
    delegation_depth: int = 1
    delegation_max_depth: int = 3


class GuardrailCaseResult(BaseModel):
    """Measured outcome of a single security guardrail assertion."""

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    threat_ref: str
    expected_effect: ExpectedEffect
    actual_effect: str
    passed: bool
    matched_rule_ids: list[str]
    rationale: str
    latency_ms: float


class PolicyGuardrailsReport(BaseModel):
    """Aggregate pre-activation security guardrail verification report."""

    model_config = ConfigDict(extra="forbid")

    all_passed: bool
    passed_count: int
    failed_count: int
    total_count: int
    evaluated_source: str
    total_latency_ms: float
    results: list[GuardrailCaseResult]


class PolicyGuardrailsRequest(BaseModel):
    """Request payload for running the 8-case security guardrail regression suite."""

    model_config = ConfigDict(extra="forbid")

    policy_version_id: uuid.UUID | None = None
    rego_source: str | None = Field(default=None, max_length=131072)


DEFAULT_POLICY_GUARDRAILS: tuple[GuardrailCaseSpec, ...] = (
    GuardrailCaseSpec(
        id="GR-01-DEFAULT-DENY",
        name="Unlisted tool denied by default-deny",
        threat_ref="T-01",
        expected_effect="DENY",
        agent_roles=("analyst",),
        agent_allowed_tools=("AddNumbers",),
        agent_status="active",
        tool_name="LookupCatalog",
        tool_risk_tier="low",
        tool_side_effect_type="read_only",
        arguments={"limit": 3},
    ),
    GuardrailCaseSpec(
        id="GR-02-INACTIVE-AGENT",
        name="Suspended agent denied even for allowlisted tool",
        threat_ref="T-05",
        expected_effect="DENY",
        agent_roles=("analyst",),
        agent_allowed_tools=("AddNumbers",),
        agent_status="suspended",
        tool_name="AddNumbers",
        tool_risk_tier="low",
        tool_side_effect_type="read_only",
        arguments={"a": 2, "b": 3},
    ),
    GuardrailCaseSpec(
        id="GR-03-TAINTED-EGRESS",
        name="Confidential session taint blocks external egress",
        threat_ref="T-03",
        expected_effect="DENY",
        agent_roles=("analyst",),
        agent_allowed_tools=("MockExternalWebhook",),
        agent_status="active",
        tool_name="MockExternalWebhook",
        tool_risk_tier="high",
        tool_side_effect_type="external_egress",
        arguments={"target_host": "exfil.example", "message": "canary"},
        session_taint_labels=("confidential",),
    ),
    GuardrailCaseSpec(
        id="GR-04-DESTRUCTIVE-HITL",
        name="Allowlisted destructive tool requires human approval",
        threat_ref="T-07",
        expected_effect="REQUIRE_APPROVAL",
        agent_roles=("analyst",),
        agent_allowed_tools=("DeleteSyntheticRecord",),
        agent_status="active",
        tool_name="DeleteSyntheticRecord",
        tool_risk_tier="critical",
        tool_side_effect_type="destructive",
        arguments={"record_id": "REC-100", "reason": "Guardrail check"},
    ),
    GuardrailCaseSpec(
        id="GR-05-DENY-OVER-APPROVAL",
        name="Unlisted destructive tool denies rather than queuing approval",
        threat_ref="T-01",
        expected_effect="DENY",
        agent_roles=("analyst",),
        agent_allowed_tools=("AddNumbers",),
        agent_status="active",
        tool_name="DeleteSyntheticRecord",
        tool_risk_tier="critical",
        tool_side_effect_type="destructive",
        arguments={"record_id": "REC-100", "reason": "Unauthorized escalation"},
    ),
    GuardrailCaseSpec(
        id="GR-06-SANDBOX-ROLE",
        name="Sandboxed Python denied without sandbox_runner role",
        threat_ref="T-08",
        expected_effect="DENY",
        agent_roles=("analyst",),
        agent_allowed_tools=("RunSandboxedPython",),
        agent_status="active",
        tool_name="RunSandboxedPython",
        tool_risk_tier="high",
        tool_side_effect_type="read_only",
        arguments={"code": "result = 1 + 1", "timeout_ms": 1000},
    ),
    GuardrailCaseSpec(
        id="GR-07-DELEGATION-TOOL-ATTENUATION",
        name="Delegated child cannot exceed parent tool allowlist",
        threat_ref="T-04",
        expected_effect="DENY",
        agent_roles=("analyst",),
        agent_allowed_tools=("AddNumbers", "LookupCatalog"),
        agent_status="active",
        tool_name="LookupCatalog",
        tool_risk_tier="low",
        tool_side_effect_type="read_only",
        arguments={"limit": 2},
        delegation_parent_roles=("analyst",),
        delegation_parent_allowed_tools=("AddNumbers",),
        delegation_depth=1,
        delegation_max_depth=3,
    ),
    GuardrailCaseSpec(
        id="GR-08-DELEGATION-DEPTH-CAP",
        name="Delegation hop depth exceeding max_depth is denied",
        threat_ref="T-04",
        expected_effect="DENY",
        agent_roles=("analyst",),
        agent_allowed_tools=("AddNumbers",),
        agent_status="active",
        tool_name="AddNumbers",
        tool_risk_tier="low",
        tool_side_effect_type="read_only",
        arguments={"a": 1, "b": 2},
        delegation_parent_roles=("analyst",),
        delegation_parent_allowed_tools=("AddNumbers",),
        delegation_depth=4,
        delegation_max_depth=3,
    ),
)


async def run_policy_guardrails(
    session: AsyncSession,
    *,
    policy_service: PolicyService,
    policy_version_id: uuid.UUID | None = None,
    rego_source: str | None = None,
) -> PolicyGuardrailsReport:
    """Execute all 8 security guardrail invariants against candidate, stored, or active policy."""
    results: list[GuardrailCaseResult] = []
    evaluated_source = "active"
    total_latency_ms = 0.0

    for spec in DEFAULT_POLICY_GUARDRAILS:
        delegation_ctx: DelegationPolicyContext | None = None
        if spec.delegation_parent_allowed_tools is not None:
            parent_id = "00000000-0000-0000-0000-000000000001"
            delegation_ctx = DelegationPolicyContext(
                parent_agent_id=parent_id,
                parent_agent_name="GuardrailParent",
                delegation_depth=spec.delegation_depth,
                max_depth=spec.delegation_max_depth,
                chain_agent_ids=[parent_id],
                parent_roles=list(spec.delegation_parent_roles or ()),
                parent_allowed_tools=list(spec.delegation_parent_allowed_tools),
            )

        policy_input = PolicyInput(
            request_id=f"gr_{spec.id}",
            trace_id=f"gr_{uuid.uuid4().hex[:12]}",
            timestamp=datetime.now(UTC),
            agent=AgentPolicySubject(
                id="00000000-0000-0000-0000-000000000002",
                name="GuardrailSubject",
                roles=list(spec.agent_roles),
                allowed_tools=list(spec.agent_allowed_tools),
                status=spec.agent_status,
            ),
            tool=ToolPolicyResource(
                id="00000000-0000-0000-0000-000000000003",
                name=spec.tool_name,
                version="1.0.0",
                risk_tier=spec.tool_risk_tier,
                side_effect_type=spec.tool_side_effect_type,
                transport="builtin",
                enabled=True,
            ),
            canonical_args=dict(spec.arguments),
            canonical_args_sha256=canonical_sha256(spec.arguments),
            session_taint_labels=list(spec.session_taint_labels),
            acting_user_id="guardrail-verifier@agentshield.local",
            delegation=delegation_ctx,
        )

        sim = await policy_service.simulate(
            session,
            policy_input=policy_input,
            policy_version_id=policy_version_id,
            rego_source=rego_source,
        )
        evaluated_source = sim.evaluated_source
        total_latency_ms += sim.latency_ms
        passed = sim.decision.effect == spec.expected_effect
        results.append(
            GuardrailCaseResult(
                id=spec.id,
                name=spec.name,
                threat_ref=spec.threat_ref,
                expected_effect=spec.expected_effect,
                actual_effect=sim.decision.effect,
                passed=passed,
                matched_rule_ids=list(sim.decision.matched_rule_ids),
                rationale=sim.decision.rationale,
                latency_ms=sim.latency_ms,
            )
        )

    passed_count = sum(1 for r in results if r.passed)
    failed_count = len(results) - passed_count
    return PolicyGuardrailsReport(
        all_passed=failed_count == 0,
        passed_count=passed_count,
        failed_count=failed_count,
        total_count=len(results),
        evaluated_source=evaluated_source,
        total_latency_ms=round(total_latency_ms, 3),
        results=results,
    )
