"""Typed, pluggable PolicyEngine protocol and tri-state PolicyDecision contract."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

PolicyEffect = Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]


class AgentPolicySubject(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    name: str
    roles: list[str]
    allowed_tools: list[str]
    status: str


class ToolPolicyResource(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    name: str
    version: str
    risk_tier: str
    side_effect_type: str
    transport: str
    enabled: bool


class DelegationPolicyContext(BaseModel):
    """Verified cryptographic multi-agent delegation lineage fed to deterministic policy."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    parent_agent_id: str
    parent_agent_name: str
    delegation_depth: int = Field(ge=1)
    max_depth: int = Field(ge=1)
    chain_agent_ids: list[str]
    parent_roles: list[str]
    parent_allowed_tools: list[str]


class PolicyInput(BaseModel):
    """Canonical structured input sent to any PolicyEngine adapter (baseline or OPA)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    trace_id: str
    timestamp: datetime
    agent: AgentPolicySubject
    tool: ToolPolicyResource
    canonical_args: dict[str, Any]
    canonical_args_sha256: str
    session_taint_labels: list[str] = Field(default_factory=list)
    acting_user_id: str | None = None
    delegation: DelegationPolicyContext | None = None


class PolicyObligations(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    timeout_ms: int = 5000
    sandbox_profile: str = "restricted"
    redact_output: bool = True


class PolicyDecision(BaseModel):
    """Deterministic tri-state authorization decision with grounded rule identifiers."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    effect: PolicyEffect = "DENY"
    policy_version: str
    matched_rule_ids: list[str] = Field(min_length=1)
    rationale: str
    obligations: PolicyObligations = Field(default_factory=PolicyObligations)


class PolicyEngine(Protocol):
    """Pluggable deterministic policy decision point protocol."""

    async def evaluate(self, policy_input: PolicyInput) -> PolicyDecision:
        """Evaluate PolicyInput and deterministically return a PolicyDecision."""
        ...
