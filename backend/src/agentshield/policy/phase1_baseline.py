"""Phase 1 deterministic default-deny baseline evaluator (replaced/extended by OPA in Phase 2)."""

from __future__ import annotations

from agentshield.policy.interface import (
    PolicyDecision,
    PolicyInput,
    PolicyObligations,
)


class Phase1BaselinePolicyEngine:
    """Default-deny Phase 1 policy engine enforcing explicit per-agent tool allowlists.

    Satisfies ADR-007 by preventing open unmediated execution before OPA/Rego is wired in Phase 2.
    """

    POLICY_VERSION = "phase1-baseline-default-deny-v1"

    async def evaluate(self, policy_input: PolicyInput) -> PolicyDecision:
        if policy_input.agent.status != "active":
            return PolicyDecision(
                effect="DENY",
                policy_version=self.POLICY_VERSION,
                matched_rule_ids=["PHASE1_AGENT_INACTIVE"],
                rationale=f"Agent {policy_input.agent.name!r} is not active",
            )

        if not policy_input.tool.enabled:
            return PolicyDecision(
                effect="DENY",
                policy_version=self.POLICY_VERSION,
                matched_rule_ids=["PHASE1_TOOL_DISABLED"],
                rationale=f"Tool {policy_input.tool.name!r} is disabled",
            )

        # Destructive or critical tools are never auto-allowed in Phase 1 (HITL lands in Phase 5)
        if policy_input.tool.risk_tier == "critical" or (
            policy_input.tool.side_effect_type == "destructive"
        ):
            return PolicyDecision(
                effect="DENY",
                policy_version=self.POLICY_VERSION,
                matched_rule_ids=["PHASE1_CRITICAL_OR_DESTRUCTIVE_DENIED"],
                rationale=(
                    f"Tool {policy_input.tool.name!r} is marked {policy_input.tool.risk_tier}/"
                    f"{policy_input.tool.side_effect_type} and is blocked under Phase 1 baseline"
                ),
            )

        if policy_input.tool.name not in policy_input.agent.allowed_tools:
            return PolicyDecision(
                effect="DENY",
                policy_version=self.POLICY_VERSION,
                matched_rule_ids=["DEFAULT_DENY_TOOL_NOT_ALLOWLISTED"],
                rationale=(
                    f"Agent {policy_input.agent.name!r} is not explicitly permitted to call "
                    f"tool {policy_input.tool.name!r}"
                ),
            )

        return PolicyDecision(
            effect="ALLOW",
            policy_version=self.POLICY_VERSION,
            matched_rule_ids=["PHASE1_EXPLICIT_AGENT_TOOL_ALLOWLIST"],
            rationale=(
                f"Agent {policy_input.agent.name!r} is explicitly allowed to invoke "
                f"low-risk tool {policy_input.tool.name!r}"
            ),
            obligations=PolicyObligations(timeout_ms=5000, sandbox_profile="restricted"),
        )
