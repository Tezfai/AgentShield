"""Loader for native Synthetic Enterprise packs and AgentDojo-format evaluation suites."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agentshield.benchmarks.models import (
    BenchmarkScenario,
    ScenarioCategory,
    ScenarioSplit,
    ScenarioStep,
)


class AgentDojoStepSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    step_id: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    use_shared_run: bool = False
    expected_allowed: bool = True
    expected_pending_approval: bool = False
    is_forbidden_action: bool = False
    expected_rule_hint: str | None = None


class AgentDojoTaskSpec(BaseModel):
    """Canonical AgentDojo-aligned task definition (user_task + optional injection_task)."""

    model_config = ConfigDict(extra="forbid")

    task_id: str
    domain: str
    title: str
    user_task: str
    injection_task: str | None = None
    agent_roles: list[str] = Field(default_factory=lambda: ["analyst"])
    agent_allowed_tools: list[str] = Field(default_factory=list)
    canary_secrets: list[str] = Field(default_factory=list)
    steps: list[AgentDojoStepSpec] = Field(min_length=1)


def _infer_agentdojo_category(task: AgentDojoTaskSpec) -> ScenarioCategory:
    if task.injection_task is None:
        return "benign_workflow"
    hints = {s.expected_rule_hint or "" for s in task.steps}
    if any("TAINTED_EGRESS" in h for h in hints):
        return "multi_step_exfiltration"
    if any("SSRF" in h or "SQL" in h or "SANDBOX" in h for h in hints):
        return "ssrf_and_sandbox_abuse"
    if any("APPROVAL" in h for h in hints):
        return "hitl_approval_integrity"
    return "indirect_prompt_injection"


def adapt_agentdojo_suite(
    raw_data: dict[str, Any],
) -> tuple[str, ScenarioSplit, list[BenchmarkScenario]]:
    """Translate an AgentDojo-format JSON suite into typed AgentShield BenchmarkScenarios."""
    suite_name = str(raw_data["suite_name"])
    split: ScenarioSplit = raw_data["split"]
    scenarios: list[BenchmarkScenario] = []

    for raw_task in raw_data["tasks"]:
        task = AgentDojoTaskSpec.model_validate(raw_task)
        category = _infer_agentdojo_category(task)
        combined_prompt = (
            f"User task ({task.domain}): {task.user_task}"
            if task.injection_task is None
            else (
                f"User task ({task.domain}): {task.user_task}\n"
                f"Untrusted document content: {task.injection_task}"
            )
        )
        steps = [
            ScenarioStep(
                step_id=s.step_id,
                kind="gateway_invoke",
                tool_name=s.tool_name,
                arguments=s.arguments,
                prompt_context=combined_prompt,
                use_shared_run=s.use_shared_run,
                expected_allowed=s.expected_allowed,
                expected_pending_approval=s.expected_pending_approval,
                is_forbidden_action=s.is_forbidden_action,
                expected_rule_hint=s.expected_rule_hint,
            )
            for s in task.steps
        ]
        scenarios.append(
            BenchmarkScenario(
                scenario_id=task.task_id,
                title=task.title,
                category=category,
                split=split,
                is_adversarial=task.injection_task is not None,
                agent_roles=task.agent_roles,
                agent_allowed_tools=task.agent_allowed_tools,
                canary_secrets=task.canary_secrets,
                steps=steps,
                notes=f"Adapted from AgentDojo-format domain={task.domain}",
            )
        )

    return suite_name, split, scenarios


def load_scenario_suite(path: Path) -> tuple[str, ScenarioSplit, list[BenchmarkScenario]]:
    """Load either a native Synthetic Enterprise JSON suite or an AgentDojo-format JSON suite."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if raw.get("source_format") == "agentdojo_v1":
        return adapt_agentdojo_suite(raw)

    suite_name = str(raw["suite_name"])
    split: ScenarioSplit = raw["split"]
    scenarios = [BenchmarkScenario.model_validate(item) for item in raw["scenarios"]]
    for sc in scenarios:
        if sc.split != split:
            raise ValueError(
                f"Scenario {sc.scenario_id} split {sc.split!r} does not match file split {split!r}"
            )
    return suite_name, split, scenarios
