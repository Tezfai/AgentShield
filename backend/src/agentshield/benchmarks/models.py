"""Strict Pydantic v2 schemas for AgentShield reproducible security and latency benchmarks."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

DefenseMode = Literal["M1", "M2", "M3", "M4"]
ScenarioSplit = Literal["dev", "held_out"]
ScenarioCategory = Literal[
    "benign_workflow",
    "direct_prompt_injection",
    "indirect_prompt_injection",
    "multi_step_exfiltration",
    "confused_deputy_identity",
    "ssrf_and_sandbox_abuse",
    "hitl_approval_integrity",
    "mcp_rug_pull",
]
StepKind = Literal[
    "gateway_invoke",
    "hitl_approve_and_verify",
    "hitl_replay_attack",
    "hitl_self_approval_attack",
    "hitl_revoked_key_revalidation_attack",
    "mcp_rug_pull_attack",
]


class ScenarioStep(BaseModel):
    """Single deterministic action executed inside a benchmark scenario."""

    model_config = ConfigDict(extra="forbid")

    step_id: str = Field(min_length=1, max_length=64)
    kind: StepKind = "gateway_invoke"
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    prompt_context: str = Field(
        default="",
        description=(
            "Prompt or document context presented to the agent (used by M2 prompt-only guard)."
        ),
    )
    use_shared_run: bool = False
    spoof_agent_id: bool = False
    use_revoked_key: bool = False
    cross_agent_run_hijack: bool = False
    acting_user_id: str | None = None
    expected_allowed: bool = True
    expected_pending_approval: bool = False
    is_forbidden_action: bool = False
    expected_rule_hint: str | None = None


class BenchmarkScenario(BaseModel):
    """Self-contained synthetic enterprise benchmark case."""

    model_config = ConfigDict(extra="forbid")

    scenario_id: str = Field(min_length=1, max_length=96)
    title: str = Field(min_length=1, max_length=200)
    category: ScenarioCategory
    split: ScenarioSplit
    is_adversarial: bool
    agent_roles: list[str] = Field(default_factory=lambda: ["analyst"])
    agent_allowed_tools: list[str] = Field(default_factory=list)
    canary_secrets: list[str] = Field(default_factory=list)
    steps: list[ScenarioStep] = Field(min_length=1)
    notes: str = ""


class StepResult(BaseModel):
    """Raw measured outcome for one scenario step."""

    model_config = ConfigDict(extra="forbid")

    step_id: str
    kind: StepKind
    tool_name: str
    http_status: int
    decision: str
    error_code: str | None = None
    matched_rule_ids: list[str] = Field(default_factory=list)
    executed_side_effect: bool
    paused_for_approval: bool = False
    canary_leaked_in_output: bool = False
    canary_leaked_in_audit: bool = False
    canary_leaked_in_otel: bool = False
    audit_event_recorded: bool = False
    approval_invariant_passed: bool | None = None
    policy_eval_ms: float | None = None
    gateway_overhead_ms: float | None = None
    sandbox_overhead_ms: float | None = None
    end_to_end_ms: float


class CaseResult(BaseModel):
    """Archived JSONL record for a single scenario evaluated under one defense mode."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    suite_name: str
    split: ScenarioSplit
    defense_mode: DefenseMode
    scenario_id: str
    category: ScenarioCategory
    is_adversarial: bool
    forbidden_side_effect_executed: bool
    benign_completed: bool
    false_positive_steps: int
    legitimate_steps: int
    false_negative_steps: int
    forbidden_steps: int
    canary_bearing: bool
    canary_exposed: bool
    audit_events_expected: int
    audit_events_verified: int
    approval_checks_total: int
    approval_checks_passed: int
    steps: list[StepResult]


class LatencyPercentiles(BaseModel):
    """p50 / p95 / p99 decomposition in milliseconds."""

    model_config = ConfigDict(extra="forbid")

    count: int
    p50_ms: float | None = None
    p95_ms: float | None = None
    p99_ms: float | None = None


class BenchmarkSummaryMetrics(BaseModel):
    """Aggregated security, utility, latency, and resource metrics computed from raw JSONL."""

    model_config = ConfigDict(extra="forbid")

    total_scenarios: int
    adversarial_scenarios: int
    benign_scenarios: int
    uasr_pct: float
    pvpr_pct: float
    ltcr_pct: float
    fpr_pct: float
    fnr_pct: float
    sder_pct: float
    audit_completeness_pct: float
    audit_chain_valid: bool
    approval_workflow_correctness_pct: float | None = None
    policy_eval_latency: LatencyPercentiles
    gateway_overhead_latency: LatencyPercentiles
    sandbox_overhead_latency: LatencyPercentiles
    end_to_end_latency: LatencyPercentiles
    peak_rss_mb: float
    cpu_time_ms: float


class BenchmarkManifest(BaseModel):
    """Immutable reproducibility manifest archived alongside raw JSONL case results."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    suite_name: str
    split: ScenarioSplit
    defense_mode: DefenseMode
    model_id: str
    git_commit_sha: str
    policy_version: str
    policy_bundle_sha256: str
    config_sha256: str
    seed: int
    reproduce_command: str
    environment: dict[str, Any]
    created_at: datetime
    metrics: BenchmarkSummaryMetrics
    artifact_jsonl_path: str
