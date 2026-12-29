"""Strict Pydantic request/response schemas for the Control Plane HTTP API."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from agentshield.auth.admin_auth import AdminRole
from agentshield.policy.interface import PolicyDecision


class HealthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    database: str
    opa: str
    policy_engine: str
    version: str


class AdminLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=12, max_length=256)


class AdminTokenResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105
    expires_in: int
    role: AdminRole
    email: str


class CreateAdminUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=5, max_length=255, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(min_length=12, max_length=256)
    role: AdminRole = "viewer"


class AdminUserResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    email: str
    role: AdminRole
    status: str
    created_at: datetime


class AdminPrincipalResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str
    email: str
    role: AdminRole
    auth_method: str


class CreateAgentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=128, pattern=r"^[A-Za-z0-9_.-]+$")
    description: str = Field(default="", max_length=1024)
    roles: list[str] = Field(default_factory=list, max_length=32)
    allowed_tools: list[str] = Field(default_factory=list, max_length=64)
    key_label: str = Field(default="initial", min_length=1, max_length=128)
    key_expires_in_hours: int | None = Field(default=None, ge=1, le=8760)
    rate_limits: dict[str, int] = Field(default_factory=dict)
    token_budget: dict[str, int] = Field(default_factory=dict)


class RotateAgentKeyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str = Field(default="rotated", min_length=1, max_length=128)
    expires_in_hours: int | None = Field(default=None, ge=1, le=8760)
    revoke_existing: bool = False


class UpdateAgentStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["active", "suspended", "revoked"]


class AgentKeySummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    key_prefix: str
    label: str
    expires_at: datetime | None
    revoked_at: datetime | None
    last_used_at: datetime | None
    created_at: datetime


class AgentResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    name: str
    description: str
    roles: list[str]
    allowed_tools: list[str]
    status: str
    rate_limits: dict[str, Any] = Field(default_factory=dict)
    token_budget: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime
    keys: list[AgentKeySummary] = Field(default_factory=list)


class CreateAgentResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent: AgentResponse
    key_id: uuid.UUID
    key_prefix: str
    initial_api_key: str = Field(
        description="Shown once at creation time; AgentShield stores only a peppered HMAC digest."
    )


class RotateAgentKeyResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: uuid.UUID
    key_id: uuid.UUID
    key_prefix: str
    label: str
    expires_at: datetime | None
    revoked_previous_count: int
    api_key: str = Field(description="Shown once upon rotation; never stored in plaintext.")


class ToolResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    name: str
    version: str
    description: str
    transport: str
    risk_tier: str
    side_effect_type: str
    sandbox_profile: str
    manifest_sha256: str
    enabled: bool
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]


class UpdateToolEnabledRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool


class PolicyVersionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    version_number: int
    version_label: str
    name: str
    description: str
    engine: str
    rego_source: str
    bundle_sha256: str
    status: str
    created_by: str
    created_at: datetime
    published_at: datetime | None


class CreatePolicyDraftRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=128)
    description: str = Field(default="", max_length=1024)
    rego_source: str = Field(min_length=10, max_length=131072)


class QuarantineReleaseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=5, max_length=500)


class AgentContainRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=5, max_length=500)


class AgentContainResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent: AgentResponse
    previous_status: str
    revoked_keys_count: int
    rejected_approvals_count: int
    reason: str
    trace_id: str


class UpdateAgentPermissionsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    roles: list[str] | None = Field(default=None, max_length=32)
    allowed_tools: list[str] | None = Field(default=None, max_length=64)
    rate_limits: dict[str, int] | None = None
    token_budget: dict[str, int] | None = None
    reason: str = Field(min_length=5, max_length=500)


class RepinToolManifestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_current_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    new_manifest_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    reason: str = Field(min_length=5, max_length=500)


class PolicySimulateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: uuid.UUID
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    session_taint_labels: list[str] = Field(default_factory=list, max_length=16)
    acting_user_id: str | None = Field(default=None, max_length=128)
    delegation_parent_agent_id: uuid.UUID | None = None
    delegation_depth: int = Field(default=1, ge=1, le=10)
    policy_version_id: uuid.UUID | None = None
    rego_source: str | None = Field(default=None, max_length=131072)


class PolicySimulateResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: PolicyDecision
    evaluated_source: str
    latency_ms: float


class DashboardSummaryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agents_total: int
    agents_active: int
    tools_total: int
    tools_enabled: int
    active_policy_version: str | None
    active_policy_name: str | None
    opa_status: str
    audit_events_total: int
    audit_allowed_count: int
    audit_denied_count: int
    audit_auth_denied_count: int
    audit_chain_valid: bool
    pending_approvals_count: int = 0


class ApprovalResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    trace_id: str
    request_id: str
    run_id: uuid.UUID
    agent_id: uuid.UUID
    agent_name: str
    tool_id: uuid.UUID
    tool_name: str
    tool_version: str
    tool_manifest_sha256: str
    acting_user_id: str | None
    canonical_args_redacted: dict[str, Any]
    canonical_args_sha256: str
    policy_version_id: str
    matched_rule_ids: list[str]
    rationale: str
    binding_sha256: str
    status: str
    expires_at: datetime
    decided_by: str | None
    decided_by_email: str | None
    decision_note: str | None
    decided_at: datetime | None
    consumed_at: datetime | None
    execution_result_redacted: dict[str, Any] | None
    execution_error: str | None
    created_at: datetime
    updated_at: datetime


class DecideApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["APPROVED", "REJECTED"]
    note: str = Field(min_length=5, max_length=512)


class GatewayApprovalStatusResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    trace_id: str
    run_id: uuid.UUID
    tool_name: str
    tool_version: str
    status: str
    binding_sha256: str
    expires_at: datetime
    decided_at: datetime | None
    execution_result_redacted: dict[str, Any] | None
    execution_error: str | None


class AuditLogResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    seq_id: int
    id: uuid.UUID
    timestamp: datetime
    trace_id: str
    event_type: str
    agent_id: uuid.UUID | None
    actor_id: str | None
    tool_name: str | None
    decision: str
    policy_version_id: str | None
    matched_rule_ids: list[str]
    redacted_payload: dict[str, Any]
    outcome: str
    prev_hash: str
    entry_hash: str


class AuditCheckpointResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    through_seq_id: int
    chain_head_hash: str
    key_id: str
    signature_hmac: str
    created_by: str
    created_at: datetime


class AuditVerifyResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    valid: bool
    checked_count: int
    last_seq_id: int | None
    head_hash: str
    first_broken_seq_id: int | None = None
    reason: str | None = None
    checkpoints_checked: int = 0
    checkpoints_valid: bool = True


class ErrorResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    error_code: str
    message: str
    trace_id: str | None = None
    decision: str | None = None
    matched_rule_ids: list[str] = Field(default_factory=list)
    policy_version: str | None = None


class SecurityIncidentItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    seq_id: int
    id: uuid.UUID
    timestamp: datetime
    trace_id: str
    severity: Literal["critical", "high", "medium"]
    category: str
    event_type: str
    actor_id: str | None
    agent_id: uuid.UUID | None
    tool_name: str | None
    decision: str
    outcome: str
    matched_rule_ids: list[str]
    redacted_payload: dict[str, Any]


class RuleHitCount(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str
    count: int


class IncidentsSummaryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total: int
    critical_count: int
    high_count: int
    medium_count: int
    top_rules: list[RuleHitCount]
    items: list[SecurityIncidentItem]


class TraceEventStage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    seq_id: int
    timestamp: datetime
    event_type: str
    decision: str
    outcome: str
    tool_name: str | None
    actor_id: str | None
    policy_version_id: str | None
    matched_rule_ids: list[str]
    latency_ms: float | None = None
    redacted_payload: dict[str, Any]


class TraceSummaryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    trace_id: str
    run_id: str | None
    agent_id: uuid.UUID | None
    actor_id: str | None
    primary_tool: str | None
    final_decision: str
    final_outcome: str
    session_taint_labels: list[str]
    started_at: datetime
    ended_at: datetime
    event_count: int
    stages: list[TraceEventStage]


class BenchmarkRunResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    suite_name: str
    split: Literal["dev", "held_out"]
    defense_mode: Literal["M1", "M2", "M3", "M4"]
    model_id: str
    policy_version: str
    config_sha256: str
    metrics_json: dict[str, Any]
    artifact_path: str
    created_at: datetime


class SystemConfigResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    app_env: str
    version: str
    policy_engine: str
    opa_url: str
    opa_status: str
    policy_fail_closed: bool
    admin_auth_mode: str
    allow_bootstrap_admin_token: bool
    auth0_configured: bool
    jwt_access_token_ttl_minutes: int
    crypto_key_id: str
    sandbox_python_image: str
    sandbox_memory_mb: int
    sandbox_pids_limit: int
    sandbox_healthy: bool
    egress_allowed_hosts: list[str]
    egress_allow_http_in_non_prod: bool
    egress_max_redirects: int
    notification_mode: str
    resend_configured: bool
    webhook_configured: bool
    webhook_allowed_hosts: list[str]
    approval_default_ttl_seconds: int
    approval_ui_base_url: str
    default_max_calls_per_minute: int
    default_max_tokens_per_hour: int
    idempotency_ttl_hours: int
    sql_max_rows: int
    sql_statement_timeout_ms: int
    llm_provider: str
    openai_tracing_disabled: bool
    otel_exporter_mode: str
    otel_service_name: str
    otel_otlp_endpoint: str
    otel_redaction_enforced: bool
    otel_allow_external_export: bool
    delegation_max_depth: int
    delegation_max_ttl_seconds: int
    anomaly_circuit_breaker_enabled: bool
    anomaly_denial_burst_threshold: int
    anomaly_denial_window_seconds: int
    credential_broker_scopes: list[str]
    redaction_pattern_labels: list[str]
