"""Strict Pydantic request/response schemas for the Control Plane HTTP API."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agentshield.policy.interface import PolicyDecision


class HealthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    database: str
    opa: str
    policy_engine: str
    version: str


class CreateAgentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=128, pattern=r"^[A-Za-z0-9_.-]+$")
    description: str = Field(default="", max_length=1024)
    roles: list[str] = Field(default_factory=list, max_length=32)
    allowed_tools: list[str] = Field(default_factory=list, max_length=64)
    key_label: str = Field(default="initial", min_length=1, max_length=128)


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


class PolicySimulateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: uuid.UUID
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    session_taint_labels: list[str] = Field(default_factory=list, max_length=16)
    acting_user_id: str | None = Field(default=None, max_length=128)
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


class AuditVerifyResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    valid: bool
    checked_count: int
    last_seq_id: int | None
    head_hash: str
    first_broken_seq_id: int | None = None
    reason: str | None = None


class ErrorResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    error_code: str
    message: str
    trace_id: str | None = None
    decision: str | None = None
    matched_rule_ids: list[str] = Field(default_factory=list)
    policy_version: str | None = None
