"""Central fail-closed tool-call mediation gateway with idempotency, quotas, and taint tracking."""

from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from agentshield.approvals.service import ApprovalService
from agentshield.audit.service import AuditService
from agentshield.auth.agent_auth import AgentAuthError, verify_agent_credentials
from agentshield.auth.delegation import (
    DelegationError,
    VerifiedDelegation,
    sign_delegation_token,
    verify_live_delegation,
)
from agentshield.config.settings import Settings
from agentshield.credentials.broker import CredentialScopeError
from agentshield.db.models import Agent, ExecutionRun, IdempotencyRecord, Tool
from agentshield.gateway.canonicalizer import (
    CanonicalizationError,
    canonical_sha256,
    canonicalize_json,
)
from agentshield.gateway.circuit_breaker import (
    BREAKER_DENIAL_EVENT_TYPES,
    DenialCircuitBreaker,
)
from agentshield.gateway.rate_limiter import PostgresRateLimiter, QuotaExceededError
from agentshield.notifications.dispatcher import NotificationDispatcher
from agentshield.policy.interface import (
    AgentPolicySubject,
    PolicyDecision,
    PolicyEngine,
    PolicyInput,
    ToolPolicyResource,
)
from agentshield.redaction.redactor import RedactionPipeline
from agentshield.sandbox.docker_executor import (
    SandboxExecutionError,
    SandboxTimeoutError,
    SandboxUnavailableError,
)
from agentshield.sandbox.egress_proxy import SSRFBlockedError
from agentshield.telemetry.metrics import MetricsCollector
from agentshield.telemetry.tracing import TelemetryManager
from agentshield.tools.mcp_adapter import MCPManifestMismatchError
from agentshield.tools.registry import ToolRegistry
from agentshield.tools.sql_tool import SQLValidationError

IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


class DelegationIssueRequest(BaseModel):
    """Request submitted by an authenticated parent agent to delegate work to a child agent."""

    model_config = ConfigDict(extra="forbid")

    child_agent_id: uuid.UUID
    run_id: str | None = Field(default=None, max_length=64)
    acting_user_id: str | None = Field(default=None, max_length=128)
    scoped_tools: list[str] | None = Field(default=None, max_length=64)
    ttl_seconds: int = Field(default=120, ge=10, le=3600)


class DelegationIssueResponse(BaseModel):
    """Short-lived signed delegation token and its effective attenuated permission bounds."""

    model_config = ConfigDict(extra="forbid")

    delegation_token: str
    run_id: str
    parent_agent_id: uuid.UUID
    child_agent_id: uuid.UUID
    delegation_depth: int
    max_depth: int
    effective_roles: list[str]
    effective_allowed_tools: list[str]
    expires_at: datetime


class GatewayInvokeRequest(BaseModel):
    """Strict input payload submitted by an authenticated agent to invoke a tool."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    run_id: str | None = Field(default=None, max_length=64)
    acting_user_id: str | None = Field(default=None, max_length=128)
    estimated_tokens: int = Field(default=0, ge=0, le=1_000_000)


class GatewayInvokeResponse(BaseModel):
    """Structured response returned after deterministic policy authorization and execution."""

    model_config = ConfigDict(extra="forbid")

    trace_id: str
    request_id: str
    run_id: str
    tool_name: str
    decision: str
    status: str = "EXECUTED"
    policy_version: str
    matched_rule_ids: list[str]
    session_taint_labels: list[str]
    output: dict[str, Any]
    latency_ms: float
    idempotency_replayed: bool = False
    approval_id: uuid.UUID | None = None
    binding_sha256: str | None = None
    expires_at: datetime | None = None
    delegation_parent_agent_id: str | None = None
    delegation_depth: int | None = None


class GatewayError(Exception):
    """Structured fail-closed error returned by the mediation gateway."""

    def __init__(
        self,
        *,
        status_code: int,
        trace_id: str,
        decision: str,
        error_code: str,
        message: str,
        matched_rule_ids: list[str] | None = None,
        policy_version: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.trace_id = trace_id
        self.decision = decision
        self.error_code = error_code
        self.message = message
        self.matched_rule_ids = matched_rule_ids or []
        self.policy_version = policy_version
        self.headers = headers or {}


class GatewayService:
    """Mediates protected tool calls with fail-closed auth, quotas, idempotency, taint, and OPA."""

    def __init__(
        self,
        *,
        settings: Settings,
        tool_registry: ToolRegistry,
        policy_engine: PolicyEngine,
        audit_service: AuditService,
        redactor: RedactionPipeline,
        rate_limiter: PostgresRateLimiter | None = None,
        approval_service: ApprovalService | None = None,
        notification_dispatcher: NotificationDispatcher | None = None,
        telemetry: TelemetryManager | None = None,
        metrics: MetricsCollector | None = None,
    ) -> None:
        self._settings = settings
        self._tool_registry = tool_registry
        self._policy_engine = policy_engine
        self._audit = audit_service
        self._redactor = redactor
        self._rate_limiter = rate_limiter or PostgresRateLimiter(settings)
        self._circuit_breaker = DenialCircuitBreaker(
            settings,
            notification_dispatcher=notification_dispatcher,
            metrics=metrics,
        )
        self._approval_service = approval_service
        self._telemetry = telemetry
        self._metrics = metrics

    async def issue_delegation(
        self,
        session: AsyncSession,
        *,
        request: DelegationIssueRequest,
        authorization_header: str | None,
        claimed_agent_id: str | None = None,
        incoming_delegation_token: str | None = None,
        trace_id: str | None = None,
    ) -> DelegationIssueResponse:
        """Issue a cryptographically signed, attenuated delegation token to a child agent."""
        resolved_trace_id = trace_id or uuid.uuid4().hex
        request_id = uuid.uuid4().hex

        try:
            auth_parent = await verify_agent_credentials(
                session,
                authorization_header=authorization_header,
                claimed_agent_id=claimed_agent_id,
                settings=self._settings,
            )
        except AgentAuthError as exc:
            await self._persist_audit_or_fail_closed(
                session,
                trace_id=resolved_trace_id,
                event_type="AUTH_DENIED",
                decision="DENY",
                outcome="UNAUTHORIZED",
                matched_rule_ids=[exc.reason_code],
                payload={"request_id": request_id, "reason": exc.detail},
            )
            raise GatewayError(
                status_code=401,
                trace_id=resolved_trace_id,
                decision="DENY",
                error_code=exc.reason_code,
                message=exc.detail,
                matched_rule_ids=[exc.reason_code],
            ) from exc

        parent = auth_parent.agent
        child = await session.get(Agent, request.child_agent_id)
        if child is None or child.status != "active":
            await self._persist_audit_or_fail_closed(
                session,
                trace_id=resolved_trace_id,
                event_type="DELEGATION_DENIED",
                decision="DENY",
                outcome="DENIED",
                agent_id=parent.id,
                actor_id=f"agent:{parent.name}",
                matched_rule_ids=["RULE_DELEGATION_CHILD_UNAVAILABLE"],
                payload={
                    "request_id": request_id,
                    "child_agent_id": str(request.child_agent_id),
                },
            )
            raise GatewayError(
                status_code=404 if child is None else 403,
                trace_id=resolved_trace_id,
                decision="DENY",
                error_code="DELEGATION_CHILD_UNAVAILABLE",
                message="Target child agent does not exist or is inactive",
                matched_rule_ids=["RULE_DELEGATION_CHILD_UNAVAILABLE"],
            )

        if child.id == parent.id:
            await self._persist_audit_or_fail_closed(
                session,
                trace_id=resolved_trace_id,
                event_type="DELEGATION_DENIED",
                decision="DENY",
                outcome="DENIED",
                agent_id=parent.id,
                actor_id=f"agent:{parent.name}",
                matched_rule_ids=["RULE_DELEGATION_SELF_FORBIDDEN"],
                payload={"request_id": request_id},
            )
            raise GatewayError(
                status_code=403,
                trace_id=resolved_trace_id,
                decision="DENY",
                error_code="DELEGATION_SELF_FORBIDDEN",
                message="An agent cannot delegate permissions to itself",
                matched_rule_ids=["RULE_DELEGATION_SELF_FORBIDDEN"],
            )

        incoming: VerifiedDelegation | None = None
        if incoming_delegation_token is not None and incoming_delegation_token.strip():
            try:
                incoming = await verify_live_delegation(
                    session,
                    raw_token=incoming_delegation_token,
                    authenticated_agent=parent,
                    settings=self._settings,
                )
            except DelegationError as exc:
                await self._persist_audit_or_fail_closed(
                    session,
                    trace_id=resolved_trace_id,
                    event_type="DELEGATION_DENIED",
                    decision="DENY",
                    outcome="DENIED",
                    agent_id=parent.id,
                    actor_id=f"agent:{parent.name}",
                    matched_rule_ids=[exc.rule_id],
                    payload={"request_id": request_id, "reason": exc.detail},
                )
                raise GatewayError(
                    status_code=exc.status_code,
                    trace_id=resolved_trace_id,
                    decision="DENY",
                    error_code=exc.error_code,
                    message=exc.detail,
                    matched_rule_ids=[exc.rule_id],
                ) from exc

        if incoming is not None:
            if str(child.id) in incoming.policy_context.chain_agent_ids:
                await self._persist_audit_or_fail_closed(
                    session,
                    trace_id=resolved_trace_id,
                    event_type="DELEGATION_DENIED",
                    decision="DENY",
                    outcome="DENIED",
                    agent_id=parent.id,
                    actor_id=f"agent:{parent.name}",
                    matched_rule_ids=["RULE_DELEGATION_CYCLE_DETECTED"],
                    payload={
                        "request_id": request_id,
                        "child_agent_id": str(child.id),
                        "chain": incoming.policy_context.chain_agent_ids,
                    },
                )
                raise GatewayError(
                    status_code=403,
                    trace_id=resolved_trace_id,
                    decision="DENY",
                    error_code="DELEGATION_CYCLE_DETECTED",
                    message="Circular delegation chain rejected",
                    matched_rule_ids=["RULE_DELEGATION_CYCLE_DETECTED"],
                )
            next_depth = incoming.policy_context.delegation_depth + 1
            max_depth = min(incoming.policy_context.max_depth, self._settings.delegation_max_depth)
            if next_depth > max_depth:
                await self._persist_audit_or_fail_closed(
                    session,
                    trace_id=resolved_trace_id,
                    event_type="DELEGATION_DENIED",
                    decision="DENY",
                    outcome="DENIED",
                    agent_id=parent.id,
                    actor_id=f"agent:{parent.name}",
                    matched_rule_ids=["RULE_DELEGATION_DEPTH_EXCEEDED"],
                    payload={
                        "request_id": request_id,
                        "attempted_depth": next_depth,
                        "max_depth": max_depth,
                    },
                )
                raise GatewayError(
                    status_code=403,
                    trace_id=resolved_trace_id,
                    decision="DENY",
                    error_code="DELEGATION_DEPTH_EXCEEDED",
                    message=f"Delegation depth {next_depth} exceeds max depth {max_depth}",
                    matched_rule_ids=["RULE_DELEGATION_DEPTH_EXCEEDED"],
                )
            chain_ids = [*incoming.policy_context.chain_agent_ids, str(parent.id)]
            parent_chain_roles = set(incoming.policy_context.parent_roles) & set(parent.roles)
            parent_chain_tools = (
                set(incoming.policy_context.parent_allowed_tools) & set(parent.allowed_tools)
            )
            run = await session.get(ExecutionRun, incoming.run_id)
            if run is None:
                raise GatewayError(
                    status_code=404,
                    trace_id=resolved_trace_id,
                    decision="DENY",
                    error_code="DELEGATION_RUN_NOT_FOUND",
                    message="Delegated execution run no longer exists",
                    matched_rule_ids=["RULE_DELEGATION_RUN_NOT_FOUND"],
                )
            resolved_acting_user = incoming.claims.acting_user_id or request.acting_user_id
        else:
            next_depth = 1
            max_depth = self._settings.delegation_max_depth
            chain_ids = [str(parent.id)]
            parent_chain_roles = set(parent.roles)
            parent_chain_tools = set(parent.allowed_tools)
            run = await self._resolve_or_create_run(
                session,
                agent_id=parent.id,
                agent_name=parent.name,
                requested_run_id=request.run_id,
                acting_user_id=request.acting_user_id,
                trace_id=resolved_trace_id,
                request_id=request_id,
                tool_name="gateway.delegate",
            )
            resolved_acting_user = request.acting_user_id or run.acting_user_id

        scoped_tools_clean: list[str] | None = None
        if request.scoped_tools is not None:
            requested_set = {t.strip() for t in request.scoped_tools if t.strip()}
            disallowed = sorted(requested_set - parent_chain_tools)
            if disallowed:
                await self._persist_audit_or_fail_closed(
                    session,
                    trace_id=resolved_trace_id,
                    event_type="DELEGATION_DENIED",
                    decision="DENY",
                    outcome="DENIED",
                    agent_id=parent.id,
                    actor_id=f"agent:{parent.name}",
                    matched_rule_ids=["RULE_DELEGATION_SCOPE_EXCEEDED"],
                    payload={
                        "request_id": request_id,
                        "disallowed_tools": disallowed,
                    },
                )
                raise GatewayError(
                    status_code=403,
                    trace_id=resolved_trace_id,
                    decision="DENY",
                    error_code="DELEGATION_SCOPE_EXCEEDED",
                    message=f"Cannot delegate tools outside parent scope: {disallowed}",
                    matched_rule_ids=["RULE_DELEGATION_SCOPE_EXCEEDED"],
                )
            scoped_tools_clean = sorted(requested_set)

        effective_roles = sorted(parent_chain_roles & set(child.roles))
        effective_tools_set = parent_chain_tools & set(child.allowed_tools)
        if scoped_tools_clean is not None:
            effective_tools_set &= set(scoped_tools_clean)
        effective_tools = sorted(effective_tools_set)

        token, expires_at = sign_delegation_token(
            parent_agent=parent,
            child_agent=child,
            run_id=run.id,
            acting_user_id=resolved_acting_user,
            delegation_depth=next_depth,
            max_depth=max_depth,
            chain_agent_ids=chain_ids,
            scoped_tools=scoped_tools_clean,
            ttl_seconds=request.ttl_seconds,
            settings=self._settings,
        )

        await self._persist_audit_or_fail_closed(
            session,
            trace_id=resolved_trace_id,
            event_type="DELEGATION_ISSUED",
            decision="ALLOW",
            outcome="SUCCESS",
            agent_id=parent.id,
            actor_id=f"agent:{parent.name}",
            matched_rule_ids=["RULE_DELEGATION_ATTENUATED_ISSUED"],
            payload={
                "request_id": request_id,
                "run_id": str(run.id),
                "child_agent_id": str(child.id),
                "child_agent_name": child.name,
                "delegation_depth": next_depth,
                "effective_roles": effective_roles,
                "effective_allowed_tools": effective_tools,
                "expires_at": expires_at.isoformat(),
            },
        )
        return DelegationIssueResponse(
            delegation_token=token,
            run_id=str(run.id),
            parent_agent_id=parent.id,
            child_agent_id=child.id,
            delegation_depth=next_depth,
            max_depth=max_depth,
            effective_roles=effective_roles,
            effective_allowed_tools=effective_tools,
            expires_at=expires_at,
        )

    async def invoke(
        self,
        session: AsyncSession,
        *,
        request: GatewayInvokeRequest,
        authorization_header: str | None,
        claimed_agent_id: str | None = None,
        trace_id: str | None = None,
        idempotency_key: str | None = None,
        delegation_token: str | None = None,
    ) -> GatewayInvokeResponse:
        resolved_trace_id = trace_id or uuid.uuid4().hex
        if self._telemetry is None:
            return await self._invoke_impl(
                session,
                request=request,
                authorization_header=authorization_header,
                claimed_agent_id=claimed_agent_id,
                resolved_trace_id=resolved_trace_id,
                idempotency_key=idempotency_key,
                delegation_token=delegation_token,
            )
        with self._telemetry.start_span(
            "gateway.invoke",
            tracer_name="agentshield.gateway",
            attributes={
                "agentshield.trace_id": resolved_trace_id,
                "agentshield.tool_name": request.tool_name,
            },
        ) as span:
            try:
                response = await self._invoke_impl(
                    session,
                    request=request,
                    authorization_header=authorization_header,
                    claimed_agent_id=claimed_agent_id,
                    resolved_trace_id=resolved_trace_id,
                    idempotency_key=idempotency_key,
                    delegation_token=delegation_token,
                )
                span.set_attribute("agentshield.decision", response.decision)
                span.set_attribute("agentshield.status", response.status)
                span.set_attribute("agentshield.matched_rules", response.matched_rule_ids)
                span.set_attribute("agentshield.session_taints", response.session_taint_labels)
                if response.delegation_parent_agent_id is not None:
                    span.set_attribute(
                        "agentshield.delegation_parent_id",
                        response.delegation_parent_agent_id,
                    )
                    span.set_attribute(
                        "agentshield.delegation_depth",
                        response.delegation_depth or 1,
                    )
                return response
            except GatewayError as exc:
                span.set_attribute("agentshield.decision", exc.decision)
                span.set_attribute("agentshield.error_code", exc.error_code)
                span.set_attribute("agentshield.matched_rules", exc.matched_rule_ids)
                raise

    async def _invoke_impl(
        self,
        session: AsyncSession,
        *,
        request: GatewayInvokeRequest,
        authorization_header: str | None,
        claimed_agent_id: str | None = None,
        resolved_trace_id: str,
        idempotency_key: str | None = None,
        delegation_token: str | None = None,
    ) -> GatewayInvokeResponse:
        started = time.perf_counter()
        request_id = uuid.uuid4().hex

        # 1. Authenticate & independently verify agent identity (fail closed -> 401)
        try:
            auth_agent = await verify_agent_credentials(
                session,
                authorization_header=authorization_header,
                claimed_agent_id=claimed_agent_id,
                settings=self._settings,
            )
        except AgentAuthError as exc:
            await self._persist_audit_or_fail_closed(
                session,
                trace_id=resolved_trace_id,
                event_type="AUTH_DENIED",
                decision="DENY",
                outcome="UNAUTHORIZED",
                tool_name=request.tool_name,
                matched_rule_ids=[exc.reason_code],
                payload={
                    "request_id": request_id,
                    "claimed_agent_id": claimed_agent_id,
                    "reason": exc.detail,
                },
            )
            raise GatewayError(
                status_code=401,
                trace_id=resolved_trace_id,
                decision="DENY",
                error_code=exc.reason_code,
                message=exc.detail,
                matched_rule_ids=[exc.reason_code],
            ) from exc

        agent = auth_agent.agent

        # 1b. Verify optional multi-agent delegation token live against DB ancestor chain
        verified_delegation: VerifiedDelegation | None = None
        if delegation_token is not None and delegation_token.strip():
            try:
                verified_delegation = await verify_live_delegation(
                    session,
                    raw_token=delegation_token,
                    authenticated_agent=agent,
                    settings=self._settings,
                )
            except DelegationError as exc:
                await self._persist_audit_or_fail_closed(
                    session,
                    trace_id=resolved_trace_id,
                    event_type="DELEGATION_DENIED",
                    decision="DENY",
                    outcome="DENIED",
                    agent_id=agent.id,
                    actor_id=f"agent:{agent.name}",
                    tool_name=request.tool_name,
                    matched_rule_ids=[exc.rule_id],
                    payload={"request_id": request_id, "reason": exc.detail},
                )
                raise GatewayError(
                    status_code=exc.status_code,
                    trace_id=resolved_trace_id,
                    decision="DENY",
                    error_code=exc.error_code,
                    message=exc.detail,
                    matched_rule_ids=[exc.rule_id],
                ) from exc

        # 2. Canonicalize & check Idempotency-Key deduplication BEFORE quota/execution
        clean_idem_key: str | None = None
        if idempotency_key is not None and idempotency_key.strip():
            clean_idem_key = idempotency_key.strip()
            if not IDEMPOTENCY_KEY_RE.match(clean_idem_key):
                raise GatewayError(
                    status_code=422,
                    trace_id=resolved_trace_id,
                    decision="DENY",
                    error_code="INVALID_IDEMPOTENCY_KEY",
                    message="Idempotency-Key must be 1-128 characters of [A-Za-z0-9_.:-]",
                    matched_rule_ids=["RULE_INVALID_IDEMPOTENCY_KEY"],
                )

        # 3. Verify tool exists in DB & runtime registry and is enabled
        db_tool_res = await session.execute(select(Tool).where(Tool.name == request.tool_name))
        db_tool = db_tool_res.scalar_one_or_none()
        runtime_tool = self._tool_registry.get(request.tool_name)

        if db_tool is None or runtime_tool is None or not db_tool.enabled:
            await self._persist_audit_or_fail_closed(
                session,
                trace_id=resolved_trace_id,
                event_type="TOOL_DENIED",
                decision="DENY",
                outcome="DENIED",
                agent_id=agent.id,
                actor_id=f"agent:{agent.name}",
                tool_name=request.tool_name,
                matched_rule_ids=["RULE_UNKNOWN_OR_DISABLED_TOOL"],
                payload={
                    "request_id": request_id,
                    "key_prefix": auth_agent.key_prefix,
                    "reason": "Requested tool is unregistered or disabled",
                },
            )
            raise GatewayError(
                status_code=403,
                trace_id=resolved_trace_id,
                decision="DENY",
                error_code="TOOL_NOT_AVAILABLE",
                message=f"Tool {request.tool_name!r} is unregistered or disabled",
                matched_rule_ids=["RULE_UNKNOWN_OR_DISABLED_TOOL"],
            )

        # 4. Verify pinned manifest hash matches runtime tool definition
        if db_tool.manifest_sha256 != runtime_tool.manifest_sha256:
            await self._persist_audit_or_fail_closed(
                session,
                trace_id=resolved_trace_id,
                event_type="TOOL_MANIFEST_MISMATCH",
                decision="DENY",
                outcome="DENIED",
                agent_id=agent.id,
                actor_id=f"agent:{agent.name}",
                tool_name=db_tool.name,
                matched_rule_ids=["RULE_TOOL_MANIFEST_MISMATCH"],
                payload={
                    "request_id": request_id,
                    "expected_sha256": db_tool.manifest_sha256,
                    "runtime_sha256": runtime_tool.manifest_sha256,
                },
            )
            raise GatewayError(
                status_code=403,
                trace_id=resolved_trace_id,
                decision="DENY",
                error_code="TOOL_MANIFEST_MISMATCH",
                message="Tool manifest integrity check failed; execution blocked",
                matched_rule_ids=["RULE_TOOL_MANIFEST_MISMATCH"],
            )

        # 5. Canonicalize & validate JSON hygiene (reject control chars, excess depth/size)
        try:
            canonical_str = canonicalize_json(
                request.arguments,
                max_depth=self._settings.max_json_depth,
                max_payload_bytes=self._settings.max_payload_bytes,
            )
            canonical_args: dict[str, Any] = json.loads(canonical_str)
            args_sha256 = canonical_sha256(
                canonical_args,
                max_depth=self._settings.max_json_depth,
                max_payload_bytes=self._settings.max_payload_bytes,
            )
        except CanonicalizationError as exc:
            await self._persist_audit_or_fail_closed(
                session,
                trace_id=resolved_trace_id,
                event_type="VALIDATION_DENIED",
                decision="DENY",
                outcome="INVALID_INPUT",
                agent_id=agent.id,
                actor_id=f"agent:{agent.name}",
                tool_name=db_tool.name,
                matched_rule_ids=["RULE_INPUT_CANONICALIZATION_FAILED"],
                payload={"request_id": request_id, "error": str(exc)},
            )
            raise GatewayError(
                status_code=422,
                trace_id=resolved_trace_id,
                decision="DENY",
                error_code="CANONICALIZATION_FAILED",
                message=str(exc),
                matched_rule_ids=["RULE_INPUT_CANONICALIZATION_FAILED"],
            ) from exc

        # 6. Check Idempotency-Key deduplication / conflict (409 on mismatched args)
        request_fingerprint = canonical_sha256(
            {
                "tool_name": db_tool.name,
                "args_sha256": args_sha256,
                "run_id": request.run_id,
                "acting_user_id": request.acting_user_id,
                "delegation_jti": (
                    verified_delegation.claims.jti if verified_delegation is not None else None
                ),
            }
        )
        if clean_idem_key is not None:
            now = datetime.now(UTC)
            idem_res = await session.execute(
                select(IdempotencyRecord).where(
                    IdempotencyRecord.agent_id == agent.id,
                    IdempotencyRecord.idempotency_key == clean_idem_key,
                )
            )
            existing_idem = idem_res.scalar_one_or_none()
            if existing_idem is not None and existing_idem.expires_at > now:
                if existing_idem.request_sha256 != request_fingerprint:
                    await self._persist_audit_or_fail_closed(
                        session,
                        trace_id=resolved_trace_id,
                        event_type="IDEMPOTENCY_CONFLICT",
                        decision="DENY",
                        outcome="CONFLICT",
                        agent_id=agent.id,
                        actor_id=f"agent:{agent.name}",
                        tool_name=db_tool.name,
                        matched_rule_ids=["RULE_IDEMPOTENCY_KEY_REUSED_WITH_DIFFERENT_PAYLOAD"],
                        payload={
                            "request_id": request_id,
                            "idempotency_key": clean_idem_key,
                        },
                    )
                    raise GatewayError(
                        status_code=409,
                        trace_id=resolved_trace_id,
                        decision="DENY",
                        error_code="IDEMPOTENCY_CONFLICT",
                        message="Idempotency-Key already used with different tool or arguments",
                        matched_rule_ids=["RULE_IDEMPOTENCY_KEY_REUSED_WITH_DIFFERENT_PAYLOAD"],
                    )
                cached = GatewayInvokeResponse.model_validate(existing_idem.response_body)
                return cached.model_copy(update={"idempotency_replayed": True})

        # 7. Enforce per-agent sliding-window rate limits & hourly token quotas (429)
        try:
            await self._rate_limiter.check_and_record(
                session,
                agent=agent,
                tool_name=db_tool.name,
                token_cost=request.estimated_tokens,
            )
        except QuotaExceededError as exc:
            await self._persist_audit_or_fail_closed(
                session,
                trace_id=resolved_trace_id,
                event_type="QUOTA_EXCEEDED",
                decision="DENY",
                outcome="RATE_LIMITED",
                agent_id=agent.id,
                actor_id=f"agent:{agent.name}",
                tool_name=db_tool.name,
                matched_rule_ids=[exc.rule_id],
                payload={
                    "request_id": request_id,
                    "reason": exc.message,
                    "retry_after_seconds": exc.retry_after_seconds,
                },
            )
            raise GatewayError(
                status_code=429,
                trace_id=resolved_trace_id,
                decision="DENY",
                error_code="QUOTA_EXCEEDED",
                message=exc.message,
                matched_rule_ids=[exc.rule_id],
                headers={"Retry-After": str(exc.retry_after_seconds)},
            ) from exc

        # 8. Strict Pydantic input schema validation (extra="forbid", strict types)
        try:
            validated_input = runtime_tool.input_model.model_validate(canonical_args)
        except ValidationError as exc:
            await self._persist_audit_or_fail_closed(
                session,
                trace_id=resolved_trace_id,
                event_type="VALIDATION_DENIED",
                decision="DENY",
                outcome="INVALID_SCHEMA",
                agent_id=agent.id,
                actor_id=f"agent:{agent.name}",
                tool_name=db_tool.name,
                matched_rule_ids=["RULE_INPUT_SCHEMA_VALIDATION_FAILED"],
                payload={
                    "request_id": request_id,
                    "args_sha256": args_sha256,
                    "validation_errors": [
                        {"loc": list(err["loc"]), "type": err["type"], "msg": err["msg"]}
                        for err in exc.errors()
                    ],
                },
            )
            raise GatewayError(
                status_code=422,
                trace_id=resolved_trace_id,
                decision="DENY",
                error_code="SCHEMA_VALIDATION_FAILED",
                message="Tool arguments failed strict schema validation",
                matched_rule_ids=["RULE_INPUT_SCHEMA_VALIDATION_FAILED"],
            ) from exc

        # 9. Resolve server-side ExecutionRun (bound to delegated parent run or owning agent)
        if verified_delegation is not None:
            if (
                request.run_id is not None
                and request.run_id.strip()
                and request.run_id.strip() != str(verified_delegation.run_id)
            ):
                await self._persist_audit_or_fail_closed(
                    session,
                    trace_id=resolved_trace_id,
                    event_type="RUN_HIJACK_DENIED",
                    decision="DENY",
                    outcome="DENIED",
                    agent_id=agent.id,
                    actor_id=f"agent:{agent.name}",
                    tool_name=db_tool.name,
                    matched_rule_ids=["RULE_RUN_OWNERSHIP_MISMATCH"],
                    payload={
                        "request_id": request_id,
                        "attempted_run_id": request.run_id.strip(),
                        "delegated_run_id": str(verified_delegation.run_id),
                    },
                )
                raise GatewayError(
                    status_code=403,
                    trace_id=resolved_trace_id,
                    decision="DENY",
                    error_code="RUN_OWNERSHIP_MISMATCH",
                    message="Requested run_id does not match verified delegation run",
                    matched_rule_ids=["RULE_RUN_OWNERSHIP_MISMATCH"],
                )
            delegated_run = await session.get(ExecutionRun, verified_delegation.run_id)
            if delegated_run is None:
                raise GatewayError(
                    status_code=404,
                    trace_id=resolved_trace_id,
                    decision="DENY",
                    error_code="DELEGATION_RUN_NOT_FOUND",
                    message="Delegated execution run no longer exists",
                    matched_rule_ids=["RULE_DELEGATION_RUN_NOT_FOUND"],
                )
            run = delegated_run
        else:
            run = await self._resolve_or_create_run(
                session,
                agent_id=agent.id,
                agent_name=agent.name,
                requested_run_id=request.run_id,
                acting_user_id=request.acting_user_id,
                trace_id=resolved_trace_id,
                request_id=request_id,
                tool_name=db_tool.name,
            )

        delegation_policy_ctx = (
            verified_delegation.policy_context if verified_delegation is not None else None
        )
        effective_acting_user = (
            verified_delegation.claims.acting_user_id
            if verified_delegation is not None and verified_delegation.claims.acting_user_id
            else (request.acting_user_id or run.acting_user_id)
        )

        # 10. Deterministic policy evaluation with server-side taint & delegation context
        policy_input = PolicyInput(
            request_id=request_id,
            trace_id=resolved_trace_id,
            timestamp=datetime.now(UTC),
            agent=AgentPolicySubject(
                id=str(agent.id),
                name=agent.name,
                roles=list(agent.roles),
                allowed_tools=list(agent.allowed_tools),
                status=agent.status,
            ),
            tool=ToolPolicyResource(
                id=str(db_tool.id),
                name=db_tool.name,
                version=db_tool.version,
                risk_tier=db_tool.risk_tier,
                side_effect_type=db_tool.side_effect_type,
                transport=db_tool.transport,
                enabled=db_tool.enabled,
            ),
            canonical_args=validated_input.model_dump(mode="json"),
            canonical_args_sha256=args_sha256,
            session_taint_labels=list(run.taint_labels),
            acting_user_id=effective_acting_user,
            delegation=delegation_policy_ctx,
        )

        decision = await self._evaluate_policy_fail_closed(policy_input)
        if decision.effect == "REQUIRE_APPROVAL" and self._approval_service is not None:
            approval = await self._approval_service.create_pending_approval(
                session,
                trace_id=resolved_trace_id,
                request_id=request_id,
                run=run,
                agent=agent,
                db_tool=db_tool,
                canonical_args=validated_input.model_dump(mode="json"),
                canonical_args_sha256=args_sha256,
                decision=decision,
                acting_user_id=effective_acting_user,
            )
            latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
            pending_resp = GatewayInvokeResponse(
                trace_id=resolved_trace_id,
                request_id=request_id,
                run_id=str(run.id),
                tool_name=db_tool.name,
                decision="REQUIRE_APPROVAL",
                status="PENDING",
                policy_version=decision.policy_version,
                matched_rule_ids=decision.matched_rule_ids,
                session_taint_labels=list(run.taint_labels),
                output={},
                latency_ms=latency_ms,
                idempotency_replayed=False,
                approval_id=approval.id,
                binding_sha256=approval.binding_sha256,
                expires_at=approval.expires_at,
                delegation_parent_agent_id=(
                    delegation_policy_ctx.parent_agent_id
                    if delegation_policy_ctx is not None
                    else None
                ),
                delegation_depth=(
                    delegation_policy_ctx.delegation_depth
                    if delegation_policy_ctx is not None
                    else None
                ),
            )
            if clean_idem_key is not None:
                session.add(
                    IdempotencyRecord(
                        agent_id=agent.id,
                        idempotency_key=clean_idem_key,
                        request_sha256=request_fingerprint,
                        response_status=202,
                        response_body=pending_resp.model_dump(mode="json"),
                        expires_at=datetime.now(UTC)
                        + timedelta(hours=self._settings.idempotency_ttl_hours),
                    )
                )
                await session.commit()
            if self._metrics is not None:
                self._metrics.record_gateway_outcome(
                    outcome="REQUIRE_APPROVAL",
                    tool_name=db_tool.name,
                    duration_ms=latency_ms,
                )
            return pending_resp

        if decision.effect != "ALLOW":
            deny_payload: dict[str, Any] = {
                "request_id": request_id,
                "run_id": str(run.id),
                "key_prefix": auth_agent.key_prefix,
                "args_sha256": args_sha256,
                "session_taint_labels": list(run.taint_labels),
                "arguments": validated_input.model_dump(mode="json"),
                "rationale": decision.rationale,
            }
            if delegation_policy_ctx is not None:
                deny_payload["delegation_parent_agent_id"] = delegation_policy_ctx.parent_agent_id
                deny_payload["delegation_depth"] = delegation_policy_ctx.delegation_depth
            await self._persist_audit_or_fail_closed(
                session,
                trace_id=resolved_trace_id,
                event_type="POLICY_DENIED",
                decision=decision.effect,
                outcome="DENIED",
                agent_id=agent.id,
                actor_id=f"agent:{agent.name}",
                tool_name=db_tool.name,
                policy_version_id=decision.policy_version,
                matched_rule_ids=decision.matched_rule_ids,
                payload=deny_payload,
            )
            raise GatewayError(
                status_code=403,
                trace_id=resolved_trace_id,
                decision=decision.effect,
                error_code="POLICY_DENIED",
                message=decision.rationale,
                matched_rule_ids=decision.matched_rule_ids,
                policy_version=decision.policy_version,
            )

        # 11. Execute tool within strict timeout & validate output schema
        timeout_seconds = (
            min(decision.obligations.timeout_ms, self._settings.tool_default_timeout_ms) / 1000.0
        )

        try:
            if self._telemetry is not None:
                with self._telemetry.start_span(
                    "gateway.tool.execute",
                    tracer_name="agentshield.gateway",
                    attributes={
                        "agentshield.trace_id": resolved_trace_id,
                        "tool.name": db_tool.name,
                        "tool.transport": db_tool.transport,
                        "tool.risk_tier": db_tool.risk_tier,
                        "tool.sandbox_profile": db_tool.sandbox_profile,
                    },
                ):
                    raw_output_model = await asyncio.wait_for(
                        runtime_tool.execute(validated_input),
                        timeout=timeout_seconds,
                    )
            else:
                raw_output_model = await asyncio.wait_for(
                    runtime_tool.execute(validated_input),
                    timeout=timeout_seconds,
                )
            validated_output = runtime_tool.output_model.model_validate(
                raw_output_model.model_dump(mode="json")
            )
        except (TimeoutError, SandboxTimeoutError) as exc:
            await self._persist_audit_or_fail_closed(
                session,
                trace_id=resolved_trace_id,
                event_type="TOOL_TIMEOUT",
                decision="ALLOW",
                outcome="TIMEOUT",
                agent_id=agent.id,
                actor_id=f"agent:{agent.name}",
                tool_name=db_tool.name,
                policy_version_id=decision.policy_version,
                matched_rule_ids=[*decision.matched_rule_ids, "RULE_SANDBOX_TIMEOUT_KILLED"],
                payload={
                    "request_id": request_id,
                    "run_id": str(run.id),
                    "args_sha256": args_sha256,
                    "timeout_seconds": timeout_seconds,
                },
            )
            raise GatewayError(
                status_code=504,
                trace_id=resolved_trace_id,
                decision="DENY",
                error_code="TOOL_EXECUTION_TIMEOUT",
                message="Tool execution timed out and was terminated",
                matched_rule_ids=[*decision.matched_rule_ids, "RULE_SANDBOX_TIMEOUT_KILLED"],
                policy_version=decision.policy_version,
            ) from exc
        except SSRFBlockedError as exc:
            await self._persist_audit_or_fail_closed(
                session,
                trace_id=resolved_trace_id,
                event_type="SSRF_BLOCKED",
                decision="DENY",
                outcome="DENIED",
                agent_id=agent.id,
                actor_id=f"agent:{agent.name}",
                tool_name=db_tool.name,
                policy_version_id=decision.policy_version,
                matched_rule_ids=[exc.reason_code],
                payload={
                    "request_id": request_id,
                    "run_id": str(run.id),
                    "args_sha256": args_sha256,
                    "reason": exc.message,
                },
            )
            raise GatewayError(
                status_code=403,
                trace_id=resolved_trace_id,
                decision="DENY",
                error_code="SSRF_BLOCKED",
                message=exc.message,
                matched_rule_ids=[exc.reason_code],
                policy_version=decision.policy_version,
            ) from exc
        except SQLValidationError as exc:
            await self._persist_audit_or_fail_closed(
                session,
                trace_id=resolved_trace_id,
                event_type="SQL_VALIDATION_DENIED",
                decision="DENY",
                outcome="DENIED",
                agent_id=agent.id,
                actor_id=f"agent:{agent.name}",
                tool_name=db_tool.name,
                policy_version_id=decision.policy_version,
                matched_rule_ids=[exc.reason_code],
                payload={
                    "request_id": request_id,
                    "run_id": str(run.id),
                    "args_sha256": args_sha256,
                    "reason": exc.message,
                },
            )
            raise GatewayError(
                status_code=422,
                trace_id=resolved_trace_id,
                decision="DENY",
                error_code="SQL_VALIDATION_DENIED",
                message=exc.message,
                matched_rule_ids=[exc.reason_code],
                policy_version=decision.policy_version,
            ) from exc
        except MCPManifestMismatchError as exc:
            await self._persist_audit_or_fail_closed(
                session,
                trace_id=resolved_trace_id,
                event_type="MCP_MANIFEST_MISMATCH",
                decision="DENY",
                outcome="DENIED",
                agent_id=agent.id,
                actor_id=f"agent:{agent.name}",
                tool_name=db_tool.name,
                policy_version_id=decision.policy_version,
                matched_rule_ids=["RULE_MCP_MANIFEST_MUTATION_DETECTED"],
                payload={
                    "request_id": request_id,
                    "run_id": str(run.id),
                    "server_name": exc.server_name,
                    "expected_sha256": exc.expected_sha256,
                    "actual_sha256": exc.actual_sha256,
                    "reason": exc.reason,
                },
            )
            raise GatewayError(
                status_code=403,
                trace_id=resolved_trace_id,
                decision="DENY",
                error_code="MCP_MANIFEST_MISMATCH",
                message=exc.reason,
                matched_rule_ids=["RULE_MCP_MANIFEST_MUTATION_DETECTED"],
                policy_version=decision.policy_version,
            ) from exc
        except CredentialScopeError as exc:
            await self._persist_audit_or_fail_closed(
                session,
                trace_id=resolved_trace_id,
                event_type="CREDENTIAL_SCOPE_DENIED",
                decision="DENY",
                outcome="DENIED",
                agent_id=agent.id,
                actor_id=f"agent:{agent.name}",
                tool_name=db_tool.name,
                policy_version_id=decision.policy_version,
                matched_rule_ids=["RULE_CREDENTIAL_SCOPE_DENIED"],
                payload={
                    "request_id": request_id,
                    "run_id": str(run.id),
                    "reason": str(exc),
                },
            )
            raise GatewayError(
                status_code=403,
                trace_id=resolved_trace_id,
                decision="DENY",
                error_code="CREDENTIAL_SCOPE_DENIED",
                message="Tool credential scope request denied fail-closed",
                matched_rule_ids=["RULE_CREDENTIAL_SCOPE_DENIED"],
                policy_version=decision.policy_version,
            ) from exc
        except SandboxUnavailableError as exc:
            await self._persist_audit_or_fail_closed(
                session,
                trace_id=resolved_trace_id,
                event_type="SANDBOX_UNAVAILABLE",
                decision="DENY",
                outcome="EXECUTION_ERROR",
                agent_id=agent.id,
                actor_id=f"agent:{agent.name}",
                tool_name=db_tool.name,
                policy_version_id=decision.policy_version,
                matched_rule_ids=["SYSTEM_SANDBOX_FAIL_CLOSED"],
                payload={
                    "request_id": request_id,
                    "run_id": str(run.id),
                    "error": str(exc),
                },
            )
            raise GatewayError(
                status_code=503,
                trace_id=resolved_trace_id,
                decision="DENY",
                error_code="SANDBOX_UNAVAILABLE",
                message="Isolated sandbox runtime unavailable; request failed closed",
                matched_rule_ids=["SYSTEM_SANDBOX_FAIL_CLOSED"],
                policy_version=decision.policy_version,
            ) from exc
        except (SandboxExecutionError, Exception) as exc:
            await self._persist_audit_or_fail_closed(
                session,
                trace_id=resolved_trace_id,
                event_type="TOOL_ERROR",
                decision="ALLOW",
                outcome="EXECUTION_ERROR",
                agent_id=agent.id,
                actor_id=f"agent:{agent.name}",
                tool_name=db_tool.name,
                policy_version_id=decision.policy_version,
                matched_rule_ids=decision.matched_rule_ids,
                payload={
                    "request_id": request_id,
                    "run_id": str(run.id),
                    "args_sha256": args_sha256,
                    "error_type": type(exc).__name__,
                    "error_summary": str(exc)[:256],
                },
            )
            raise GatewayError(
                status_code=502,
                trace_id=resolved_trace_id,
                decision="DENY",
                error_code="TOOL_EXECUTION_FAILED",
                message="Tool execution failed safely; details recorded in audit log",
                matched_rule_ids=decision.matched_rule_ids,
                policy_version=decision.policy_version,
            ) from exc

        output_dict = validated_output.model_dump(mode="json")
        if decision.obligations.redact_output:
            redacted_out = self._redactor.redact_value(output_dict)
            output_dict = (
                redacted_out if isinstance(redacted_out, dict) else {"value": redacted_out}
            )

        # 12. Deterministic server-side session taint propagation based on tool output sensitivity
        updated_taints = list(run.taint_labels)
        if runtime_tool.output_sensitivity != "public":
            if runtime_tool.output_sensitivity not in updated_taints:
                updated_taints.append(runtime_tool.output_sensitivity)
                run.taint_labels = updated_taints
                await session.flush()

        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)

        response_obj = GatewayInvokeResponse(
            trace_id=resolved_trace_id,
            request_id=request_id,
            run_id=str(run.id),
            tool_name=db_tool.name,
            decision=decision.effect,
            policy_version=decision.policy_version,
            matched_rule_ids=decision.matched_rule_ids,
            session_taint_labels=updated_taints,
            output=output_dict,
            latency_ms=latency_ms,
            idempotency_replayed=False,
            delegation_parent_agent_id=(
                delegation_policy_ctx.parent_agent_id
                if delegation_policy_ctx is not None
                else None
            ),
            delegation_depth=(
                delegation_policy_ctx.delegation_depth
                if delegation_policy_ctx is not None
                else None
            ),
        )

        # 13. Persist IdempotencyRecord (if requested) + redacted hash-chained audit record
        if clean_idem_key is not None:
            session.add(
                IdempotencyRecord(
                    agent_id=agent.id,
                    idempotency_key=clean_idem_key,
                    request_sha256=request_fingerprint,
                    response_status=200,
                    response_body=response_obj.model_dump(mode="json"),
                    expires_at=datetime.now(UTC)
                    + timedelta(hours=self._settings.idempotency_ttl_hours),
                )
            )

        allow_payload: dict[str, Any] = {
            "request_id": request_id,
            "run_id": str(run.id),
            "key_prefix": auth_agent.key_prefix,
            "args_sha256": args_sha256,
            "session_taint_labels": updated_taints,
            "arguments": validated_input.model_dump(mode="json"),
            "output": output_dict,
            "latency_ms": latency_ms,
        }
        if delegation_policy_ctx is not None:
            allow_payload["delegation_parent_agent_id"] = delegation_policy_ctx.parent_agent_id
            allow_payload["delegation_depth"] = delegation_policy_ctx.delegation_depth

        await self._persist_audit_or_fail_closed(
            session,
            trace_id=resolved_trace_id,
            event_type="TOOL_ALLOWED",
            decision=decision.effect,
            outcome="SUCCESS",
            agent_id=agent.id,
            actor_id=f"agent:{agent.name}",
            tool_name=db_tool.name,
            policy_version_id=decision.policy_version,
            matched_rule_ids=decision.matched_rule_ids,
            payload=allow_payload,
        )

        if self._metrics is not None:
            self._metrics.record_gateway_outcome(
                outcome="ALLOW",
                tool_name=db_tool.name,
                duration_ms=latency_ms,
            )

        return response_obj

    async def _resolve_or_create_run(
        self,
        session: AsyncSession,
        *,
        agent_id: uuid.UUID,
        agent_name: str,
        requested_run_id: str | None,
        acting_user_id: str | None,
        trace_id: str,
        request_id: str,
        tool_name: str,
    ) -> ExecutionRun:
        if requested_run_id is not None and requested_run_id.strip():
            try:
                parsed_run_uuid = uuid.UUID(requested_run_id.strip())
            except ValueError as exc:
                raise GatewayError(
                    status_code=422,
                    trace_id=trace_id,
                    decision="DENY",
                    error_code="INVALID_RUN_ID",
                    message="run_id must be a valid UUID string",
                    matched_rule_ids=["RULE_INVALID_RUN_ID"],
                ) from exc

            res = await session.execute(
                select(ExecutionRun).where(ExecutionRun.id == parsed_run_uuid)
            )
            existing = res.scalar_one_or_none()
            if existing is not None:
                if existing.agent_id != agent_id:
                    await self._persist_audit_or_fail_closed(
                        session,
                        trace_id=trace_id,
                        event_type="RUN_HIJACK_DENIED",
                        decision="DENY",
                        outcome="DENIED",
                        agent_id=agent_id,
                        actor_id=f"agent:{agent_name}",
                        tool_name=tool_name,
                        matched_rule_ids=["RULE_RUN_OWNERSHIP_MISMATCH"],
                        payload={
                            "request_id": request_id,
                            "attempted_run_id": str(parsed_run_uuid),
                        },
                    )
                    raise GatewayError(
                        status_code=403,
                        trace_id=trace_id,
                        decision="DENY",
                        error_code="RUN_OWNERSHIP_MISMATCH",
                        message="Execution run does not belong to authenticated agent",
                        matched_rule_ids=["RULE_RUN_OWNERSHIP_MISMATCH"],
                    )
                return existing

            new_run = ExecutionRun(
                id=parsed_run_uuid,
                agent_id=agent_id,
                acting_user_id=acting_user_id,
                taint_labels=[],
                status="running",
            )
            session.add(new_run)
            await session.flush()
            return new_run

        ephemeral_run = ExecutionRun(
            agent_id=agent_id,
            acting_user_id=acting_user_id,
            taint_labels=[],
            status="running",
        )
        session.add(ephemeral_run)
        await session.flush()
        return ephemeral_run

    async def _evaluate_policy_fail_closed(self, policy_input: PolicyInput) -> PolicyDecision:
        started = time.perf_counter()
        if self._telemetry is None:
            decision = await self._evaluate_policy_fail_closed_impl(policy_input)
        else:
            with self._telemetry.start_span(
                "policy.opa.evaluate",
                tracer_name="agentshield.policy",
                attributes={
                    "agentshield.trace_id": policy_input.trace_id,
                    "policy.engine": self._settings.policy_engine,
                    "policy.tool_name": policy_input.tool.name,
                    "policy.taint_labels": policy_input.session_taint_labels,
                },
            ) as span:
                decision = await self._evaluate_policy_fail_closed_impl(policy_input)
                span.set_attribute("policy.effect", decision.effect)
                span.set_attribute("policy.version", decision.policy_version)
                span.set_attribute("policy.matched_rules", decision.matched_rule_ids)
        duration_ms = round((time.perf_counter() - started) * 1000.0, 3)
        if self._metrics is not None:
            self._metrics.record_policy_evaluation(
                effect=decision.effect,
                engine=self._settings.policy_engine,
                duration_ms=duration_ms,
                failed_closed="SYSTEM_FAIL_CLOSED" in decision.matched_rule_ids,
            )
        return decision

    async def _evaluate_policy_fail_closed_impl(self, policy_input: PolicyInput) -> PolicyDecision:
        try:
            decision = await self._policy_engine.evaluate(policy_input)
            return PolicyDecision.model_validate(decision.model_dump())
        except Exception as exc:
            return PolicyDecision(
                effect="DENY",
                policy_version="system-fail-closed",
                matched_rule_ids=["SYSTEM_FAIL_CLOSED"],
                rationale=f"Policy evaluation failed closed ({type(exc).__name__})",
            )

    async def _persist_audit_or_fail_closed(
        self,
        session: AsyncSession,
        *,
        trace_id: str,
        event_type: str,
        decision: str,
        outcome: str,
        agent_id: uuid.UUID | None = None,
        actor_id: str | None = None,
        tool_name: str | None = None,
        policy_version_id: str | None = None,
        matched_rule_ids: list[str] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> None:
        try:
            await self._audit.append_event(
                session,
                trace_id=trace_id,
                event_type=event_type,
                decision=decision,
                outcome=outcome,
                agent_id=agent_id,
                actor_id=actor_id,
                tool_name=tool_name,
                policy_version_id=policy_version_id,
                matched_rule_ids=matched_rule_ids,
                payload=payload,
            )
            await session.commit()
        except Exception as exc:
            await session.rollback()
            if self._metrics is not None:
                self._metrics.record_fail_closed("audit_persistence_failed")
            raise GatewayError(
                status_code=503,
                trace_id=trace_id,
                decision="DENY",
                error_code="AUDIT_PERSISTENCE_FAILED",
                message="Audit persistence failed; request aborted fail-closed",
                matched_rule_ids=["SYSTEM_AUDIT_FAIL_CLOSED"],
            ) from exc

        if self._metrics is not None and event_type != "TOOL_ALLOWED":
            self._metrics.record_gateway_outcome(
                outcome=event_type,
                tool_name=tool_name or "unknown",
                duration_ms=0.0,
            )

        if agent_id is not None and event_type in BREAKER_DENIAL_EVENT_TYPES:
            agent_row = await session.get(Agent, agent_id)
            if agent_row is not None:
                await self._circuit_breaker.evaluate_and_maybe_trip(
                    session,
                    agent=agent_row,
                    trigger_event_type=event_type,
                    trace_id=trace_id,
                    audit_service=self._audit,
                )
