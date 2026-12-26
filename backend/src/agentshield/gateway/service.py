"""Central fail-closed tool-call mediation gateway."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from agentshield.audit.service import AuditService
from agentshield.auth.agent_auth import AgentAuthError, verify_agent_credentials
from agentshield.config.settings import Settings
from agentshield.db.models import Tool
from agentshield.gateway.canonicalizer import (
    CanonicalizationError,
    canonical_sha256,
    canonicalize_json,
)
from agentshield.policy.interface import (
    AgentPolicySubject,
    PolicyDecision,
    PolicyEngine,
    PolicyInput,
    ToolPolicyResource,
)
from agentshield.redaction.redactor import RedactionPipeline
from agentshield.tools.registry import ToolRegistry


class GatewayInvokeRequest(BaseModel):
    """Strict input payload submitted by an authenticated agent to invoke a tool."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    run_id: str | None = Field(default=None, max_length=64)
    acting_user_id: str | None = Field(default=None, max_length=128)


class GatewayInvokeResponse(BaseModel):
    """Structured response returned after deterministic policy authorization and execution."""

    model_config = ConfigDict(extra="forbid")

    trace_id: str
    request_id: str
    tool_name: str
    decision: str
    policy_version: str
    matched_rule_ids: list[str]
    output: dict[str, Any]
    latency_ms: float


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
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.trace_id = trace_id
        self.decision = decision
        self.error_code = error_code
        self.message = message
        self.matched_rule_ids = matched_rule_ids or []
        self.policy_version = policy_version


class GatewayService:
    """Mediates every protected tool call with fail-closed auth, validation, policy, and audit."""

    def __init__(
        self,
        *,
        settings: Settings,
        tool_registry: ToolRegistry,
        policy_engine: PolicyEngine,
        audit_service: AuditService,
        redactor: RedactionPipeline,
    ) -> None:
        self._settings = settings
        self._tool_registry = tool_registry
        self._policy_engine = policy_engine
        self._audit = audit_service
        self._redactor = redactor

    async def invoke(
        self,
        session: AsyncSession,
        *,
        request: GatewayInvokeRequest,
        authorization_header: str | None,
        claimed_agent_id: str | None = None,
        trace_id: str | None = None,
    ) -> GatewayInvokeResponse:
        started = time.perf_counter()
        resolved_trace_id = trace_id or uuid.uuid4().hex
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

        # 2. Verify tool exists in DB & runtime registry and is enabled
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

        # 3. Verify pinned manifest hash matches runtime tool definition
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

        # 4. Canonicalize and validate JSON hygiene (reject control chars, excess depth/size)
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
                payload={
                    "request_id": request_id,
                    "error": str(exc),
                },
            )
            raise GatewayError(
                status_code=422,
                trace_id=resolved_trace_id,
                decision="DENY",
                error_code="CANONICALIZATION_FAILED",
                message=str(exc),
                matched_rule_ids=["RULE_INPUT_CANONICALIZATION_FAILED"],
            ) from exc

        # 5. Strict Pydantic input schema validation (extra="forbid", strict types)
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

        # 6. Deterministic policy evaluation (strictly fail-closed on any engine error)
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
            acting_user_id=request.acting_user_id,
        )

        decision = await self._evaluate_policy_fail_closed(policy_input)
        if decision.effect != "ALLOW":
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
                payload={
                    "request_id": request_id,
                    "key_prefix": auth_agent.key_prefix,
                    "args_sha256": args_sha256,
                    "arguments": validated_input.model_dump(mode="json"),
                    "rationale": decision.rationale,
                },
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

        # 7. Execute tool within strict timeout & validate output schema
        timeout_seconds = min(
            decision.obligations.timeout_ms,
            self._settings.tool_default_timeout_ms,
        ) / 1000.0

        try:
            raw_output_model = await asyncio.wait_for(
                runtime_tool.execute(validated_input),
                timeout=timeout_seconds,
            )
            validated_output = runtime_tool.output_model.model_validate(
                raw_output_model.model_dump(mode="json")
            )
        except TimeoutError as exc:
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
                matched_rule_ids=decision.matched_rule_ids,
                payload={
                    "request_id": request_id,
                    "args_sha256": args_sha256,
                    "timeout_seconds": timeout_seconds,
                },
            )
            raise GatewayError(
                status_code=504,
                trace_id=resolved_trace_id,
                decision="DENY",
                error_code="TOOL_EXECUTION_TIMEOUT",
                message="Tool execution timed out",
                matched_rule_ids=decision.matched_rule_ids,
                policy_version=decision.policy_version,
            ) from exc
        except Exception as exc:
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
                    "args_sha256": args_sha256,
                    "error_type": type(exc).__name__,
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

        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)

        # 8. Persist redacted, hash-chained audit record (fail closed if audit write fails)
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
            payload={
                "request_id": request_id,
                "key_prefix": auth_agent.key_prefix,
                "args_sha256": args_sha256,
                "arguments": validated_input.model_dump(mode="json"),
                "output": output_dict,
                "latency_ms": latency_ms,
            },
        )

        return GatewayInvokeResponse(
            trace_id=resolved_trace_id,
            request_id=request_id,
            tool_name=db_tool.name,
            decision=decision.effect,
            policy_version=decision.policy_version,
            matched_rule_ids=decision.matched_rule_ids,
            output=output_dict,
            latency_ms=latency_ms,
        )

    async def _evaluate_policy_fail_closed(self, policy_input: PolicyInput) -> PolicyDecision:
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
            raise GatewayError(
                status_code=503,
                trace_id=trace_id,
                decision="DENY",
                error_code="AUDIT_PERSISTENCE_FAILED",
                message="Audit persistence failed; request aborted fail-closed",
                matched_rule_ids=["SYSTEM_AUDIT_FAIL_CLOSED"],
            ) from exc
