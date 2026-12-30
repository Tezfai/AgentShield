"""Server-side cryptographically bound HITL approval state machine (T-07 defense).

Security guarantees:
- No client-side confirmation tokens; all state transitions live in PostgreSQL.
- Every approval binds cryptographically (`binding_sha256`) over:
  (agent_id, tool_id, tool_name, tool_version, tool_manifest_sha256,
   canonical_args_sha256, policy_version_id, run_context_sha256).
- Strict TTL expiry (`410 APPROVAL_EXPIRED`) and separation of duties (`403` on self-approval).
- Atomic PostgreSQL conditional updates prevent race-condition double execution (`409`).
- Mandatory pre-execution revalidation re-verifies binding hash, agent active status,
  presence of at least one active non-revoked agent key, tool enabled & manifest integrity,
  and live OPA policy decision + policy version before executing once.
"""

from __future__ import annotations

import asyncio
import hmac
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from agentshield.audit.service import AuditService
from agentshield.auth.admin_auth import AdminPrincipal
from agentshield.config.settings import Settings
from agentshield.db.models import Agent, Approval, ExecutionRun, Tool
from agentshield.gateway.canonicalizer import canonical_sha256
from agentshield.notifications.dispatcher import (
    ApprovalNotificationEvent,
    NotificationDispatcher,
)
from agentshield.policy.interface import (
    AgentPolicySubject,
    PolicyDecision,
    PolicyEngine,
    PolicyInput,
    ToolPolicyResource,
)
from agentshield.redaction.redactor import RedactionPipeline
from agentshield.telemetry.metrics import MetricsCollector
from agentshield.telemetry.tracing import TelemetryManager
from agentshield.tools.registry import ToolRegistry

ApprovalDecisionAction = Literal["APPROVED", "REJECTED"]


class ApprovalError(Exception):
    """Base error for HITL approval workflow violations."""

    def __init__(
        self,
        *,
        status_code: int,
        error_code: str,
        message: str,
        matched_rule_ids: list[str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.message = message
        self.matched_rule_ids = matched_rule_ids or []


class ApprovalNotFoundError(ApprovalError):
    def __init__(self, approval_id: uuid.UUID) -> None:
        super().__init__(
            status_code=404,
            error_code="APPROVAL_NOT_FOUND",
            message=f"Approval request {approval_id} not found",
        )


class ApprovalOwnershipError(ApprovalError):
    def __init__(self) -> None:
        super().__init__(
            status_code=403,
            error_code="APPROVAL_OWNERSHIP_MISMATCH",
            message="Approval request does not belong to authenticated agent",
            matched_rule_ids=["RULE_APPROVAL_OWNERSHIP_MISMATCH"],
        )


class ApprovalSelfApprovalError(ApprovalError):
    def __init__(self) -> None:
        super().__init__(
            status_code=403,
            error_code="APPROVAL_SELF_APPROVAL_FORBIDDEN",
            message="Separation of duties violation: initiator cannot self-approve this action",
            matched_rule_ids=["RULE_SEPARATION_OF_DUTIES"],
        )


class ApprovalExpiredError(ApprovalError):
    def __init__(self) -> None:
        super().__init__(
            status_code=410,
            error_code="APPROVAL_EXPIRED",
            message="Approval request has expired and can no longer be approved or executed",
            matched_rule_ids=["RULE_APPROVAL_EXPIRED"],
        )


class ApprovalAlreadyDecidedError(ApprovalError):
    def __init__(self, current_status: str) -> None:
        super().__init__(
            status_code=409,
            error_code="APPROVAL_ALREADY_DECIDED",
            message=f"Approval request is already in terminal/active state {current_status!r}",
            matched_rule_ids=["RULE_APPROVAL_SINGLE_USE"],
        )


class ApprovalRevalidationError(ApprovalError):
    def __init__(self, rule_id: str, message: str) -> None:
        super().__init__(
            status_code=409,
            error_code="APPROVAL_REVALIDATION_FAILED",
            message=message,
            matched_rule_ids=[rule_id],
        )


def compute_run_context_sha256(
    *,
    run_id: uuid.UUID,
    acting_user_id: str | None,
    session_taint_labels: list[str],
) -> str:
    """Compute canonical SHA-256 over the run & session taint context at approval time."""
    return canonical_sha256(
        {
            "run_id": str(run_id),
            "acting_user_id": acting_user_id,
            "session_taint_labels": sorted(set(session_taint_labels)),
        }
    )


def compute_approval_binding(
    *,
    agent_id: uuid.UUID,
    tool_id: uuid.UUID,
    tool_name: str,
    tool_version: str,
    tool_manifest_sha256: str,
    canonical_args_sha256: str,
    policy_version_id: str,
    run_context_sha256: str,
) -> str:
    """Compute cryptographic SHA-256 binding an approval to its exact action and context."""
    return canonical_sha256(
        {
            "agent_id": str(agent_id),
            "tool_id": str(tool_id),
            "tool_name": tool_name,
            "tool_version": tool_version,
            "tool_manifest_sha256": tool_manifest_sha256,
            "canonical_args_sha256": canonical_args_sha256,
            "policy_version_id": policy_version_id,
            "run_context_sha256": run_context_sha256,
        }
    )


class ApprovalService:
    """Manages HITL approval lifecycle, revalidation, single-use execution, and notifications."""

    def __init__(
        self,
        *,
        settings: Settings,
        tool_registry: ToolRegistry,
        policy_engine: PolicyEngine,
        audit_service: AuditService,
        redactor: RedactionPipeline,
        notifier: NotificationDispatcher,
        telemetry: TelemetryManager | None = None,
        metrics: MetricsCollector | None = None,
    ) -> None:
        self._settings = settings
        self._tool_registry = tool_registry
        self._policy_engine = policy_engine
        self._audit = audit_service
        self._redactor = redactor
        self._notifier = notifier
        self._telemetry = telemetry
        self._metrics = metrics

    async def create_pending_approval(
        self,
        session: AsyncSession,
        *,
        trace_id: str,
        request_id: str,
        run: ExecutionRun,
        agent: Agent,
        db_tool: Tool,
        canonical_args: dict[str, Any],
        canonical_args_sha256: str,
        decision: PolicyDecision,
        acting_user_id: str | None,
        ttl_seconds: int | None = None,
    ) -> Approval:
        """Persist a cryptographically bound PENDING approval, audit it, and notify approvers."""
        if self._telemetry is None:
            approval = await self._create_pending_approval_impl(
                session,
                trace_id=trace_id,
                request_id=request_id,
                run=run,
                agent=agent,
                db_tool=db_tool,
                canonical_args=canonical_args,
                canonical_args_sha256=canonical_args_sha256,
                decision=decision,
                acting_user_id=acting_user_id,
                ttl_seconds=ttl_seconds,
            )
            if self._metrics is not None:
                self._metrics.record_approval_transition(approval.status)
            return approval
        with self._telemetry.start_span(
            "approval.create",
            tracer_name="agentshield.approvals",
            attributes={
                "agentshield.trace_id": trace_id,
                "agentshield.agent_id": str(agent.id),
                "agentshield.tool_name": db_tool.name,
                "approval.policy_version": decision.policy_version,
            },
        ) as span:
            approval = await self._create_pending_approval_impl(
                session,
                trace_id=trace_id,
                request_id=request_id,
                run=run,
                agent=agent,
                db_tool=db_tool,
                canonical_args=canonical_args,
                canonical_args_sha256=canonical_args_sha256,
                decision=decision,
                acting_user_id=acting_user_id,
                ttl_seconds=ttl_seconds,
            )
            span.set_attribute("approval.id", str(approval.id))
            span.set_attribute("approval.status", approval.status)
            if self._metrics is not None:
                self._metrics.record_approval_transition(approval.status)
            return approval

    async def _create_pending_approval_impl(
        self,
        session: AsyncSession,
        *,
        trace_id: str,
        request_id: str,
        run: ExecutionRun,
        agent: Agent,
        db_tool: Tool,
        canonical_args: dict[str, Any],
        canonical_args_sha256: str,
        decision: PolicyDecision,
        acting_user_id: str | None,
        ttl_seconds: int | None = None,
    ) -> Approval:
        now = datetime.now(UTC)
        resolved_ttl = ttl_seconds or self._settings.approval_default_ttl_seconds
        expires_at = now + timedelta(seconds=resolved_ttl)

        run_ctx_hash = compute_run_context_sha256(
            run_id=run.id,
            acting_user_id=acting_user_id,
            session_taint_labels=list(run.taint_labels),
        )
        binding_hash = compute_approval_binding(
            agent_id=agent.id,
            tool_id=db_tool.id,
            tool_name=db_tool.name,
            tool_version=db_tool.version,
            tool_manifest_sha256=db_tool.manifest_sha256,
            canonical_args_sha256=canonical_args_sha256,
            policy_version_id=decision.policy_version,
            run_context_sha256=run_ctx_hash,
        )

        redacted_val = self._redactor.redact_value(canonical_args)
        redacted_args: dict[str, Any] = (
            redacted_val if isinstance(redacted_val, dict) else {"value": redacted_val}
        )

        approval = Approval(
            trace_id=trace_id,
            request_id=request_id,
            run_id=run.id,
            agent_id=agent.id,
            agent_name=agent.name,
            tool_id=db_tool.id,
            tool_name=db_tool.name,
            tool_version=db_tool.version,
            tool_manifest_sha256=db_tool.manifest_sha256,
            acting_user_id=acting_user_id,
            canonical_args=canonical_args,
            canonical_args_redacted=redacted_args,
            canonical_args_sha256=canonical_args_sha256,
            policy_version_id=decision.policy_version,
            matched_rule_ids=list(decision.matched_rule_ids),
            rationale=decision.rationale,
            run_context_sha256=run_ctx_hash,
            binding_sha256=binding_hash,
            status="PENDING",
            expires_at=expires_at,
        )
        session.add(approval)
        await session.flush()

        await self._audit.append_event(
            session,
            trace_id=trace_id,
            event_type="APPROVAL_PENDING",
            decision="REQUIRE_APPROVAL",
            outcome="PENDING",
            agent_id=agent.id,
            actor_id=f"agent:{agent.name}",
            tool_name=db_tool.name,
            policy_version_id=decision.policy_version,
            matched_rule_ids=decision.matched_rule_ids,
            payload={
                "approval_id": str(approval.id),
                "request_id": request_id,
                "run_id": str(run.id),
                "binding_sha256": binding_hash,
                "expires_at": expires_at.isoformat(),
                "arguments": redacted_args,
            },
        )
        await session.commit()
        await session.refresh(approval)

        # Dispatch redacted notification pointing strictly to authenticated UI review page.
        event = ApprovalNotificationEvent(
            event_type="APPROVAL_PENDING",
            approval_id=str(approval.id),
            trace_id=trace_id,
            agent_name=agent.name,
            tool_name=db_tool.name,
            tool_version=db_tool.version,
            risk_tier=db_tool.risk_tier,
            matched_rule_ids=list(decision.matched_rule_ids),
            binding_sha256=binding_hash,
            expires_at=expires_at,
            review_url=self._notifier.build_review_url(str(approval.id)),
            canonical_args_redacted=redacted_args,
        )
        await self._notifier.dispatch(event)
        return approval

    async def expire_overdue_pending(self, session: AsyncSession) -> int:
        """Mark overdue PENDING approvals as EXPIRED so queue state stays accurate."""
        now = datetime.now(UTC)
        overdue_res = await session.execute(
            select(Approval).where(Approval.status == "PENDING", Approval.expires_at <= now)
        )
        overdue_rows = list(overdue_res.scalars().all())
        if not overdue_rows:
            return 0
        for row in overdue_rows:
            row.status = "EXPIRED"
            await self._audit.append_event(
                session,
                trace_id=row.trace_id,
                event_type="APPROVAL_EXPIRED",
                decision="DENY",
                outcome="EXPIRED",
                agent_id=row.agent_id,
                actor_id="system:approval-expiry",
                tool_name=row.tool_name,
                policy_version_id=row.policy_version_id,
                matched_rule_ids=["RULE_APPROVAL_EXPIRED"],
                payload={"approval_id": str(row.id), "binding_sha256": row.binding_sha256},
            )
        await session.commit()
        return len(overdue_rows)

    async def list_approvals(
        self,
        session: AsyncSession,
        *,
        status_filter: str | None = None,
        agent_id: uuid.UUID | None = None,
        limit: int = 100,
    ) -> list[Approval]:
        """List approvals after expiring any overdue PENDING requests."""
        await self.expire_overdue_pending(session)
        stmt = select(Approval).order_by(Approval.created_at.desc()).limit(limit)
        if status_filter:
            stmt = stmt.where(Approval.status == status_filter.upper())
        if agent_id is not None:
            stmt = stmt.where(Approval.agent_id == agent_id)
        res = await session.execute(stmt)
        return list(res.scalars().all())

    async def get_approval(
        self,
        session: AsyncSession,
        *,
        approval_id: uuid.UUID,
        owning_agent_id: uuid.UUID | None = None,
    ) -> Approval:
        """Fetch an approval by ID, expiring if overdue and checking agent ownership if scoped."""
        res = await session.execute(select(Approval).where(Approval.id == approval_id))
        approval = res.scalar_one_or_none()
        if approval is None:
            raise ApprovalNotFoundError(approval_id)
        if owning_agent_id is not None and approval.agent_id != owning_agent_id:
            raise ApprovalOwnershipError()

        now = datetime.now(UTC)
        if approval.status == "PENDING" and approval.expires_at <= now:
            approval.status = "EXPIRED"
            await self._audit.append_event(
                session,
                trace_id=approval.trace_id,
                event_type="APPROVAL_EXPIRED",
                decision="DENY",
                outcome="EXPIRED",
                agent_id=approval.agent_id,
                actor_id="system:approval-expiry",
                tool_name=approval.tool_name,
                policy_version_id=approval.policy_version_id,
                matched_rule_ids=["RULE_APPROVAL_EXPIRED"],
                payload={"approval_id": str(approval.id)},
            )
            await session.commit()
            await session.refresh(approval)
        return approval

    async def decide_approval(
        self,
        session: AsyncSession,
        *,
        approval_id: uuid.UUID,
        decision: ApprovalDecisionAction,
        note: str,
        principal: AdminPrincipal,
    ) -> Approval:
        """Decide a PENDING approval with separation of duties, atomic claim, and revalidation."""
        if self._telemetry is None:
            updated = await self._decide_approval_impl(
                session,
                approval_id=approval_id,
                decision=decision,
                note=note,
                principal=principal,
            )
            if self._metrics is not None:
                self._metrics.record_approval_transition(updated.status)
            return updated
        with self._telemetry.start_span(
            "approval.decide",
            tracer_name="agentshield.approvals",
            attributes={
                "approval.id": str(approval_id),
                "approval.requested_decision": decision,
                "approval.actor_id": principal.actor_id,
                "approval.actor_role": principal.role,
            },
        ) as span:
            updated = await self._decide_approval_impl(
                session,
                approval_id=approval_id,
                decision=decision,
                note=note,
                principal=principal,
            )
            span.set_attribute("approval.final_status", updated.status)
            span.set_attribute("agentshield.trace_id", updated.trace_id)
            if self._metrics is not None:
                self._metrics.record_approval_transition(updated.status)
            return updated

    async def _decide_approval_impl(
        self,
        session: AsyncSession,
        *,
        approval_id: uuid.UUID,
        decision: ApprovalDecisionAction,
        note: str,
        principal: AdminPrincipal,
    ) -> Approval:
        res = await session.execute(select(Approval).where(Approval.id == approval_id))
        approval = res.scalar_one_or_none()
        if approval is None:
            raise ApprovalNotFoundError(approval_id)

        now = datetime.now(UTC)

        # 1. Check expiry first (410 GONE)
        if approval.status == "EXPIRED" or (
            approval.status == "PENDING" and approval.expires_at <= now
        ):
            if approval.status == "PENDING":
                approval.status = "EXPIRED"
                await self._audit.append_event(
                    session,
                    trace_id=approval.trace_id,
                    event_type="APPROVAL_EXPIRED",
                    decision="DENY",
                    outcome="EXPIRED",
                    agent_id=approval.agent_id,
                    actor_id=principal.actor_id,
                    tool_name=approval.tool_name,
                    policy_version_id=approval.policy_version_id,
                    matched_rule_ids=["RULE_APPROVAL_EXPIRED"],
                    payload={"approval_id": str(approval.id)},
                )
                await session.commit()
            raise ApprovalExpiredError()

        # 2. Enforce single-use non-replay (409 CONFLICT)
        if approval.status != "PENDING":
            raise ApprovalAlreadyDecidedError(approval.status)

        # 3. Enforce separation of duties on APPROVED (initiator cannot self-approve)
        if decision == "APPROVED" and approval.acting_user_id:
            initiator = approval.acting_user_id.strip().lower()
            if initiator in {principal.email.strip().lower(), principal.actor_id.strip().lower()}:
                await self._audit.append_event(
                    session,
                    trace_id=approval.trace_id,
                    event_type="APPROVAL_SELF_APPROVAL_DENIED",
                    decision="DENY",
                    outcome="DENIED",
                    agent_id=approval.agent_id,
                    actor_id=principal.actor_id,
                    tool_name=approval.tool_name,
                    policy_version_id=approval.policy_version_id,
                    matched_rule_ids=["RULE_SEPARATION_OF_DUTIES"],
                    payload={
                        "approval_id": str(approval.id),
                        "acting_user_id": approval.acting_user_id,
                        "attempted_approver": principal.email,
                    },
                )
                await session.commit()
                raise ApprovalSelfApprovalError()

        # 4. Atomic conditional transition from PENDING (guards concurrent decide races)
        claim_stmt = (
            update(Approval)
            .where(
                Approval.id == approval_id,
                Approval.status == "PENDING",
                Approval.expires_at > now,
            )
            .values(
                status=decision,
                decided_by=principal.actor_id,
                decided_by_email=principal.email,
                decision_note=note,
                decided_at=now,
                updated_at=now,
            )
            .returning(Approval.id)
        )
        claimed = (await session.execute(claim_stmt)).scalar_one_or_none()
        if claimed is None:
            await session.rollback()
            fresh = await self.get_approval(session, approval_id=approval_id)
            if fresh.status == "EXPIRED":
                raise ApprovalExpiredError()
            raise ApprovalAlreadyDecidedError(fresh.status)

        if decision == "REJECTED":
            await self._audit.append_event(
                session,
                trace_id=approval.trace_id,
                event_type="APPROVAL_REJECTED",
                decision="DENY",
                outcome="REJECTED",
                agent_id=approval.agent_id,
                actor_id=principal.actor_id,
                tool_name=approval.tool_name,
                policy_version_id=approval.policy_version_id,
                matched_rule_ids=["HUMAN_APPROVAL_REJECTED"],
                payload={
                    "approval_id": str(approval.id),
                    "binding_sha256": approval.binding_sha256,
                    "decision_note": note,
                },
            )
            await session.commit()
            return await self.get_approval(session, approval_id=approval_id)

        # APPROVED recorded -> audit grant, commit, then atomically claim EXECUTING lock
        await self._audit.append_event(
            session,
            trace_id=approval.trace_id,
            event_type="APPROVAL_GRANTED",
            decision="ALLOW",
            outcome="APPROVED",
            agent_id=approval.agent_id,
            actor_id=principal.actor_id,
            tool_name=approval.tool_name,
            policy_version_id=approval.policy_version_id,
            matched_rule_ids=["HUMAN_APPROVAL_GRANTED"],
            payload={
                "approval_id": str(approval.id),
                "binding_sha256": approval.binding_sha256,
                "decision_note": note,
            },
        )
        await session.commit()

        # 5. Atomic single-use execution lock: APPROVED -> EXECUTING
        exec_now = datetime.now(UTC)
        lock_stmt = (
            update(Approval)
            .where(Approval.id == approval_id, Approval.status == "APPROVED")
            .values(status="EXECUTING", consumed_at=exec_now, updated_at=exec_now)
            .returning(Approval.id)
        )
        locked = (await session.execute(lock_stmt)).scalar_one_or_none()
        if locked is None:
            await session.rollback()
            raise ApprovalAlreadyDecidedError("EXECUTING")
        await session.commit()

        # Reload fresh row for revalidation & execution
        fresh_res = await session.execute(select(Approval).where(Approval.id == approval_id))
        locked_approval = fresh_res.scalar_one()

        return await self._revalidate_and_execute(
            session,
            approval=locked_approval,
            principal=principal,
        )

    async def _fail_revalidation(
        self,
        session: AsyncSession,
        *,
        approval: Approval,
        principal: AdminPrincipal,
        rule_id: str,
        message: str,
    ) -> ApprovalRevalidationError:
        approval.status = "FAILED"
        approval.execution_error = f"{rule_id}: {message}"
        await self._audit.append_event(
            session,
            trace_id=approval.trace_id,
            event_type="APPROVAL_REVALIDATION_FAILED",
            decision="DENY",
            outcome="REVALIDATION_FAILED",
            agent_id=approval.agent_id,
            actor_id=principal.actor_id,
            tool_name=approval.tool_name,
            policy_version_id=approval.policy_version_id,
            matched_rule_ids=[rule_id],
            payload={
                "approval_id": str(approval.id),
                "binding_sha256": approval.binding_sha256,
                "reason": message,
            },
        )
        await session.commit()
        return ApprovalRevalidationError(rule_id, message)

    async def _revalidate_and_execute(
        self,
        session: AsyncSession,
        *,
        approval: Approval,
        principal: AdminPrincipal,
    ) -> Approval:
        now = datetime.now(UTC)

        # Revalidation 1: Verify stored canonical_args & cryptographic binding_sha256
        recomputed_args_sha = canonical_sha256(
            approval.canonical_args,
            max_depth=self._settings.max_json_depth,
            max_payload_bytes=self._settings.max_payload_bytes,
        )
        recomputed_binding = compute_approval_binding(
            agent_id=approval.agent_id,
            tool_id=approval.tool_id,
            tool_name=approval.tool_name,
            tool_version=approval.tool_version,
            tool_manifest_sha256=approval.tool_manifest_sha256,
            canonical_args_sha256=recomputed_args_sha,
            policy_version_id=approval.policy_version_id,
            run_context_sha256=approval.run_context_sha256,
        )
        if not (
            hmac.compare_digest(recomputed_args_sha, approval.canonical_args_sha256)
            and hmac.compare_digest(recomputed_binding, approval.binding_sha256)
        ):
            raise await self._fail_revalidation(
                session,
                approval=approval,
                principal=principal,
                rule_id="RULE_APPROVAL_BINDING_MISMATCH",
                message="Cryptographic approval binding mismatch detected; execution aborted",
            )

        # Revalidation 2: Reload Agent + active keys (blocks post-revocation/suspension execution)
        agent_res = await session.execute(
            select(Agent).options(selectinload(Agent.keys)).where(Agent.id == approval.agent_id)
        )
        agent = agent_res.scalar_one_or_none()
        if agent is None or agent.status != "active":
            raise await self._fail_revalidation(
                session,
                approval=approval,
                principal=principal,
                rule_id="RULE_APPROVAL_AGENT_INACTIVE",
                message="Agent is no longer active; approved action aborted fail-closed",
            )

        has_active_key = any(
            k.revoked_at is None and (k.expires_at is None or k.expires_at > now)
            for k in agent.keys
        )
        if not has_active_key:
            raise await self._fail_revalidation(
                session,
                approval=approval,
                principal=principal,
                rule_id="RULE_APPROVAL_AGENT_KEY_REVOKED",
                message="Agent has no active non-revoked API keys; execution aborted fail-closed",
            )

        # Revalidation 3: Reload Tool + verify enabled & pinned manifest SHA-256
        tool_res = await session.execute(select(Tool).where(Tool.id == approval.tool_id))
        db_tool = tool_res.scalar_one_or_none()
        runtime_tool = self._tool_registry.get(approval.tool_name)
        if db_tool is None or runtime_tool is None or not db_tool.enabled:
            raise await self._fail_revalidation(
                session,
                approval=approval,
                principal=principal,
                rule_id="RULE_APPROVAL_TOOL_UNAVAILABLE",
                message="Target tool is no longer registered or enabled; execution aborted",
            )
        if (
            not hmac.compare_digest(db_tool.manifest_sha256, approval.tool_manifest_sha256)
            or not hmac.compare_digest(runtime_tool.manifest_sha256, approval.tool_manifest_sha256)
        ):
            raise await self._fail_revalidation(
                session,
                approval=approval,
                principal=principal,
                rule_id="RULE_APPROVAL_TOOL_MANIFEST_DRIFT",
                message="Tool manifest changed since approval creation; execution aborted",
            )

        # Revalidation 4: Reload ExecutionRun & re-evaluate current active policy (fail-closed)
        run_res = await session.execute(
            select(ExecutionRun).where(ExecutionRun.id == approval.run_id)
        )
        run = run_res.scalar_one_or_none()
        if run is None:
            raise await self._fail_revalidation(
                session,
                approval=approval,
                principal=principal,
                rule_id="RULE_APPROVAL_RUN_MISSING",
                message="Associated execution run no longer exists; execution aborted",
            )

        policy_input = PolicyInput(
            request_id=approval.request_id,
            trace_id=approval.trace_id,
            timestamp=now,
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
            canonical_args=approval.canonical_args,
            canonical_args_sha256=recomputed_args_sha,
            session_taint_labels=list(run.taint_labels),
            acting_user_id=approval.acting_user_id,
        )
        try:
            live_decision = await self._policy_engine.evaluate(policy_input)
            live_decision = PolicyDecision.model_validate(live_decision.model_dump())
        except Exception as exc:
            raise await self._fail_revalidation(
                session,
                approval=approval,
                principal=principal,
                rule_id="SYSTEM_FAIL_CLOSED",
                message=f"Policy revalidation failed closed ({type(exc).__name__})",
            ) from exc

        if live_decision.effect == "DENY":
            raise await self._fail_revalidation(
                session,
                approval=approval,
                principal=principal,
                rule_id="RULE_APPROVAL_POLICY_NOW_DENIES",
                message=f"Current active policy now denies this action: {live_decision.rationale}",
            )

        if live_decision.policy_version != approval.policy_version_id:
            raise await self._fail_revalidation(
                session,
                approval=approval,
                principal=principal,
                rule_id="RULE_APPROVAL_POLICY_VERSION_CHANGED",
                message=(
                    f"Active policy version changed ({approval.policy_version_id} -> "
                    f"{live_decision.policy_version}); stale approval aborted fail-closed"
                ),
            )

        # All revalidation invariants passed -> execute bound tool once
        timeout_seconds = (
            min(live_decision.obligations.timeout_ms, self._settings.tool_default_timeout_ms)
            / 1000.0
        )
        try:
            validated_input = runtime_tool.input_model.model_validate(approval.canonical_args)
            raw_output = await asyncio.wait_for(
                runtime_tool.execute(validated_input),
                timeout=timeout_seconds,
            )
            validated_output = runtime_tool.output_model.model_validate(
                raw_output.model_dump(mode="json")
            )
            output_dict = validated_output.model_dump(mode="json")
            if live_decision.obligations.redact_output:
                redacted_out = self._redactor.redact_value(output_dict)
                output_dict = (
                    redacted_out if isinstance(redacted_out, dict) else {"value": redacted_out}
                )
        except Exception as exc:
            approval.status = "FAILED"
            approval.execution_error = f"{type(exc).__name__}: tool execution failed safely"
            await self._audit.append_event(
                session,
                trace_id=approval.trace_id,
                event_type="APPROVAL_EXECUTION_FAILED",
                decision="ALLOW",
                outcome="EXECUTION_ERROR",
                agent_id=approval.agent_id,
                actor_id=principal.actor_id,
                tool_name=approval.tool_name,
                policy_version_id=approval.policy_version_id,
                matched_rule_ids=["HUMAN_APPROVAL_EXECUTION_FAILED"],
                payload={
                    "approval_id": str(approval.id),
                    "binding_sha256": approval.binding_sha256,
                    "error_type": type(exc).__name__,
                },
            )
            await session.commit()
            await session.refresh(approval)
            return approval

        # Escalate run taint if tool output is non-public
        if runtime_tool.output_sensitivity != "public":
            updated_taints = list(run.taint_labels)
            if runtime_tool.output_sensitivity not in updated_taints:
                updated_taints.append(runtime_tool.output_sensitivity)
                run.taint_labels = updated_taints

        approval.status = "EXECUTED"
        approval.execution_result_redacted = output_dict
        approval.execution_error = None
        await self._audit.append_event(
            session,
            trace_id=approval.trace_id,
            event_type="APPROVAL_EXECUTED",
            decision="ALLOW",
            outcome="SUCCESS",
            agent_id=approval.agent_id,
            actor_id=principal.actor_id,
            tool_name=approval.tool_name,
            policy_version_id=approval.policy_version_id,
            matched_rule_ids=["HUMAN_APPROVAL_EXECUTED"],
            payload={
                "approval_id": str(approval.id),
                "binding_sha256": approval.binding_sha256,
                "arguments": approval.canonical_args_redacted,
                "output": output_dict,
            },
        )
        await session.commit()
        await session.refresh(approval)
        return approval
