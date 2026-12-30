"""FastAPI Control Plane application factory and Phase 1-3 HTTP routes."""

from __future__ import annotations

import hmac
import json
import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from opentelemetry.trace import SpanKind
from sqlalchemy import desc, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import selectinload

from agentshield import __version__
from agentshield.api.console_routes import build_console_router
from agentshield.api.deps import (
    ApproverDep,
    OperatorDep,
    SecurityAdminDep,
    SessionDep,
    ViewerDep,
)
from agentshield.api.schemas import (
    AdminLoginRequest,
    AdminPrincipalResponse,
    AdminTokenResponse,
    AdminUserResponse,
    AgentContainRequest,
    AgentContainResponse,
    AgentKeySummary,
    AgentResponse,
    ApprovalResponse,
    AuditCheckpointResponse,
    AuditLogResponse,
    AuditVerifyResponse,
    CreateAdminUserRequest,
    CreateAgentRequest,
    CreateAgentResponse,
    CreatePolicyDraftRequest,
    DashboardSummaryResponse,
    DecideApprovalRequest,
    ErrorResponse,
    GatewayApprovalStatusResponse,
    HealthResponse,
    PolicySimulateRequest,
    PolicySimulateResponse,
    PolicyVersionResponse,
    QuarantineReleaseRequest,
    RepinToolManifestRequest,
    RotateAgentKeyRequest,
    RotateAgentKeyResponse,
    ToolResponse,
    UpdateAgentPermissionsRequest,
    UpdateAgentStatusRequest,
    UpdateToolEnabledRequest,
)
from agentshield.approvals.service import ApprovalError, ApprovalService
from agentshield.audit.service import AuditService
from agentshield.auth.admin_auth import (
    AdminForbiddenError,
    hash_password,
    issue_local_admin_jwt,
    verify_password,
)
from agentshield.auth.agent_auth import (
    AdminAuthError,
    AgentAuthError,
    generate_agent_key,
    verify_agent_credentials,
)
from agentshield.config.settings import Settings, get_settings
from agentshield.credentials.broker import CredentialBroker, build_default_credential_broker
from agentshield.db.models import (
    AdminUser,
    Agent,
    AgentKey,
    Approval,
    AuditLog,
    PolicyVersion,
    Tool,
)
from agentshield.db.session import DatabaseManager
from agentshield.gateway.canonicalizer import (
    CanonicalizationError,
    canonical_sha256,
    canonicalize_json,
)
from agentshield.gateway.service import (
    DelegationIssueRequest,
    DelegationIssueResponse,
    GatewayError,
    GatewayInvokeRequest,
    GatewayInvokeResponse,
    GatewayService,
)
from agentshield.notifications.dispatcher import NotificationDispatcher, SecurityAlertEvent
from agentshield.policy.guardrails import (
    PolicyGuardrailsReport,
    PolicyGuardrailsRequest,
    run_policy_guardrails,
)
from agentshield.policy.interface import (
    AgentPolicySubject,
    DelegationPolicyContext,
    PolicyEngine,
    PolicyInput,
    ToolPolicyResource,
)
from agentshield.policy.opa_engine import OPACompilationError, OPAEngineError, OPAPolicyEngine
from agentshield.policy.service import (
    PolicyNotFoundError,
    PolicyService,
    build_default_policy_engine,
    close_policy_engine,
    format_version_label,
)
from agentshield.redaction.redactor import RedactionPipeline
from agentshield.sandbox.docker_executor import DockerSandboxExecutor
from agentshield.sandbox.egress_proxy import SafeEgressProxy
from agentshield.telemetry.metrics import MetricsCollector
from agentshield.telemetry.tracing import TelemetryManager
from agentshield.tools.builtin import create_default_tool_registry
from agentshield.tools.mcp_adapter import GovernedMCPTool
from agentshield.tools.registry import ToolRegistry

logger = logging.getLogger(__name__)


def _to_agent_response(agent: Agent) -> AgentResponse:
    return AgentResponse(
        id=agent.id,
        name=agent.name,
        description=agent.description,
        roles=list(agent.roles),
        allowed_tools=list(agent.allowed_tools),
        status=agent.status,
        rate_limits=dict(agent.rate_limits),
        token_budget=dict(agent.token_budget),
        created_at=agent.created_at,
        updated_at=agent.updated_at,
        keys=[
            AgentKeySummary(
                id=k.id,
                key_prefix=k.key_prefix,
                label=k.label,
                expires_at=k.expires_at,
                revoked_at=k.revoked_at,
                last_used_at=k.last_used_at,
                created_at=k.created_at,
            )
            for k in agent.keys
        ],
    )


def _to_policy_response(policy: PolicyVersion) -> PolicyVersionResponse:
    return PolicyVersionResponse(
        id=policy.id,
        version_number=policy.version_number,
        version_label=format_version_label(policy.version_number, policy.bundle_sha256),
        name=policy.name,
        description=policy.description,
        engine=policy.engine,
        rego_source=policy.rego_source,
        bundle_sha256=policy.bundle_sha256,
        status=policy.status,
        created_by=policy.created_by,
        created_at=policy.created_at,
        published_at=policy.published_at,
    )


def _to_approval_response(approval: Approval) -> ApprovalResponse:
    return ApprovalResponse(
        id=approval.id,
        trace_id=approval.trace_id,
        request_id=approval.request_id,
        run_id=approval.run_id,
        agent_id=approval.agent_id,
        agent_name=approval.agent_name,
        tool_id=approval.tool_id,
        tool_name=approval.tool_name,
        tool_version=approval.tool_version,
        tool_manifest_sha256=approval.tool_manifest_sha256,
        acting_user_id=approval.acting_user_id,
        canonical_args_redacted=dict(approval.canonical_args_redacted),
        canonical_args_sha256=approval.canonical_args_sha256,
        policy_version_id=approval.policy_version_id,
        matched_rule_ids=list(approval.matched_rule_ids),
        rationale=approval.rationale,
        binding_sha256=approval.binding_sha256,
        status=approval.status,
        expires_at=approval.expires_at,
        decided_by=approval.decided_by,
        decided_by_email=approval.decided_by_email,
        decision_note=approval.decision_note,
        decided_at=approval.decided_at,
        consumed_at=approval.consumed_at,
        execution_result_redacted=(
            dict(approval.execution_result_redacted)
            if approval.execution_result_redacted is not None
            else None
        ),
        execution_error=approval.execution_error,
        created_at=approval.created_at,
        updated_at=approval.updated_at,
    )


def create_app(
    *,
    settings: Settings | None = None,
    policy_engine: PolicyEngine | None = None,
    tool_registry: ToolRegistry | None = None,
    sandbox_executor: DockerSandboxExecutor | None = None,
    egress_proxy: SafeEgressProxy | None = None,
    credential_broker: CredentialBroker | None = None,
    notifier: NotificationDispatcher | None = None,
    telemetry: TelemetryManager | None = None,
    metrics: MetricsCollector | None = None,
) -> FastAPI:
    """Create and configure a FastAPI AgentShield Control Plane instance."""
    resolved_settings = settings or get_settings()
    redactor = RedactionPipeline(runtime_secrets=resolved_settings.registered_runtime_secrets())
    resolved_telemetry = telemetry or TelemetryManager(
        settings=resolved_settings,
        redactor=redactor,
    )
    resolved_metrics = metrics or MetricsCollector()
    resolved_broker = credential_broker or build_default_credential_broker(
        resolved_settings, redactor
    )
    resolved_sandbox = sandbox_executor or DockerSandboxExecutor(
        resolved_settings,
        telemetry=resolved_telemetry,
        metrics=resolved_metrics,
    )
    resolved_egress = egress_proxy or SafeEgressProxy(resolved_settings)
    resolved_notifier = notifier or NotificationDispatcher(resolved_settings, redactor=redactor)
    resolved_registry = tool_registry or create_default_tool_registry(
        settings=resolved_settings,
        sandbox_executor=resolved_sandbox,
        egress_proxy=resolved_egress,
        credential_broker=resolved_broker,
    )
    resolved_policy: PolicyEngine = policy_engine or build_default_policy_engine(resolved_settings)
    audit_service = AuditService(redactor=redactor)
    db_manager = DatabaseManager(resolved_settings)
    policy_service = PolicyService(
        settings=resolved_settings,
        policy_engine=resolved_policy,
        audit_service=audit_service,
    )
    approval_service = ApprovalService(
        settings=resolved_settings,
        tool_registry=resolved_registry,
        policy_engine=resolved_policy,
        audit_service=audit_service,
        redactor=redactor,
        notifier=resolved_notifier,
        telemetry=resolved_telemetry,
        metrics=resolved_metrics,
    )
    gateway_service = GatewayService(
        settings=resolved_settings,
        tool_registry=resolved_registry,
        policy_engine=resolved_policy,
        audit_service=audit_service,
        redactor=redactor,
        approval_service=approval_service,
        notification_dispatcher=resolved_notifier,
        telemetry=resolved_telemetry,
        metrics=resolved_metrics,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async with db_manager.session_factory() as init_session:
            await resolved_registry.sync_to_database(init_session)
            try:
                await policy_service.ensure_seeded_and_synced(init_session)
            except OPAEngineError:
                await init_session.rollback()
        try:
            yield
        finally:
            resolved_telemetry.shutdown()
            await resolved_sandbox.aclose()
            await close_policy_engine(resolved_policy)
            await db_manager.close()

    application = FastAPI(
        title="AgentShield Control Plane",
        version=__version__,
        docs_url="/api/docs" if resolved_settings.app_env != "production" else None,
        redoc_url=None,
        lifespan=lifespan,
    )

    application.state.settings = resolved_settings
    application.state.telemetry = resolved_telemetry
    application.state.metrics = resolved_metrics
    application.state.db_manager = db_manager
    application.state.tool_registry = resolved_registry
    application.state.policy_engine = resolved_policy
    application.state.policy_service = policy_service
    application.state.audit_service = audit_service
    application.state.approval_service = approval_service
    application.state.notifier = resolved_notifier
    application.state.gateway_service = gateway_service
    application.state.sandbox_executor = resolved_sandbox
    application.state.egress_proxy = resolved_egress
    application.state.credential_broker = resolved_broker

    application.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Idempotency-Key",
            "X-Agent-ID",
            "X-Admin-Token",
            "X-Trace-ID",
        ],
    )

    @application.middleware("http")
    async def attach_security_headers_and_trace(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        # Deliberately omit query strings and auth/cookie headers from span attributes
        with resolved_telemetry.start_span(
            f"{request.method} {request.url.path}",
            tracer_name="agentshield.http",
            kind=SpanKind.SERVER,
            attributes={
                "http.request.method": request.method,
                "url.path": request.url.path,
                "agentshield.trace_id": request.headers.get("X-Trace-Id") or "",
            },
        ) as span:
            resp = await call_next(request)
            span.set_attribute("http.response.status_code", resp.status_code)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    @application.exception_handler(GatewayError)
    async def handle_gateway_error(_request: Request, exc: GatewayError) -> JSONResponse:
        body = ErrorResponse(
            error_code=exc.error_code,
            message=exc.message,
            trace_id=exc.trace_id,
            decision=exc.decision,
            matched_rule_ids=exc.matched_rule_ids,
            policy_version=exc.policy_version,
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=body.model_dump(mode="json"),
            headers=exc.headers,
        )

    @application.exception_handler(ApprovalError)
    async def handle_approval_error(_request: Request, exc: ApprovalError) -> JSONResponse:
        body = ErrorResponse(
            error_code=exc.error_code,
            message=exc.message,
            decision="DENY",
            matched_rule_ids=exc.matched_rule_ids,
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=body.model_dump(mode="json"),
        )

    @application.exception_handler(AgentAuthError)
    async def handle_agent_auth_error(_request: Request, exc: AgentAuthError) -> JSONResponse:
        body = ErrorResponse(
            error_code=exc.reason_code,
            message=exc.detail,
            decision="DENY",
            matched_rule_ids=[exc.reason_code],
        )
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content=body.model_dump(mode="json"),
        )

    @application.exception_handler(AdminAuthError)
    async def handle_admin_auth_error(_request: Request, exc: AdminAuthError) -> JSONResponse:
        body = ErrorResponse(error_code="ADMIN_UNAUTHORIZED", message=exc.detail)
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content=body.model_dump(mode="json"),
        )

    @application.exception_handler(AdminForbiddenError)
    async def handle_admin_forbidden_error(
        _request: Request, exc: AdminForbiddenError
    ) -> JSONResponse:
        body = ErrorResponse(error_code="ADMIN_FORBIDDEN", message=str(exc))
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content=body.model_dump(mode="json"),
        )

    @application.exception_handler(OPACompilationError)
    async def handle_opa_compile_error(
        _request: Request, exc: OPACompilationError
    ) -> JSONResponse:
        body = ErrorResponse(error_code="POLICY_COMPILATION_ERROR", message=str(exc))
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content=body.model_dump(mode="json"),
        )

    @application.exception_handler(OPAEngineError)
    async def handle_opa_engine_error(_request: Request, exc: OPAEngineError) -> JSONResponse:
        body = ErrorResponse(error_code="POLICY_ENGINE_UNAVAILABLE", message=str(exc))
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=body.model_dump(mode="json"),
        )

    @application.exception_handler(PolicyNotFoundError)
    async def handle_policy_not_found(
        _request: Request, exc: PolicyNotFoundError
    ) -> JSONResponse:
        body = ErrorResponse(error_code="POLICY_NOT_FOUND", message=str(exc))
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content=body.model_dump(mode="json"),
        )

    @application.exception_handler(Exception)
    async def handle_unexpected_error(_request: Request, _exc: Exception) -> JSONResponse:
        body = ErrorResponse(
            error_code="INTERNAL_ERROR",
            message="Control plane failed closed due to an internal error",
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=body.model_dump(mode="json"),
        )

    async def _opa_status_string() -> str:
        if isinstance(resolved_policy, OPAPolicyEngine):
            return "ok" if await resolved_policy.health_check() else "unavailable"
        return "disabled"

    @application.get("/api/v1/health", response_model=HealthResponse, tags=["system"])
    async def health(session: SessionDep) -> HealthResponse | JSONResponse:
        opa_state = await _opa_status_string()
        try:
            await session.execute(text("SELECT 1"))
            db_ok = True
        except Exception:
            db_ok = False

        overall_ok = db_ok and (opa_state in {"ok", "disabled"})
        payload = HealthResponse(
            status="ok" if overall_ok else "degraded",
            database="ok" if db_ok else "unavailable",
            opa=opa_state,
            policy_engine=resolved_settings.policy_engine,
            version=__version__,
        )
        if not overall_ok:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content=payload.model_dump(mode="json"),
            )
        return payload

    # --------------------------------------------------------------------------
    # Admin Authentication & RBAC Management Routes
    # --------------------------------------------------------------------------

    @application.post(
        "/api/v1/auth/users",
        response_model=AdminUserResponse,
        status_code=status.HTTP_201_CREATED,
        tags=["auth"],
    )
    async def create_admin_user(
        payload: CreateAdminUserRequest,
        session: SessionDep,
        principal: SecurityAdminDep,
    ) -> AdminUserResponse:
        email_norm = payload.email.strip().lower()
        user = AdminUser(
            email=email_norm,
            password_hash=hash_password(payload.password),
            role=payload.role,
            status="active",
        )
        session.add(user)
        try:
            await session.flush()
            await audit_service.append_event(
                session,
                trace_id=uuid.uuid4().hex,
                event_type="ADMIN_USER_CREATED",
                decision="ALLOW",
                outcome="SUCCESS",
                actor_id=principal.actor_id,
                matched_rule_ids=["RBAC_SECURITY_ADMIN"],
                payload={"created_email": email_norm, "role": payload.role},
            )
            await session.commit()
        except IntegrityError as exc:
            await session.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Admin user {email_norm!r} already exists",
            ) from exc

        return AdminUserResponse(
            id=user.id,
            email=user.email,
            role=user.role,
            status=user.status,
            created_at=user.created_at,
        )

    @application.post("/api/v1/auth/login", response_model=AdminTokenResponse, tags=["auth"])
    async def admin_login(
        payload: AdminLoginRequest,
        session: SessionDep,
    ) -> AdminTokenResponse:
        if resolved_settings.admin_auth_mode != "local":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Local login is disabled when ADMIN_AUTH_MODE is not 'local'",
            )
        email_norm = payload.email.strip().lower()
        res = await session.execute(select(AdminUser).where(AdminUser.email == email_norm))
        user = res.scalar_one_or_none()
        if (
            user is None
            or user.status != "active"
            or not verify_password(payload.password, user.password_hash)
        ):
            await audit_service.append_event(
                session,
                trace_id=uuid.uuid4().hex,
                event_type="ADMIN_LOGIN_FAILED",
                decision="DENY",
                outcome="UNAUTHORIZED",
                actor_id=f"admin:{email_norm}",
                matched_rule_ids=["ADMIN_INVALID_CREDENTIALS"],
                payload={"email": email_norm},
            )
            await session.commit()
            raise AdminAuthError("Invalid email or password")

        token, ttl_seconds = issue_local_admin_jwt(user, resolved_settings)
        await audit_service.append_event(
            session,
            trace_id=uuid.uuid4().hex,
            event_type="ADMIN_LOGIN_SUCCESS",
            decision="ALLOW",
            outcome="SUCCESS",
            actor_id=f"admin:{user.email}",
            matched_rule_ids=["ADMIN_LOCAL_JWT_ISSUED"],
            payload={"email": user.email, "role": user.role},
        )
        await session.commit()
        return AdminTokenResponse(
            access_token=token,
            expires_in=ttl_seconds,
            role=user.role,
            email=user.email,
        )

    @application.get("/api/v1/auth/me", response_model=AdminPrincipalResponse, tags=["auth"])
    async def admin_me(principal: ViewerDep) -> AdminPrincipalResponse:
        return AdminPrincipalResponse(
            actor_id=principal.actor_id,
            email=principal.email,
            role=principal.role,
            auth_method=principal.auth_method,
        )

    # --------------------------------------------------------------------------
    # Dashboard & Gateway Mediation Routes
    # --------------------------------------------------------------------------

    @application.get(
        "/api/v1/dashboard/summary",
        response_model=DashboardSummaryResponse,
        tags=["dashboard"],
    )
    async def dashboard_summary(
        session: SessionDep,
        _principal: ViewerDep,
    ) -> DashboardSummaryResponse:
        agents_total = int((await session.execute(select(func.count(Agent.id)))).scalar_one())
        agents_active = int(
            (
                await session.execute(
                    select(func.count(Agent.id)).where(Agent.status == "active")
                )
            ).scalar_one()
        )
        tools_total = int((await session.execute(select(func.count(Tool.id)))).scalar_one())
        tools_enabled = int(
            (
                await session.execute(select(func.count(Tool.id)).where(Tool.enabled.is_(True)))
            ).scalar_one()
        )
        active_policy = await policy_service.get_active_version(session)
        audit_total = int((await session.execute(select(func.count(AuditLog.id)))).scalar_one())
        audit_allowed = int(
            (
                await session.execute(
                    select(func.count(AuditLog.id)).where(AuditLog.event_type == "TOOL_ALLOWED")
                )
            ).scalar_one()
        )
        audit_denied = int(
            (
                await session.execute(
                    select(func.count(AuditLog.id)).where(
                        AuditLog.event_type.in_(
                            [
                                "POLICY_DENIED",
                                "TOOL_DENIED",
                                "VALIDATION_DENIED",
                                "QUOTA_EXCEEDED",
                                "RUN_HIJACK_DENIED",
                                "SSRF_BLOCKED",
                                "SQL_VALIDATION_DENIED",
                                "MCP_MANIFEST_MISMATCH",
                                "CREDENTIAL_SCOPE_DENIED",
                                "APPROVAL_REJECTED",
                                "APPROVAL_REVALIDATION_FAILED",
                                "APPROVAL_SELF_APPROVAL_DENIED",
                            ]
                        )
                    )
                )
            ).scalar_one()
        )
        audit_auth_denied = int(
            (
                await session.execute(
                    select(func.count(AuditLog.id)).where(AuditLog.event_type == "AUTH_DENIED")
                )
            ).scalar_one()
        )
        await approval_service.expire_overdue_pending(session)
        pending_approvals_count = int(
            (
                await session.execute(
                    select(func.count(Approval.id)).where(Approval.status == "PENDING")
                )
            ).scalar_one()
        )
        chain_check = await audit_service.verify_chain(
            session, signing_key=resolved_settings.audit_signing_key.get_secret_value()
        )
        opa_state = await _opa_status_string()

        return DashboardSummaryResponse(
            agents_total=agents_total,
            agents_active=agents_active,
            tools_total=tools_total,
            tools_enabled=tools_enabled,
            active_policy_version=(
                format_version_label(active_policy.version_number, active_policy.bundle_sha256)
                if active_policy is not None
                else None
            ),
            active_policy_name=active_policy.name if active_policy is not None else None,
            opa_status=opa_state,
            audit_events_total=audit_total,
            audit_allowed_count=audit_allowed,
            audit_denied_count=audit_denied,
            audit_auth_denied_count=audit_auth_denied,
            audit_chain_valid=chain_check.valid,
            pending_approvals_count=pending_approvals_count,
        )

    @application.post(
        "/api/v1/gateway/invoke",
        response_model=GatewayInvokeResponse,
        tags=["gateway"],
    )
    async def gateway_invoke(
        payload: GatewayInvokeRequest,
        response: Response,
        session: SessionDep,
        authorization: Annotated[str | None, Header(alias="Authorization")] = None,
        x_agent_id: Annotated[str | None, Header(alias="X-Agent-ID")] = None,
        x_trace_id: Annotated[str | None, Header(alias="X-Trace-ID")] = None,
        idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
        x_delegation_token: Annotated[str | None, Header(alias="X-Delegation-Token")] = None,
    ) -> GatewayInvokeResponse:
        result = await gateway_service.invoke(
            session,
            request=payload,
            authorization_header=authorization,
            claimed_agent_id=x_agent_id,
            trace_id=x_trace_id,
            idempotency_key=idempotency_key,
            delegation_token=x_delegation_token,
        )
        if result.status == "PENDING":
            response.status_code = status.HTTP_202_ACCEPTED
        if result.idempotency_replayed:
            response.headers["X-Idempotency-Replayed"] = "true"
        return result

    @application.post(
        "/api/v1/gateway/delegations",
        response_model=DelegationIssueResponse,
        status_code=status.HTTP_201_CREATED,
        tags=["gateway"],
    )
    async def gateway_issue_delegation(
        payload: DelegationIssueRequest,
        session: SessionDep,
        authorization: Annotated[str | None, Header(alias="Authorization")] = None,
        x_agent_id: Annotated[str | None, Header(alias="X-Agent-ID")] = None,
        x_trace_id: Annotated[str | None, Header(alias="X-Trace-ID")] = None,
        x_delegation_token: Annotated[str | None, Header(alias="X-Delegation-Token")] = None,
    ) -> DelegationIssueResponse:
        return await gateway_service.issue_delegation(
            session,
            request=payload,
            authorization_header=authorization,
            claimed_agent_id=x_agent_id,
            incoming_delegation_token=x_delegation_token,
            trace_id=x_trace_id,
        )

    @application.get(
        "/api/v1/gateway/approvals/{approval_id}",
        response_model=GatewayApprovalStatusResponse,
        tags=["gateway"],
    )
    async def gateway_poll_approval(
        approval_id: uuid.UUID,
        session: SessionDep,
        authorization: Annotated[str | None, Header(alias="Authorization")] = None,
        x_agent_id: Annotated[str | None, Header(alias="X-Agent-ID")] = None,
    ) -> GatewayApprovalStatusResponse:
        auth_agent = await verify_agent_credentials(
            session,
            authorization_header=authorization,
            claimed_agent_id=x_agent_id,
            settings=resolved_settings,
        )
        approval = await approval_service.get_approval(
            session,
            approval_id=approval_id,
            owning_agent_id=auth_agent.agent.id,
        )
        return GatewayApprovalStatusResponse(
            id=approval.id,
            trace_id=approval.trace_id,
            run_id=approval.run_id,
            tool_name=approval.tool_name,
            tool_version=approval.tool_version,
            status=approval.status,
            binding_sha256=approval.binding_sha256,
            expires_at=approval.expires_at,
            decided_at=approval.decided_at,
            execution_result_redacted=(
                dict(approval.execution_result_redacted)
                if approval.execution_result_redacted is not None
                else None
            ),
            execution_error=approval.execution_error,
        )

    # --------------------------------------------------------------------------
    # Agent Identity & Key Lifecycle Routes
    # --------------------------------------------------------------------------

    @application.post(
        "/api/v1/agents",
        response_model=CreateAgentResponse,
        status_code=status.HTTP_201_CREATED,
        tags=["agents"],
    )
    async def create_agent(
        payload: CreateAgentRequest,
        session: SessionDep,
        principal: OperatorDep,
    ) -> CreateAgentResponse:
        env_tag = "test" if resolved_settings.app_env == "test" else "live"
        generated = generate_agent_key(
            pepper=resolved_settings.agent_key_pepper.get_secret_value(),
            env_tag=env_tag,
        )
        expires_at = (
            datetime.now(UTC) + timedelta(hours=payload.key_expires_in_hours)
            if payload.key_expires_in_hours is not None
            else None
        )

        agent = Agent(
            name=payload.name,
            description=payload.description,
            roles=list(payload.roles),
            allowed_tools=list(payload.allowed_tools),
            rate_limits=dict(payload.rate_limits),
            token_budget=dict(payload.token_budget),
            status="active",
        )
        key_record = AgentKey(
            agent=agent,
            key_prefix=generated.key_prefix,
            key_hmac=generated.key_hmac,
            label=payload.key_label,
            expires_at=expires_at,
        )
        session.add(agent)
        session.add(key_record)

        try:
            await session.flush()
            await audit_service.append_event(
                session,
                trace_id=uuid.uuid4().hex,
                event_type="AGENT_CREATED",
                decision="ALLOW",
                outcome="SUCCESS",
                agent_id=agent.id,
                actor_id=principal.actor_id,
                matched_rule_ids=["ADMIN_AGENT_PROVISIONING"],
                payload={
                    "agent_name": agent.name,
                    "roles": agent.roles,
                    "allowed_tools": agent.allowed_tools,
                    "key_prefix": key_record.key_prefix,
                },
            )
            await session.commit()
        except IntegrityError as exc:
            await session.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Agent with name {payload.name!r} already exists",
            ) from exc

        loaded = await session.execute(
            select(Agent).options(selectinload(Agent.keys)).where(Agent.id == agent.id)
        )
        created_agent = loaded.scalar_one()
        return CreateAgentResponse(
            agent=_to_agent_response(created_agent),
            key_id=key_record.id,
            key_prefix=key_record.key_prefix,
            initial_api_key=generated.raw_key,
        )

    @application.get("/api/v1/agents", response_model=list[AgentResponse], tags=["agents"])
    async def list_agents(session: SessionDep, _principal: ViewerDep) -> list[AgentResponse]:
        result = await session.execute(
            select(Agent).options(selectinload(Agent.keys)).order_by(Agent.created_at.desc())
        )
        return [_to_agent_response(agent) for agent in result.scalars().all()]

    @application.post(
        "/api/v1/agents/{agent_id}/keys/rotate",
        response_model=RotateAgentKeyResponse,
        status_code=status.HTTP_201_CREATED,
        tags=["agents"],
    )
    async def rotate_agent_key(
        agent_id: uuid.UUID,
        payload: RotateAgentKeyRequest,
        session: SessionDep,
        principal: OperatorDep,
    ) -> RotateAgentKeyResponse:
        res = await session.execute(
            select(Agent).options(selectinload(Agent.keys)).where(Agent.id == agent_id)
        )
        agent = res.scalar_one_or_none()
        if agent is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")

        now = datetime.now(UTC)
        revoked_count = 0
        if payload.revoke_existing:
            for existing_key in agent.keys:
                if existing_key.revoked_at is None:
                    existing_key.revoked_at = now
                    revoked_count += 1

        env_tag = "test" if resolved_settings.app_env == "test" else "live"
        generated = generate_agent_key(
            pepper=resolved_settings.agent_key_pepper.get_secret_value(),
            env_tag=env_tag,
        )
        expires_at = (
            now + timedelta(hours=payload.expires_in_hours)
            if payload.expires_in_hours is not None
            else None
        )
        new_key = AgentKey(
            agent_id=agent.id,
            key_prefix=generated.key_prefix,
            key_hmac=generated.key_hmac,
            label=payload.label,
            expires_at=expires_at,
        )
        session.add(new_key)
        await session.flush()

        await audit_service.append_event(
            session,
            trace_id=uuid.uuid4().hex,
            event_type="AGENT_KEY_ROTATED",
            decision="ALLOW",
            outcome="SUCCESS",
            agent_id=agent.id,
            actor_id=principal.actor_id,
            matched_rule_ids=["ADMIN_KEY_ROTATION"],
            payload={
                "new_key_id": str(new_key.id),
                "new_key_prefix": new_key.key_prefix,
                "revoked_previous_count": revoked_count,
            },
        )
        await session.commit()

        return RotateAgentKeyResponse(
            agent_id=agent.id,
            key_id=new_key.id,
            key_prefix=new_key.key_prefix,
            label=new_key.label,
            expires_at=new_key.expires_at,
            revoked_previous_count=revoked_count,
            api_key=generated.raw_key,
        )

    @application.patch(
        "/api/v1/agents/{agent_id}/status",
        response_model=AgentResponse,
        tags=["agents"],
    )
    async def update_agent_status(
        agent_id: uuid.UUID,
        payload: UpdateAgentStatusRequest,
        session: SessionDep,
        principal: SecurityAdminDep,
    ) -> AgentResponse:
        res = await session.execute(
            select(Agent).options(selectinload(Agent.keys)).where(Agent.id == agent_id)
        )
        agent = res.scalar_one_or_none()
        if agent is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")

        previous = agent.status
        agent.status = payload.status
        await session.flush()
        await audit_service.append_event(
            session,
            trace_id=uuid.uuid4().hex,
            event_type="AGENT_STATUS_UPDATED",
            decision="ALLOW",
            outcome="SUCCESS",
            agent_id=agent.id,
            actor_id=principal.actor_id,
            matched_rule_ids=["RBAC_SECURITY_ADMIN"],
            payload={"previous_status": previous, "new_status": payload.status},
        )
        await session.commit()
        return _to_agent_response(agent)

    @application.post(
        "/api/v1/agents/{agent_id}/quarantine/release",
        response_model=AgentResponse,
        tags=["agents"],
    )
    async def release_agent_quarantine(
        agent_id: uuid.UUID,
        payload: QuarantineReleaseRequest,
        session: SessionDep,
        principal: SecurityAdminDep,
    ) -> AgentResponse:
        res = await session.execute(
            select(Agent).options(selectinload(Agent.keys)).where(Agent.id == agent_id)
        )
        agent = res.scalar_one_or_none()
        if agent is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")
        if agent.status != "suspended":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Agent is not currently quarantined/suspended",
            )

        agent.status = "active"
        await session.flush()
        await audit_service.append_event(
            session,
            trace_id=uuid.uuid4().hex,
            event_type="QUARANTINE_RELEASED",
            decision="ALLOW",
            outcome="SUCCESS",
            agent_id=agent.id,
            actor_id=principal.actor_id,
            matched_rule_ids=["RBAC_SECURITY_ADMIN", "RULE_QUARANTINE_RELEASED_AUDITED"],
            payload={
                "agent_name": agent.name,
                "previous_status": "suspended",
                "new_status": "active",
                "reason": payload.reason.strip(),
            },
        )
        await session.commit()
        return _to_agent_response(agent)

    @application.post(
        "/api/v1/agents/{agent_id}/contain",
        response_model=AgentContainResponse,
        tags=["agents"],
    )
    async def contain_agent(
        agent_id: uuid.UUID,
        payload: AgentContainRequest,
        session: SessionDep,
        principal: SecurityAdminDep,
    ) -> AgentContainResponse:
        """Atomic SOC emergency containment: suspend, revoke all keys, reject pending approvals."""
        res = await session.execute(
            select(Agent).options(selectinload(Agent.keys)).where(Agent.id == agent_id)
        )
        agent = res.scalar_one_or_none()
        if agent is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")

        now = datetime.now(UTC)
        trace_id = uuid.uuid4().hex
        reason = payload.reason.strip()
        previous_status = agent.status

        agent.status = "suspended"

        revoked_keys_count = 0
        for key_row in agent.keys:
            if key_row.revoked_at is None:
                key_row.revoked_at = now
                revoked_keys_count += 1

        approvals_res = await session.execute(
            select(Approval).where(
                Approval.agent_id == agent.id,
                Approval.status.in_(("PENDING", "APPROVED")),
            )
        )
        pending_approvals = list(approvals_res.scalars().all())
        rejected_approvals_count = 0
        for approval_row in pending_approvals:
            approval_row.status = "REJECTED"
            approval_row.decided_by = principal.actor_id
            approval_row.decided_by_email = principal.email
            approval_row.decided_at = now
            approval_row.decision_note = f"Auto-rejected by SOC emergency containment: {reason}"
            rejected_approvals_count += 1

        await session.flush()
        details: dict[str, Any] = {
            "agent_name": agent.name,
            "previous_status": previous_status,
            "new_status": "suspended",
            "revoked_keys_count": revoked_keys_count,
            "rejected_approvals_count": rejected_approvals_count,
            "reason": reason,
        }
        await audit_service.append_event(
            session,
            trace_id=trace_id,
            event_type="AGENT_EMERGENCY_CONTAINED",
            decision="DENY",
            outcome="CONTAINED",
            agent_id=agent.id,
            actor_id=principal.actor_id,
            matched_rule_ids=["RBAC_SECURITY_ADMIN", "RULE_EMERGENCY_AGENT_CONTAINMENT"],
            payload=details,
        )
        await session.commit()
        resolved_metrics.record_emergency_containment()

        # Best-effort redacted security alert dispatch (never rolls back containment)
        try:
            await resolved_notifier.dispatch_security_alert(
                SecurityAlertEvent(
                    event_type="AGENT_EMERGENCY_CONTAINED",
                    severity="critical",
                    trace_id=trace_id,
                    agent_id=str(agent.id),
                    agent_name=agent.name,
                    matched_rule_ids=["RBAC_SECURITY_ADMIN", "RULE_EMERGENCY_AGENT_CONTAINMENT"],
                    summary=(
                        f"SOC emergency containment executed on '{agent.name}': suspended, "
                        f"{revoked_keys_count} key(s) revoked, "
                        f"{rejected_approvals_count} approval(s) rejected"
                    ),
                    details=details,
                    triggered_at=now,
                    incidents_url=resolved_notifier.build_incidents_url(),
                )
            )
        except Exception as exc:
            logger.warning("Emergency containment security alert failed (%s)", type(exc).__name__)

        return AgentContainResponse(
            agent=_to_agent_response(agent),
            previous_status=previous_status,
            revoked_keys_count=revoked_keys_count,
            rejected_approvals_count=rejected_approvals_count,
            reason=reason,
            trace_id=trace_id,
        )

    @application.patch(
        "/api/v1/agents/{agent_id}/permissions",
        response_model=AgentResponse,
        tags=["agents"],
    )
    async def update_agent_permissions(
        agent_id: uuid.UUID,
        payload: UpdateAgentPermissionsRequest,
        session: SessionDep,
        principal: SecurityAdminDep,
    ) -> AgentResponse:
        """Update an agent's least-privilege roles, tool allowlist, and rate/token quotas."""
        if (
            payload.roles is None
            and payload.allowed_tools is None
            and payload.rate_limits is None
            and payload.token_budget is None
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Provide at least one governance field to update",
            )

        res = await session.execute(
            select(Agent).options(selectinload(Agent.keys)).where(Agent.id == agent_id)
        )
        agent = res.scalar_one_or_none()
        if agent is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")

        if payload.allowed_tools is not None:
            tools_res = await session.execute(select(Tool.name))
            known_tools = set(tools_res.scalars().all())
            unknown = sorted({t for t in payload.allowed_tools if t not in known_tools})
            if unknown:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"Unknown tool(s) in allowed_tools: {', '.join(unknown)}",
                )

        for field_name, mapping in (
            ("rate_limits", payload.rate_limits),
            ("token_budget", payload.token_budget),
        ):
            if mapping is not None:
                for k, v in mapping.items():
                    if v <= 0:
                        raise HTTPException(
                            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                            detail=f"{field_name}.{k} must be a positive integer",
                        )

        before_state = {
            "roles": list(agent.roles),
            "allowed_tools": list(agent.allowed_tools),
            "rate_limits": dict(agent.rate_limits),
            "token_budget": dict(agent.token_budget),
        }

        if payload.roles is not None:
            agent.roles = sorted({r.strip() for r in payload.roles if r.strip()})
        if payload.allowed_tools is not None:
            agent.allowed_tools = sorted({t.strip() for t in payload.allowed_tools if t.strip()})
        if payload.rate_limits is not None:
            agent.rate_limits = dict(payload.rate_limits)
        if payload.token_budget is not None:
            agent.token_budget = dict(payload.token_budget)

        after_state = {
            "roles": list(agent.roles),
            "allowed_tools": list(agent.allowed_tools),
            "rate_limits": dict(agent.rate_limits),
            "token_budget": dict(agent.token_budget),
        }

        await session.flush()
        await audit_service.append_event(
            session,
            trace_id=uuid.uuid4().hex,
            event_type="AGENT_PERMISSIONS_UPDATED",
            decision="ALLOW",
            outcome="SUCCESS",
            agent_id=agent.id,
            actor_id=principal.actor_id,
            matched_rule_ids=["RBAC_SECURITY_ADMIN", "RULE_LEAST_PRIVILEGE_UPDATED"],
            payload={
                "agent_name": agent.name,
                "reason": payload.reason.strip(),
                "before": before_state,
                "after": after_state,
            },
        )
        await session.commit()
        return _to_agent_response(agent)

    @application.post(
        "/api/v1/agents/{agent_id}/keys/{key_id}/revoke",
        response_model=AgentKeySummary,
        tags=["agents"],
    )
    async def revoke_agent_key(
        agent_id: uuid.UUID,
        key_id: uuid.UUID,
        session: SessionDep,
        principal: OperatorDep,
    ) -> AgentKeySummary:
        result = await session.execute(
            select(AgentKey).where(AgentKey.id == key_id, AgentKey.agent_id == agent_id)
        )
        key_record = result.scalar_one_or_none()
        if key_record is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent key not found")

        if key_record.revoked_at is None:
            key_record.revoked_at = datetime.now(UTC)
            await audit_service.append_event(
                session,
                trace_id=uuid.uuid4().hex,
                event_type="AGENT_KEY_REVOKED",
                decision="ALLOW",
                outcome="SUCCESS",
                agent_id=agent_id,
                actor_id=principal.actor_id,
                matched_rule_ids=["ADMIN_KEY_REVOCATION"],
                payload={"key_id": str(key_id), "key_prefix": key_record.key_prefix},
            )
            await session.commit()

        return AgentKeySummary(
            id=key_record.id,
            key_prefix=key_record.key_prefix,
            label=key_record.label,
            expires_at=key_record.expires_at,
            revoked_at=key_record.revoked_at,
            last_used_at=key_record.last_used_at,
            created_at=key_record.created_at,
        )

    # --------------------------------------------------------------------------
    # Tool Registry & Policy Lifecycle Routes
    # --------------------------------------------------------------------------

    @application.get("/api/v1/tools", response_model=list[ToolResponse], tags=["tools"])
    async def list_tools(session: SessionDep, _principal: ViewerDep) -> list[ToolResponse]:
        result = await session.execute(select(Tool).order_by(Tool.name.asc()))
        return [
            ToolResponse(
                id=t.id,
                name=t.name,
                version=t.version,
                description=t.description,
                transport=t.transport,
                risk_tier=t.risk_tier,
                side_effect_type=t.side_effect_type,
                sandbox_profile=t.sandbox_profile,
                manifest_sha256=t.manifest_sha256,
                enabled=t.enabled,
                input_schema=dict(t.input_schema),
                output_schema=dict(t.output_schema),
            )
            for t in result.scalars().all()
        ]

    @application.patch(
        "/api/v1/tools/{tool_id}/enabled",
        response_model=ToolResponse,
        tags=["tools"],
    )
    async def update_tool_enabled(
        tool_id: uuid.UUID,
        payload: UpdateToolEnabledRequest,
        session: SessionDep,
        principal: SecurityAdminDep,
    ) -> ToolResponse:
        res = await session.execute(select(Tool).where(Tool.id == tool_id))
        tool_row = res.scalar_one_or_none()
        if tool_row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tool not found")

        previous = tool_row.enabled
        tool_row.enabled = payload.enabled
        await session.flush()
        await audit_service.append_event(
            session,
            trace_id=uuid.uuid4().hex,
            event_type="TOOL_STATUS_UPDATED",
            decision="ALLOW",
            outcome="SUCCESS",
            actor_id=principal.actor_id,
            tool_name=tool_row.name,
            matched_rule_ids=["RBAC_SECURITY_ADMIN"],
            payload={"previous_enabled": previous, "new_enabled": payload.enabled},
        )
        await session.commit()
        return ToolResponse(
            id=tool_row.id,
            name=tool_row.name,
            version=tool_row.version,
            description=tool_row.description,
            transport=tool_row.transport,
            risk_tier=tool_row.risk_tier,
            side_effect_type=tool_row.side_effect_type,
            sandbox_profile=tool_row.sandbox_profile,
            manifest_sha256=tool_row.manifest_sha256,
            enabled=tool_row.enabled,
            input_schema=dict(tool_row.input_schema),
            output_schema=dict(tool_row.output_schema),
        )

    @application.post(
        "/api/v1/tools/{tool_id}/repin",
        response_model=ToolResponse,
        tags=["tools"],
    )
    async def repin_tool_manifest(
        tool_id: uuid.UUID,
        payload: RepinToolManifestRequest,
        session: SessionDep,
        principal: SecurityAdminDep,
    ) -> ToolResponse:
        """Explicitly approve and re-pin a tool manifest SHA-256 with optimistic concurrency."""
        res = await session.execute(select(Tool).where(Tool.id == tool_id))
        tool_row = res.scalar_one_or_none()
        if tool_row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tool not found")

        if not hmac.compare_digest(tool_row.manifest_sha256, payload.expected_current_sha256):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Current tool manifest SHA-256 does not match expected_current_sha256",
            )

        previous_sha256 = tool_row.manifest_sha256
        tool_row.manifest_sha256 = payload.new_manifest_sha256

        runtime_pin_synced = False
        runtime_tool = resolved_registry.get(tool_row.name)
        if isinstance(runtime_tool, GovernedMCPTool):
            runtime_tool.update_pinned_manifest(payload.new_manifest_sha256)
            runtime_pin_synced = True

        await session.flush()
        await audit_service.append_event(
            session,
            trace_id=uuid.uuid4().hex,
            event_type="TOOL_MANIFEST_REPINNED",
            decision="ALLOW",
            outcome="SUCCESS",
            actor_id=principal.actor_id,
            tool_name=tool_row.name,
            matched_rule_ids=["RBAC_SECURITY_ADMIN", "RULE_TOOL_MANIFEST_REPINNED"],
            payload={
                "tool_id": str(tool_row.id),
                "previous_manifest_sha256": previous_sha256,
                "new_manifest_sha256": payload.new_manifest_sha256,
                "runtime_pin_synced": runtime_pin_synced,
                "reason": payload.reason.strip(),
            },
        )
        await session.commit()
        return ToolResponse(
            id=tool_row.id,
            name=tool_row.name,
            version=tool_row.version,
            description=tool_row.description,
            transport=tool_row.transport,
            risk_tier=tool_row.risk_tier,
            side_effect_type=tool_row.side_effect_type,
            sandbox_profile=tool_row.sandbox_profile,
            manifest_sha256=tool_row.manifest_sha256,
            enabled=tool_row.enabled,
            input_schema=dict(tool_row.input_schema),
            output_schema=dict(tool_row.output_schema),
        )

    @application.get(
        "/api/v1/policies",
        response_model=list[PolicyVersionResponse],
        tags=["policies"],
    )
    async def list_policies(
        session: SessionDep,
        _principal: ViewerDep,
    ) -> list[PolicyVersionResponse]:
        versions = await policy_service.list_versions(session)
        return [_to_policy_response(v) for v in versions]

    @application.get(
        "/api/v1/policies/active",
        response_model=PolicyVersionResponse,
        tags=["policies"],
    )
    async def get_active_policy(
        session: SessionDep,
        _principal: ViewerDep,
    ) -> PolicyVersionResponse:
        active = await policy_service.get_active_version(session)
        if active is None:
            raise PolicyNotFoundError("No active policy version exists")
        return _to_policy_response(active)

    @application.post(
        "/api/v1/policies",
        response_model=PolicyVersionResponse,
        status_code=status.HTTP_201_CREATED,
        tags=["policies"],
    )
    async def create_policy_draft(
        payload: CreatePolicyDraftRequest,
        session: SessionDep,
        principal: OperatorDep,
    ) -> PolicyVersionResponse:
        draft = await policy_service.create_draft(
            session,
            name=payload.name,
            description=payload.description,
            rego_source=payload.rego_source,
            actor_id=principal.actor_id,
        )
        return _to_policy_response(draft)

    @application.post(
        "/api/v1/policies/{policy_id}/activate",
        response_model=PolicyVersionResponse,
        tags=["policies"],
    )
    async def activate_policy(
        policy_id: uuid.UUID,
        session: SessionDep,
        principal: SecurityAdminDep,
    ) -> PolicyVersionResponse:
        activated = await policy_service.activate_version(
            session,
            policy_id=policy_id,
            actor_id=principal.actor_id,
        )
        return _to_policy_response(activated)

    @application.post(
        "/api/v1/policies/simulate",
        response_model=PolicySimulateResponse,
        tags=["policies"],
    )
    async def simulate_policy(
        payload: PolicySimulateRequest,
        session: SessionDep,
        _principal: OperatorDep,
    ) -> PolicySimulateResponse:
        agent_res = await session.execute(select(Agent).where(Agent.id == payload.agent_id))
        agent = agent_res.scalar_one_or_none()
        if agent is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")

        tool_res = await session.execute(select(Tool).where(Tool.name == payload.tool_name))
        tool = tool_res.scalar_one_or_none()
        if tool is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tool not found")

        try:
            canonical_str = canonicalize_json(
                payload.arguments,
                max_depth=resolved_settings.max_json_depth,
                max_payload_bytes=resolved_settings.max_payload_bytes,
            )
            canonical_args: dict[str, Any] = json.loads(canonical_str)
            args_sha256 = canonical_sha256(
                canonical_args,
                max_depth=resolved_settings.max_json_depth,
                max_payload_bytes=resolved_settings.max_payload_bytes,
            )
        except CanonicalizationError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc

        delegation_ctx: DelegationPolicyContext | None = None
        if payload.delegation_parent_agent_id is not None:
            parent_res = await session.execute(
                select(Agent).where(Agent.id == payload.delegation_parent_agent_id)
            )
            parent_agent = parent_res.scalar_one_or_none()
            if parent_agent is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Delegation parent agent not found",
                )
            delegation_ctx = DelegationPolicyContext(
                parent_agent_id=str(parent_agent.id),
                parent_agent_name=parent_agent.name,
                delegation_depth=payload.delegation_depth,
                max_depth=resolved_settings.delegation_max_depth,
                chain_agent_ids=[str(parent_agent.id)],
                parent_roles=list(parent_agent.roles),
                parent_allowed_tools=list(parent_agent.allowed_tools),
            )

        policy_input = PolicyInput(
            request_id=f"sim_{uuid.uuid4().hex[:12]}",
            trace_id=f"sim_{uuid.uuid4().hex[:12]}",
            timestamp=datetime.now(UTC),
            agent=AgentPolicySubject(
                id=str(agent.id),
                name=agent.name,
                roles=list(agent.roles),
                allowed_tools=list(agent.allowed_tools),
                status=agent.status,
            ),
            tool=ToolPolicyResource(
                id=str(tool.id),
                name=tool.name,
                version=tool.version,
                risk_tier=tool.risk_tier,
                side_effect_type=tool.side_effect_type,
                transport=tool.transport,
                enabled=tool.enabled,
            ),
            canonical_args=canonical_args,
            canonical_args_sha256=args_sha256,
            session_taint_labels=list(payload.session_taint_labels),
            acting_user_id=payload.acting_user_id,
            delegation=delegation_ctx,
        )

        sim = await policy_service.simulate(
            session,
            policy_input=policy_input,
            policy_version_id=payload.policy_version_id,
            rego_source=payload.rego_source,
        )
        return PolicySimulateResponse(
            decision=sim.decision,
            evaluated_source=sim.evaluated_source,
            latency_ms=sim.latency_ms,
        )

    @application.post(
        "/api/v1/policies/verify-guardrails",
        response_model=PolicyGuardrailsReport,
        tags=["policies"],
    )
    async def verify_policy_guardrails(
        payload: PolicyGuardrailsRequest,
        session: SessionDep,
        _principal: ViewerDep,
    ) -> PolicyGuardrailsReport:
        """Run the 8-case deterministic pre-activation Rego security guardrail suite."""
        return await run_policy_guardrails(
            session,
            policy_service=policy_service,
            policy_version_id=payload.policy_version_id,
            rego_source=payload.rego_source,
        )

    # --------------------------------------------------------------------------
    # Tamper-Evident Audit & Signed Checkpoint Routes
    # --------------------------------------------------------------------------

    @application.get("/api/v1/audit/logs", response_model=list[AuditLogResponse], tags=["audit"])
    async def list_audit_logs(
        session: SessionDep,
        _principal: ViewerDep,
        agent_id: uuid.UUID | None = None,
        event_type: str | None = None,
        tool_name: str | None = None,
        trace_id: str | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ) -> list[AuditLogResponse]:
        stmt = select(AuditLog).order_by(desc(AuditLog.seq_id)).limit(limit)
        if agent_id is not None:
            stmt = stmt.where(AuditLog.agent_id == agent_id)
        if event_type is not None:
            stmt = stmt.where(AuditLog.event_type == event_type)
        if tool_name is not None:
            stmt = stmt.where(AuditLog.tool_name == tool_name)
        if trace_id is not None:
            stmt = stmt.where(AuditLog.trace_id == trace_id)
        result = await session.execute(stmt)
        return [
            AuditLogResponse(
                seq_id=row.seq_id,
                id=row.id,
                timestamp=row.timestamp,
                trace_id=row.trace_id,
                event_type=row.event_type,
                agent_id=row.agent_id,
                actor_id=row.actor_id,
                tool_name=row.tool_name,
                decision=row.decision,
                policy_version_id=row.policy_version_id,
                matched_rule_ids=list(row.matched_rule_ids),
                redacted_payload=dict(row.redacted_payload),
                outcome=row.outcome,
                prev_hash=row.prev_hash,
                entry_hash=row.entry_hash,
            )
            for row in result.scalars().all()
        ]

    @application.get("/api/v1/audit/verify", response_model=AuditVerifyResponse, tags=["audit"])
    async def verify_audit_chain(
        session: SessionDep,
        _principal: ViewerDep,
    ) -> AuditVerifyResponse:
        verification = await audit_service.verify_chain(
            session,
            signing_key=resolved_settings.audit_signing_key.get_secret_value(),
        )
        return AuditVerifyResponse(
            valid=verification.valid,
            checked_count=verification.checked_count,
            last_seq_id=verification.last_seq_id,
            head_hash=verification.head_hash,
            first_broken_seq_id=verification.first_broken_seq_id,
            reason=verification.reason,
            checkpoints_checked=verification.checkpoints_checked,
            checkpoints_valid=verification.checkpoints_valid,
        )

    @application.post(
        "/api/v1/audit/checkpoints",
        response_model=AuditCheckpointResponse,
        status_code=status.HTTP_201_CREATED,
        tags=["audit"],
    )
    async def create_audit_checkpoint(
        session: SessionDep,
        principal: SecurityAdminDep,
    ) -> AuditCheckpointResponse:
        try:
            cp = await audit_service.create_checkpoint(
                session,
                actor_id=principal.actor_id,
                signing_key=resolved_settings.audit_signing_key.get_secret_value(),
                key_id=resolved_settings.crypto_key_id,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

        return AuditCheckpointResponse(
            id=cp.id,
            through_seq_id=cp.through_seq_id,
            chain_head_hash=cp.chain_head_hash,
            key_id=cp.key_id,
            signature_hmac=cp.signature_hmac,
            created_by=cp.created_by,
            created_at=cp.created_at,
        )

    @application.get(
        "/api/v1/audit/checkpoints",
        response_model=list[AuditCheckpointResponse],
        tags=["audit"],
    )
    async def list_audit_checkpoints(
        session: SessionDep,
        _principal: ViewerDep,
    ) -> list[AuditCheckpointResponse]:
        cps = await audit_service.list_checkpoints(session)
        return [
            AuditCheckpointResponse(
                id=cp.id,
                through_seq_id=cp.through_seq_id,
                chain_head_hash=cp.chain_head_hash,
                key_id=cp.key_id,
                signature_hmac=cp.signature_hmac,
                created_by=cp.created_by,
                created_at=cp.created_at,
            )
            for cp in cps
        ]

    # --------------------------------------------------------------------------
    # Human-in-the-Loop (HITL) Approval Queue Routes
    # --------------------------------------------------------------------------

    @application.get(
        "/api/v1/approvals",
        response_model=list[ApprovalResponse],
        tags=["approvals"],
    )
    async def list_approvals(
        session: SessionDep,
        _principal: ViewerDep,
        status_filter: Annotated[str | None, Query(alias="status", max_length=24)] = None,
        agent_id: Annotated[uuid.UUID | None, Query()] = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 100,
    ) -> list[ApprovalResponse]:
        rows = await approval_service.list_approvals(
            session,
            status_filter=status_filter,
            agent_id=agent_id,
            limit=limit,
        )
        return [_to_approval_response(row) for row in rows]

    @application.get(
        "/api/v1/approvals/{approval_id}",
        response_model=ApprovalResponse,
        tags=["approvals"],
    )
    async def get_approval_detail(
        approval_id: uuid.UUID,
        session: SessionDep,
        _principal: ViewerDep,
    ) -> ApprovalResponse:
        row = await approval_service.get_approval(session, approval_id=approval_id)
        return _to_approval_response(row)

    @application.post(
        "/api/v1/approvals/{approval_id}/decide",
        response_model=ApprovalResponse,
        tags=["approvals"],
    )
    async def decide_approval(
        approval_id: uuid.UUID,
        payload: DecideApprovalRequest,
        session: SessionDep,
        principal: ApproverDep,
    ) -> ApprovalResponse:
        updated = await approval_service.decide_approval(
            session,
            approval_id=approval_id,
            decision=payload.decision,
            note=payload.note,
            principal=principal,
        )
        return _to_approval_response(updated)

    application.include_router(build_console_router())

    return application


app = create_app()
