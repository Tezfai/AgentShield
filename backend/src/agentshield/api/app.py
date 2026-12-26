"""FastAPI Control Plane application factory and Phase 1-2 HTTP routes."""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import desc, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from agentshield import __version__
from agentshield.api.schemas import (
    AgentKeySummary,
    AgentResponse,
    AuditLogResponse,
    AuditVerifyResponse,
    CreateAgentRequest,
    CreateAgentResponse,
    CreatePolicyDraftRequest,
    DashboardSummaryResponse,
    ErrorResponse,
    HealthResponse,
    PolicySimulateRequest,
    PolicySimulateResponse,
    PolicyVersionResponse,
    ToolResponse,
)
from agentshield.audit.service import AuditService
from agentshield.auth.agent_auth import (
    AdminAuthError,
    generate_agent_key,
    verify_admin_bootstrap_token,
)
from agentshield.config.settings import Settings, get_settings
from agentshield.db.models import Agent, AgentKey, AuditLog, PolicyVersion, Tool
from agentshield.db.session import DatabaseManager
from agentshield.gateway.canonicalizer import (
    CanonicalizationError,
    canonical_sha256,
    canonicalize_json,
)
from agentshield.gateway.service import (
    GatewayError,
    GatewayInvokeRequest,
    GatewayInvokeResponse,
    GatewayService,
)
from agentshield.policy.interface import (
    AgentPolicySubject,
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
from agentshield.tools.builtin import create_default_tool_registry
from agentshield.tools.registry import ToolRegistry


async def get_db_session(request: Request) -> AsyncIterator[AsyncSession]:
    """Yield an async database session from the app-scoped DatabaseManager."""
    db_manager: DatabaseManager = request.app.state.db_manager
    async for sess in db_manager.session():
        yield sess


def require_admin(
    request: Request,
    x_admin_token: Annotated[str | None, Header(alias="X-Admin-Token")] = None,
) -> str:
    """Verify Phase 1-2 bootstrap admin token from request headers."""
    settings: Settings = request.app.state.settings
    return verify_admin_bootstrap_token(x_admin_token, settings)


SessionDep = Annotated[AsyncSession, Depends(get_db_session)]
AdminDep = Annotated[str, Depends(require_admin)]


def _to_agent_response(agent: Agent) -> AgentResponse:
    return AgentResponse(
        id=agent.id,
        name=agent.name,
        description=agent.description,
        roles=list(agent.roles),
        allowed_tools=list(agent.allowed_tools),
        status=agent.status,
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


def create_app(
    *,
    settings: Settings | None = None,
    policy_engine: PolicyEngine | None = None,
    tool_registry: ToolRegistry | None = None,
) -> FastAPI:
    """Create and configure a FastAPI AgentShield Control Plane instance."""
    resolved_settings = settings or get_settings()
    resolved_registry = tool_registry or create_default_tool_registry()
    resolved_policy: PolicyEngine = policy_engine or build_default_policy_engine(resolved_settings)
    redactor = RedactionPipeline(runtime_secrets=resolved_settings.registered_runtime_secrets())
    audit_service = AuditService(redactor=redactor)
    db_manager = DatabaseManager(resolved_settings)
    policy_service = PolicyService(
        settings=resolved_settings,
        policy_engine=resolved_policy,
        audit_service=audit_service,
    )
    gateway_service = GatewayService(
        settings=resolved_settings,
        tool_registry=resolved_registry,
        policy_engine=resolved_policy,
        audit_service=audit_service,
        redactor=redactor,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async with db_manager.session_factory() as init_session:
            await resolved_registry.sync_to_database(init_session)
            try:
                await policy_service.ensure_seeded_and_synced(init_session)
            except OPAEngineError:
                # Boot cleanly even if OPA is currently down; gateway will fail closed on invoke
                await init_session.rollback()
        try:
            yield
        finally:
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
    application.state.db_manager = db_manager
    application.state.tool_registry = resolved_registry
    application.state.policy_engine = resolved_policy
    application.state.policy_service = policy_service
    application.state.audit_service = audit_service
    application.state.gateway_service = gateway_service

    application.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-Agent-ID",
            "X-Admin-Token",
            "X-Trace-ID",
        ],
    )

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
        return JSONResponse(status_code=exc.status_code, content=body.model_dump(mode="json"))

    @application.exception_handler(AdminAuthError)
    async def handle_admin_auth_error(_request: Request, exc: AdminAuthError) -> JSONResponse:
        body = ErrorResponse(error_code="ADMIN_UNAUTHORIZED", message=exc.detail)
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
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

    @application.get(
        "/api/v1/dashboard/summary",
        response_model=DashboardSummaryResponse,
        tags=["dashboard"],
    )
    async def dashboard_summary(
        session: SessionDep,
        _actor_id: AdminDep,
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
                            ["POLICY_DENIED", "TOOL_DENIED", "VALIDATION_DENIED"]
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
        chain_check = await audit_service.verify_chain(session)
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
        )

    @application.post(
        "/api/v1/gateway/invoke",
        response_model=GatewayInvokeResponse,
        tags=["gateway"],
    )
    async def gateway_invoke(
        payload: GatewayInvokeRequest,
        session: SessionDep,
        authorization: Annotated[str | None, Header(alias="Authorization")] = None,
        x_agent_id: Annotated[str | None, Header(alias="X-Agent-ID")] = None,
        x_trace_id: Annotated[str | None, Header(alias="X-Trace-ID")] = None,
    ) -> GatewayInvokeResponse:
        return await gateway_service.invoke(
            session,
            request=payload,
            authorization_header=authorization,
            claimed_agent_id=x_agent_id,
            trace_id=x_trace_id,
        )

    @application.post(
        "/api/v1/agents",
        response_model=CreateAgentResponse,
        status_code=status.HTTP_201_CREATED,
        tags=["agents"],
    )
    async def create_agent(
        payload: CreateAgentRequest,
        session: SessionDep,
        actor_id: AdminDep,
    ) -> CreateAgentResponse:
        env_tag = "test" if resolved_settings.app_env == "test" else "live"
        generated = generate_agent_key(
            pepper=resolved_settings.agent_key_pepper.get_secret_value(),
            env_tag=env_tag,
        )

        agent = Agent(
            name=payload.name,
            description=payload.description,
            roles=list(payload.roles),
            allowed_tools=list(payload.allowed_tools),
            status="active",
        )
        key_record = AgentKey(
            agent=agent,
            key_prefix=generated.key_prefix,
            key_hmac=generated.key_hmac,
            label=payload.key_label,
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
                actor_id=actor_id,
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
    async def list_agents(session: SessionDep, _actor_id: AdminDep) -> list[AgentResponse]:
        result = await session.execute(
            select(Agent).options(selectinload(Agent.keys)).order_by(Agent.created_at.desc())
        )
        return [_to_agent_response(agent) for agent in result.scalars().all()]

    @application.post(
        "/api/v1/agents/{agent_id}/keys/{key_id}/revoke",
        response_model=AgentKeySummary,
        tags=["agents"],
    )
    async def revoke_agent_key(
        agent_id: uuid.UUID,
        key_id: uuid.UUID,
        session: SessionDep,
        actor_id: AdminDep,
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
                actor_id=actor_id,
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

    @application.get("/api/v1/tools", response_model=list[ToolResponse], tags=["tools"])
    async def list_tools(session: SessionDep, _actor_id: AdminDep) -> list[ToolResponse]:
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

    @application.get(
        "/api/v1/policies",
        response_model=list[PolicyVersionResponse],
        tags=["policies"],
    )
    async def list_policies(
        session: SessionDep,
        _actor_id: AdminDep,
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
        _actor_id: AdminDep,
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
        actor_id: AdminDep,
    ) -> PolicyVersionResponse:
        draft = await policy_service.create_draft(
            session,
            name=payload.name,
            description=payload.description,
            rego_source=payload.rego_source,
            actor_id=actor_id,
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
        actor_id: AdminDep,
    ) -> PolicyVersionResponse:
        activated = await policy_service.activate_version(
            session,
            policy_id=policy_id,
            actor_id=actor_id,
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
        _actor_id: AdminDep,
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
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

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

    @application.get("/api/v1/audit/logs", response_model=list[AuditLogResponse], tags=["audit"])
    async def list_audit_logs(
        session: SessionDep,
        _actor_id: AdminDep,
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
        _actor_id: AdminDep,
    ) -> AuditVerifyResponse:
        verification = await audit_service.verify_chain(session)
        return AuditVerifyResponse(
            valid=verification.valid,
            checked_count=verification.checked_count,
            last_seq_id=verification.last_seq_id,
            head_hash=verification.head_hash,
            first_broken_seq_id=verification.first_broken_seq_id,
            reason=verification.reason,
        )

    return application


app = create_app()
