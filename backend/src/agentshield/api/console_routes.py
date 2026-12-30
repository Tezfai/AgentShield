"""Phase 6 Enterprise Console API routes: Incidents, Traces, SSE Stream, Audit Export, Config."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import uuid
from collections import Counter, OrderedDict
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, cast

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import StreamingResponse
from sqlalchemy import desc, select

from agentshield import __version__
from agentshield.api.deps import SessionDep, ViewerDep
from agentshield.api.schemas import (
    BenchmarkRunResponse,
    IncidentsSummaryResponse,
    RuleHitCount,
    SecurityIncidentItem,
    SystemConfigResponse,
    TraceEventStage,
    TraceSummaryResponse,
)
from agentshield.audit.service import GENESIS_HASH, AuditService
from agentshield.audit.verifier import (
    AuditProofBundle,
    AuditProofCheckpoint,
    AuditProofEntry,
    compute_proof_bundle_sha256,
    verify_audit_proof_bundle,
)
from agentshield.config.settings import Settings
from agentshield.credentials.broker import CredentialBroker
from agentshield.db.models import AuditCheckpoint, AuditLog, BenchmarkRun, ExecutionRun
from agentshield.db.session import DatabaseManager
from agentshield.policy.opa_engine import OPAPolicyEngine
from agentshield.redaction.redactor import VALUE_PATTERNS
from agentshield.sandbox.docker_executor import DockerSandboxExecutor
from agentshield.telemetry.metrics import MetricsCollector, SLOSnapshot

INCIDENT_SEVERITY_MAP: dict[str, tuple[Literal["critical", "high", "medium"], str]] = {
    "AGENT_EMERGENCY_CONTAINED": ("critical", "SOC Emergency Agent Containment"),
    "AGENT_CIRCUIT_BREAKER_TRIPPED": ("critical", "Automated Agent Quarantine (Circuit Breaker)"),
    "DELEGATION_DENIED": ("critical", "Multi-Agent Delegation Escalation / Violation"),
    "SSRF_BLOCKED": ("critical", "SSRF / Network Pivot"),
    "MCP_MANIFEST_MISMATCH": ("critical", "MCP Rug-Pull / Tool Poisoning"),
    "RUN_HIJACK_DENIED": ("critical", "Cross-Agent Run Hijack"),
    "APPROVAL_SELF_APPROVAL_DENIED": ("critical", "Separation of Duties Violation"),
    "APPROVAL_REVALIDATION_FAILED": ("critical", "HITL Revalidation / Binding Failure"),
    "CREDENTIAL_SCOPE_DENIED": ("critical", "Unauthorized Credential Scope"),
    "AUTH_DENIED": ("high", "Agent Authentication Failure"),
    "ADMIN_LOGIN_FAILED": ("high", "Admin Login Failure"),
    "SQL_VALIDATION_DENIED": ("high", "SQL Injection / AST Violation"),
    "POLICY_DENIED": ("high", "Deterministic Policy Denial"),
    "TOOL_TIMEOUT": ("high", "Sandbox / Tool Timeout Killed"),
    "SANDBOX_UNAVAILABLE": ("high", "Sandbox Fail-Closed Outage"),
    "TOOL_DENIED": ("medium", "Unknown or Disabled Tool"),
    "VALIDATION_DENIED": ("medium", "Strict Schema / Canonicalization Error"),
    "QUOTA_EXCEEDED": ("medium", "Rate Limit / Token Budget Exceeded"),
    "IDEMPOTENCY_CONFLICT": ("medium", "Idempotency Payload Conflict"),
    "APPROVAL_REJECTED": ("medium", "Human Approver Rejection"),
}

INCIDENT_EVENT_TYPES: tuple[str, ...] = tuple(INCIDENT_SEVERITY_MAP.keys())

CSV_FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")


def neutralize_csv_cell(value: Any) -> str:
    """Neutralize leading spreadsheet formula characters (CSV injection defense)."""
    if value is None:
        return ""
    text = str(value)
    if text and text[0] in CSV_FORMULA_PREFIXES:
        return f"'{text}"
    return text


def build_console_router() -> APIRouter:
    """Create APIRouter exposing Phase 6 Enterprise Console endpoints."""
    router = APIRouter(prefix="/api/v1")

    @router.get("/incidents", response_model=IncidentsSummaryResponse, tags=["incidents"])
    async def list_security_incidents(
        session: SessionDep,
        _principal: ViewerDep,
        severity: Annotated[Literal["critical", "high", "medium"] | None, Query()] = None,
        event_type: Annotated[str | None, Query(max_length=64)] = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
    ) -> IncidentsSummaryResponse:
        stmt = (
            select(AuditLog)
            .where(AuditLog.event_type.in_(INCIDENT_EVENT_TYPES))
            .order_by(desc(AuditLog.seq_id))
            .limit(500)
        )
        if event_type:
            stmt = stmt.where(AuditLog.event_type == event_type)

        rows = list((await session.execute(stmt)).scalars().all())

        critical_count = 0
        high_count = 0
        medium_count = 0
        rule_counter: Counter[str] = Counter()
        items: list[SecurityIncidentItem] = []

        for row in rows:
            sev, category = INCIDENT_SEVERITY_MAP.get(row.event_type, ("medium", "Security Event"))
            if sev == "critical":
                critical_count += 1
            elif sev == "high":
                high_count += 1
            else:
                medium_count += 1

            for rule_id in row.matched_rule_ids:
                rule_counter[str(rule_id)] += 1

            if severity is not None and sev != severity:
                continue
            if len(items) < limit:
                items.append(
                    SecurityIncidentItem(
                        seq_id=row.seq_id,
                        id=row.id,
                        timestamp=row.timestamp,
                        trace_id=row.trace_id,
                        severity=sev,
                        category=category,
                        event_type=row.event_type,
                        actor_id=row.actor_id,
                        agent_id=row.agent_id,
                        tool_name=row.tool_name,
                        decision=row.decision,
                        outcome=row.outcome,
                        matched_rule_ids=list(row.matched_rule_ids),
                        redacted_payload=dict(row.redacted_payload),
                    )
                )

        top_rules = [
            RuleHitCount(rule_id=rule_id, count=cnt)
            for rule_id, cnt in rule_counter.most_common(8)
        ]
        return IncidentsSummaryResponse(
            total=len(rows),
            critical_count=critical_count,
            high_count=high_count,
            medium_count=medium_count,
            top_rules=top_rules,
            items=items,
        )

    @router.get("/traces", response_model=list[TraceSummaryResponse], tags=["traces"])
    async def list_execution_traces(
        session: SessionDep,
        _principal: ViewerDep,
        limit: Annotated[int, Query(ge=1, le=100)] = 40,
    ) -> list[TraceSummaryResponse]:
        # Fetch recent audit events and group into chronological per-trace waterfalls
        stmt = select(AuditLog).order_by(desc(AuditLog.seq_id)).limit(limit * 5)
        rows = list((await session.execute(stmt)).scalars().all())
        if not rows:
            return []

        grouped: OrderedDict[str, list[AuditLog]] = OrderedDict()
        for row in rows:
            grouped.setdefault(row.trace_id, []).append(row)

        run_uuids: set[uuid.UUID] = set()
        for row in rows:
            raw_run_id = row.redacted_payload.get("run_id")
            if isinstance(raw_run_id, str):
                try:
                    run_uuids.add(uuid.UUID(raw_run_id))
                except ValueError:
                    pass

        run_taints: dict[str, list[str]] = {}
        if run_uuids:
            run_res = await session.execute(
                select(ExecutionRun).where(ExecutionRun.id.in_(run_uuids))
            )
            for run in run_res.scalars().all():
                run_taints[str(run.id)] = list(run.taint_labels)

        traces: list[TraceSummaryResponse] = []
        for trace_id, group_rows in list(grouped.items())[:limit]:
            ordered = sorted(group_rows, key=lambda r: r.seq_id)
            run_id_str: str | None = None
            taints: list[str] = []
            primary_tool: str | None = None
            agent_id: uuid.UUID | None = None
            actor_id: str | None = None

            stages: list[TraceEventStage] = []
            for r in ordered:
                payload = dict(r.redacted_payload)
                if run_id_str is None and isinstance(payload.get("run_id"), str):
                    run_id_str = str(payload["run_id"])
                if primary_tool is None and r.tool_name:
                    primary_tool = r.tool_name
                if agent_id is None and r.agent_id is not None:
                    agent_id = r.agent_id
                if actor_id is None and r.actor_id:
                    actor_id = r.actor_id
                raw_latency = payload.get("latency_ms")
                latency_val = float(raw_latency) if isinstance(raw_latency, int | float) else None

                stages.append(
                    TraceEventStage(
                        seq_id=r.seq_id,
                        timestamp=r.timestamp,
                        event_type=r.event_type,
                        decision=r.decision,
                        outcome=r.outcome,
                        tool_name=r.tool_name,
                        actor_id=r.actor_id,
                        policy_version_id=r.policy_version_id,
                        matched_rule_ids=list(r.matched_rule_ids),
                        latency_ms=latency_val,
                        redacted_payload=payload,
                    )
                )

            if run_id_str and run_id_str in run_taints:
                taints = run_taints[run_id_str]
            else:
                for r in reversed(ordered):
                    raw_t = r.redacted_payload.get("session_taint_labels")
                    if isinstance(raw_t, list):
                        taints = [str(item) for item in raw_t]
                        break

            final = ordered[-1]
            traces.append(
                TraceSummaryResponse(
                    trace_id=trace_id,
                    run_id=run_id_str,
                    agent_id=agent_id,
                    actor_id=actor_id,
                    primary_tool=primary_tool,
                    final_decision=final.decision,
                    final_outcome=final.outcome,
                    session_taint_labels=taints,
                    started_at=ordered[0].timestamp,
                    ended_at=final.timestamp,
                    event_count=len(stages),
                    stages=stages,
                )
            )

        return traces

    @router.get("/stream/events", tags=["stream"])
    async def stream_audit_events(
        request: Request,
        _principal: ViewerDep,
        since_seq_id: Annotated[int | None, Query(ge=0)] = None,
        poll_interval_ms: Annotated[int, Query(ge=100, le=5000)] = 1000,
        max_events: Annotated[int | None, Query(ge=1, le=200)] = None,
    ) -> StreamingResponse:
        """Server-Sent Events (SSE) stream of newly appended pre-redacted audit events."""
        db_manager: DatabaseManager = request.app.state.db_manager

        async def event_generator() -> AsyncIterator[str]:
            last_seq: int = since_seq_id if since_seq_id is not None else 0
            if since_seq_id is None:
                async with db_manager.session_factory() as init_sess:
                    head_res = await init_sess.execute(
                        select(AuditLog.seq_id).order_by(desc(AuditLog.seq_id)).limit(1)
                    )
                    head_val = head_res.scalar_one_or_none()
                    last_seq = int(head_val) if head_val is not None else 0

            ready_payload = json.dumps(
                {"head_seq_id": last_seq, "connected_at": datetime.now(UTC).isoformat()}
            )
            yield f"event: ready\ndata: {ready_payload}\n\n"

            emitted = 0
            idle_ticks = 0
            sleep_sec = poll_interval_ms / 1000.0

            while True:
                if await request.is_disconnected():
                    break

                async with db_manager.session_factory() as poll_sess:
                    res = await poll_sess.execute(
                        select(AuditLog)
                        .where(AuditLog.seq_id > last_seq)
                        .order_by(AuditLog.seq_id.asc())
                        .limit(50)
                    )
                    new_rows = list(res.scalars().all())

                if new_rows:
                    idle_ticks = 0
                    for row in new_rows:
                        last_seq = row.seq_id
                        event_data = json.dumps(
                            {
                                "seq_id": row.seq_id,
                                "id": str(row.id),
                                "timestamp": row.timestamp.isoformat(),
                                "trace_id": row.trace_id,
                                "event_type": row.event_type,
                                "agent_id": str(row.agent_id) if row.agent_id else None,
                                "actor_id": row.actor_id,
                                "tool_name": row.tool_name,
                                "decision": row.decision,
                                "policy_version_id": row.policy_version_id,
                                "matched_rule_ids": list(row.matched_rule_ids),
                                "outcome": row.outcome,
                                "redacted_payload": dict(row.redacted_payload),
                            }
                        )
                        yield f"id: {row.seq_id}\nevent: audit_event\ndata: {event_data}\n\n"
                        emitted += 1
                        if max_events is not None and emitted >= max_events:
                            return
                else:
                    if max_events is not None and emitted >= max_events:
                        return
                    idle_ticks += 1
                    if idle_ticks * sleep_sec >= 15.0:
                        idle_ticks = 0
                        yield ": keepalive\n\n"

                await asyncio.sleep(sleep_sec)

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache, no-store",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @router.get("/audit/export", tags=["audit"])
    async def export_audit_logs(
        request: Request,
        session: SessionDep,
        _principal: ViewerDep,
        export_format: Annotated[Literal["json", "csv"], Query(alias="format")] = "json",
        event_type: Annotated[str | None, Query(max_length=64)] = None,
        tool_name: Annotated[str | None, Query(max_length=128)] = None,
        limit: Annotated[int, Query(ge=1, le=5000)] = 500,
    ) -> Response:
        """Export pre-redacted audit ledger entries in JSON or formula-safe CSV format."""
        settings: Settings = request.app.state.settings
        audit_service: AuditService = request.app.state.audit_service

        stmt = select(AuditLog).order_by(desc(AuditLog.seq_id)).limit(limit)
        if event_type:
            stmt = stmt.where(AuditLog.event_type == event_type)
        if tool_name:
            stmt = stmt.where(AuditLog.tool_name == tool_name)
        rows = list((await session.execute(stmt)).scalars().all())

        if export_format == "csv":
            buffer = io.StringIO()
            writer = csv.writer(buffer)
            writer.writerow(
                [
                    "seq_id",
                    "timestamp",
                    "trace_id",
                    "event_type",
                    "actor_id",
                    "agent_id",
                    "tool_name",
                    "decision",
                    "outcome",
                    "policy_version_id",
                    "matched_rule_ids",
                    "prev_hash",
                    "entry_hash",
                    "redacted_payload_json",
                ]
            )
            for row in rows:
                writer.writerow(
                    [
                        row.seq_id,
                        neutralize_csv_cell(row.timestamp.isoformat()),
                        neutralize_csv_cell(row.trace_id),
                        neutralize_csv_cell(row.event_type),
                        neutralize_csv_cell(row.actor_id),
                        neutralize_csv_cell(str(row.agent_id) if row.agent_id else ""),
                        neutralize_csv_cell(row.tool_name),
                        neutralize_csv_cell(row.decision),
                        neutralize_csv_cell(row.outcome),
                        neutralize_csv_cell(row.policy_version_id),
                        neutralize_csv_cell(";".join(row.matched_rule_ids)),
                        neutralize_csv_cell(row.prev_hash),
                        neutralize_csv_cell(row.entry_hash),
                        neutralize_csv_cell(
                            json.dumps(row.redacted_payload, sort_keys=True, separators=(",", ":"))
                        ),
                    ]
                )
            return Response(
                content=buffer.getvalue(),
                media_type="text/csv; charset=utf-8",
                headers={
                    "Content-Disposition": 'attachment; filename="agentshield-audit-export.csv"',
                    "Cache-Control": "no-store",
                },
            )

        chain = await audit_service.verify_chain(
            session, signing_key=settings.audit_signing_key.get_secret_value()
        )
        export_doc = {
            "exported_at": datetime.now(UTC).isoformat(),
            "count": len(rows),
            "chain_verification": {
                "valid": chain.valid,
                "checked_count": chain.checked_count,
                "head_hash": chain.head_hash,
                "checkpoints_checked": chain.checkpoints_checked,
                "checkpoints_valid": chain.checkpoints_valid,
            },
            "records": [
                {
                    "seq_id": r.seq_id,
                    "id": str(r.id),
                    "timestamp": r.timestamp.isoformat(),
                    "trace_id": r.trace_id,
                    "event_type": r.event_type,
                    "agent_id": str(r.agent_id) if r.agent_id else None,
                    "actor_id": r.actor_id,
                    "tool_name": r.tool_name,
                    "decision": r.decision,
                    "outcome": r.outcome,
                    "policy_version_id": r.policy_version_id,
                    "matched_rule_ids": list(r.matched_rule_ids),
                    "redacted_payload": dict(r.redacted_payload),
                    "prev_hash": r.prev_hash,
                    "entry_hash": r.entry_hash,
                }
                for r in rows
            ],
        }
        return Response(
            content=json.dumps(export_doc, indent=2),
            media_type="application/json",
            headers={
                "Content-Disposition": 'attachment; filename="agentshield-audit-export.json"',
                "Cache-Control": "no-store",
            },
        )

    @router.get("/audit/proof-bundle", tags=["audit"])
    async def export_audit_proof_bundle(
        request: Request,
        session: SessionDep,
        _principal: ViewerDep,
    ) -> Response:
        """Export a complete, WORM-ready cryptographic audit proof bundle verifiable offline."""
        settings: Settings = request.app.state.settings
        log_rows = list(
            (await session.execute(select(AuditLog).order_by(AuditLog.seq_id.asc())))
            .scalars()
            .all()
        )
        cp_rows = list(
            (
                await session.execute(
                    select(AuditCheckpoint).order_by(AuditCheckpoint.through_seq_id.asc())
                )
            )
            .scalars()
            .all()
        )

        entries = [
            AuditProofEntry(
                seq_id=r.seq_id,
                id=r.id,
                timestamp=r.timestamp,
                trace_id=r.trace_id,
                event_type=r.event_type,
                agent_id=r.agent_id,
                actor_id=r.actor_id,
                tool_name=r.tool_name,
                decision=r.decision,
                policy_version_id=r.policy_version_id,
                matched_rule_ids=list(r.matched_rule_ids),
                redacted_payload=dict(r.redacted_payload),
                outcome=r.outcome,
                prev_hash=r.prev_hash,
                entry_hash=r.entry_hash,
            )
            for r in log_rows
        ]
        checkpoints = [
            AuditProofCheckpoint(
                id=cp.id,
                through_seq_id=cp.through_seq_id,
                chain_head_hash=cp.chain_head_hash,
                key_id=cp.key_id,
                signature_hmac=cp.signature_hmac,
                created_by=cp.created_by,
                created_at=cp.created_at,
            )
            for cp in cp_rows
        ]

        serialized_entries = [e.model_dump(mode="json") for e in entries]
        serialized_checkpoints = [c.model_dump(mode="json") for c in checkpoints]
        bundle_digest = compute_proof_bundle_sha256(
            entries=serialized_entries,
            checkpoints=serialized_checkpoints,
        )
        head_seq_id = entries[-1].seq_id if entries else None
        head_hash = entries[-1].entry_hash if entries else GENESIS_HASH

        bundle = AuditProofBundle(
            exported_at=datetime.now(UTC),
            entries_count=len(entries),
            checkpoints_count=len(checkpoints),
            head_seq_id=head_seq_id,
            head_hash=head_hash,
            bundle_sha256=bundle_digest,
            entries=entries,
            checkpoints=checkpoints,
        )
        self_check = verify_audit_proof_bundle(
            bundle,
            signing_key=settings.audit_signing_key.get_secret_value(),
        )
        return Response(
            content=bundle.model_dump_json(indent=2),
            media_type="application/json",
            headers={
                "Content-Disposition": 'attachment; filename="agentshield-audit-proof-bundle.json"',
                "Cache-Control": "no-store",
                "X-AgentShield-Bundle-SHA256": bundle_digest,
                "X-AgentShield-Proof-Valid": "true" if self_check.valid else "false",
            },
        )

    @router.get("/benchmarks", response_model=list[BenchmarkRunResponse], tags=["benchmarks"])
    async def list_benchmark_runs(
        session: SessionDep,
        _principal: ViewerDep,
        split: Annotated[Literal["dev", "held_out"] | None, Query()] = None,
        defense_mode: Annotated[Literal["M1", "M2", "M3", "M4"] | None, Query()] = None,
    ) -> list[BenchmarkRunResponse]:
        """List persisted reproducible benchmark runs (never fabricates placeholder metrics)."""
        stmt = select(BenchmarkRun).order_by(desc(BenchmarkRun.created_at)).limit(100)
        if split is not None:
            stmt = stmt.where(BenchmarkRun.split == split)
        if defense_mode is not None:
            stmt = stmt.where(BenchmarkRun.defense_mode == defense_mode)
        rows = list((await session.execute(stmt)).scalars().all())
        return [
            BenchmarkRunResponse(
                id=row.id,
                suite_name=row.suite_name,
                split=cast(Literal["dev", "held_out"], row.split),
                defense_mode=cast(Literal["M1", "M2", "M3", "M4"], row.defense_mode),
                model_id=row.model_id,
                policy_version=row.policy_version,
                config_sha256=row.config_sha256,
                metrics_json=dict(row.metrics_json),
                artifact_path=row.artifact_path,
                created_at=row.created_at,
            )
            for row in rows
        ]

    @router.get("/system/config", response_model=SystemConfigResponse, tags=["system"])
    async def get_system_config(
        request: Request,
        _principal: ViewerDep,
    ) -> SystemConfigResponse:
        """Return strictly non-secret live Control Plane posture and configuration."""
        settings: Settings = request.app.state.settings
        policy_engine = request.app.state.policy_engine
        sandbox_executor: DockerSandboxExecutor = request.app.state.sandbox_executor
        broker: CredentialBroker = request.app.state.credential_broker

        if isinstance(policy_engine, OPAPolicyEngine):
            opa_state = "ok" if await policy_engine.health_check() else "unavailable"
        else:
            opa_state = "disabled"

        sandbox_ok = await sandbox_executor.health_check()

        resend_key = (
            settings.resend_api_key.get_secret_value().strip()
            if settings.resend_api_key is not None
            else ""
        )
        resend_ready = bool(resend_key) and not resend_key.startswith("re_REPLACE")

        return SystemConfigResponse(
            app_env=settings.app_env,
            version=__version__,
            policy_engine=settings.policy_engine,
            opa_url=settings.opa_url,
            opa_status=opa_state,
            policy_fail_closed=settings.policy_fail_closed,
            admin_auth_mode=settings.admin_auth_mode,
            allow_bootstrap_admin_token=settings.allow_bootstrap_admin_token,
            auth0_configured=bool(settings.auth0_domain and settings.auth0_audience),
            jwt_access_token_ttl_minutes=settings.jwt_access_token_ttl_minutes,
            crypto_key_id=settings.crypto_key_id,
            sandbox_python_image=settings.sandbox_python_image,
            sandbox_memory_mb=settings.sandbox_memory_mb,
            sandbox_pids_limit=settings.sandbox_pids_limit,
            sandbox_healthy=sandbox_ok,
            egress_allowed_hosts=list(settings.egress_allowed_hosts_list),
            egress_allow_http_in_non_prod=settings.egress_allow_http_in_non_prod,
            egress_max_redirects=settings.egress_max_redirects,
            notification_mode=settings.notification_mode,
            resend_configured=resend_ready,
            webhook_configured=bool(settings.webhook_url and settings.webhook_url.strip()),
            webhook_allowed_hosts=list(settings.webhook_allowed_hosts_list),
            approval_default_ttl_seconds=settings.approval_default_ttl_seconds,
            approval_ui_base_url=settings.approval_ui_base_url,
            default_max_calls_per_minute=settings.default_max_calls_per_minute,
            default_max_tokens_per_hour=settings.default_max_tokens_per_hour,
            idempotency_ttl_hours=settings.idempotency_ttl_hours,
            sql_max_rows=settings.sql_max_rows,
            sql_statement_timeout_ms=settings.sql_statement_timeout_ms,
            llm_provider=settings.llm_provider,
            openai_tracing_disabled=settings.openai_tracing_disabled,
            otel_exporter_mode=settings.otel_exporter_mode,
            otel_service_name=settings.otel_service_name,
            otel_otlp_endpoint=request.app.state.telemetry.otlp_endpoint,
            otel_redaction_enforced=request.app.state.telemetry.redaction_enforced,
            otel_allow_external_export=settings.otel_allow_external_export,
            delegation_max_depth=settings.delegation_max_depth,
            delegation_max_ttl_seconds=settings.delegation_max_ttl_seconds,
            anomaly_circuit_breaker_enabled=settings.anomaly_circuit_breaker_enabled,
            anomaly_denial_burst_threshold=settings.anomaly_denial_burst_threshold,
            anomaly_denial_window_seconds=settings.anomaly_denial_window_seconds,
            credential_broker_scopes=broker.list_scopes(),
            redaction_pattern_labels=[label for label, _ in VALUE_PATTERNS],
        )

    @router.get("/system/slo", response_model=SLOSnapshot, tags=["system"])
    async def get_system_slo(
        request: Request,
        _principal: ViewerDep,
    ) -> SLOSnapshot:
        """Return live operational SLO targets, p50/p95/p99 latencies, and decision counters."""
        metrics: MetricsCollector = request.app.state.metrics
        return metrics.slo_snapshot()

    @router.get("/metrics", tags=["system"])
    async def get_prometheus_metrics(
        request: Request,
        _principal: ViewerDep,
    ) -> Response:
        """Export bounded-cardinality Prometheus 0.0.4 metrics (authenticated Viewer+ RBAC)."""
        metrics: MetricsCollector = request.app.state.metrics
        return Response(
            content=metrics.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
            headers={"Cache-Control": "no-store"},
        )

    return router
