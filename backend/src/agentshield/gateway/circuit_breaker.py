"""Deterministic sliding-window denial-burst anomaly detector and agent circuit breaker (T-05).

When a single authenticated agent triggers >= anomaly_denial_burst_threshold security denials
within anomaly_denial_window_seconds, the Control Plane automatically suspends the agent
(status='suspended'), records a CRITICAL AGENT_CIRCUIT_BREAKER_TRIPPED audit event (visible
immediately in /incidents and the live SSE stream), dispatches a redacted security alert via
NotificationDispatcher, and blocks subsequent invocations until a security_admin releases
quarantine.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from agentshield.audit.service import AuditService
from agentshield.config.settings import Settings
from agentshield.db.models import Agent, AuditLog
from agentshield.notifications.dispatcher import NotificationDispatcher, SecurityAlertEvent
from agentshield.telemetry.metrics import MetricsCollector

logger = logging.getLogger(__name__)

BREAKER_DENIAL_EVENT_TYPES: tuple[str, ...] = (
    "POLICY_DENIED",
    "TOOL_DENIED",
    "TOOL_MANIFEST_MISMATCH",
    "SSRF_BLOCKED",
    "SQL_VALIDATION_DENIED",
    "MCP_MANIFEST_MISMATCH",
    "RUN_HIJACK_DENIED",
    "DELEGATION_DENIED",
    "CREDENTIAL_SCOPE_DENIED",
    "VALIDATION_DENIED",
    "IDEMPOTENCY_CONFLICT",
)


class DenialCircuitBreaker:
    """Deterministic sliding-window circuit breaker auto-quarantining anomalous agents."""

    def __init__(
        self,
        settings: Settings,
        *,
        notification_dispatcher: NotificationDispatcher | None = None,
        metrics: MetricsCollector | None = None,
    ) -> None:
        self._settings = settings
        self._notifier = notification_dispatcher
        self._metrics = metrics

    async def evaluate_and_maybe_trip(
        self,
        session: AsyncSession,
        *,
        agent: Agent,
        trigger_event_type: str,
        trace_id: str,
        audit_service: AuditService,
    ) -> bool:
        """Count recent security denials for agent; suspend, audit, and alert if breached."""
        if not self._settings.anomaly_circuit_breaker_enabled:
            return False
        if trigger_event_type not in BREAKER_DENIAL_EVENT_TYPES:
            return False
        if agent.status != "active":
            return False

        now = datetime.now(UTC)
        cutoff = now - timedelta(seconds=self._settings.anomaly_denial_window_seconds)
        count_stmt = select(func.count(AuditLog.seq_id)).where(
            AuditLog.agent_id == agent.id,
            AuditLog.timestamp >= cutoff,
            AuditLog.event_type.in_(BREAKER_DENIAL_EVENT_TYPES),
        )
        recent_denials = int((await session.execute(count_stmt)).scalar_one())

        if recent_denials < self._settings.anomaly_denial_burst_threshold:
            return False

        agent.status = "suspended"
        await session.flush()
        details = {
            "agent_name": agent.name,
            "trigger_event_type": trigger_event_type,
            "recent_denials": recent_denials,
            "threshold": self._settings.anomaly_denial_burst_threshold,
            "window_seconds": self._settings.anomaly_denial_window_seconds,
            "action_taken": "agent_suspended",
        }
        await audit_service.append_event(
            session,
            trace_id=trace_id,
            event_type="AGENT_CIRCUIT_BREAKER_TRIPPED",
            decision="DENY",
            outcome="QUARANTINED",
            agent_id=agent.id,
            actor_id="system:circuit_breaker",
            matched_rule_ids=["RULE_ANOMALY_DENIAL_BURST_QUARANTINE"],
            payload=details,
        )
        await session.commit()
        if self._metrics is not None:
            self._metrics.record_circuit_breaker_trip()

        # Best-effort security alert dispatch (delivery failure never rolls back quarantine)
        if self._notifier is not None:
            try:
                await self._notifier.dispatch_security_alert(
                    SecurityAlertEvent(
                        event_type="AGENT_CIRCUIT_BREAKER_TRIPPED",
                        severity="critical",
                        trace_id=trace_id,
                        agent_id=str(agent.id),
                        agent_name=agent.name,
                        matched_rule_ids=["RULE_ANOMALY_DENIAL_BURST_QUARANTINE"],
                        summary=(
                            f"Agent '{agent.name}' automatically quarantined after "
                            f"{recent_denials} security denials within "
                            f"{self._settings.anomaly_denial_window_seconds}s"
                        ),
                        details=details,
                        triggered_at=now,
                        incidents_url=self._notifier.build_incidents_url(),
                    )
                )
            except Exception as exc:
                logger.warning("Circuit breaker security alert failed (%s)", type(exc).__name__)

        return True
