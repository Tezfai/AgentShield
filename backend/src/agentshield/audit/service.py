"""Append-only, hash-chained, pre-redacted audit logging and chain verification."""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import desc, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from agentshield.db.models import AuditLog
from agentshield.gateway.canonicalizer import canonicalize_json
from agentshield.redaction.redactor import RedactionPipeline

GENESIS_HASH = "0" * 64
# Fixed 64-bit PostgreSQL transaction advisory lock key for sequential audit chain appends
AUDIT_CHAIN_ADVISORY_LOCK_KEY = 724910384719283746


@dataclass(frozen=True)
class ChainVerificationResult:
    """Result of full cryptographic audit-log chain verification."""

    valid: bool
    checked_count: int
    last_seq_id: int | None
    head_hash: str
    first_broken_seq_id: int | None = None
    reason: str | None = None


def compute_audit_entry_hash(
    *,
    prev_hash: str,
    entry_id: uuid.UUID,
    timestamp: datetime,
    trace_id: str,
    event_type: str,
    agent_id: uuid.UUID | None,
    actor_id: str | None,
    tool_name: str | None,
    decision: str,
    policy_version_id: str | None,
    matched_rule_ids: list[str],
    redacted_payload: dict[str, Any],
    outcome: str,
) -> str:
    """Compute deterministic SHA-256 chain hash over canonical audit entry fields."""
    envelope = {
        "id": str(entry_id),
        "timestamp": timestamp.astimezone(UTC).isoformat(),
        "trace_id": trace_id,
        "event_type": event_type,
        "agent_id": str(agent_id) if agent_id is not None else None,
        "actor_id": actor_id,
        "tool_name": tool_name,
        "decision": decision,
        "policy_version_id": policy_version_id,
        "matched_rule_ids": matched_rule_ids,
        "redacted_payload": redacted_payload,
        "outcome": outcome,
    }
    canonical = canonicalize_json(envelope, max_payload_bytes=262144)
    material = f"{prev_hash}|{canonical}".encode()
    return hashlib.sha256(material).hexdigest()


class AuditService:
    """Appends redacted, hash-chained audit records and verifies chain integrity."""

    def __init__(self, redactor: RedactionPipeline) -> None:
        self._redactor = redactor

    async def append_event(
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
    ) -> AuditLog:
        """Append a tamper-evident audit entry inside the caller's DB transaction."""
        # Serialize chain head reads across concurrent writers using a PG transaction lock
        await session.execute(
            text("SELECT pg_advisory_xact_lock(:lock_key)"),
            {"lock_key": AUDIT_CHAIN_ADVISORY_LOCK_KEY},
        )

        prev_hash_result = await session.execute(
            select(AuditLog.entry_hash).order_by(desc(AuditLog.seq_id)).limit(1)
        )
        prev_hash = prev_hash_result.scalar_one_or_none() or GENESIS_HASH

        entry_id = uuid.uuid4()
        timestamp = datetime.now(UTC)
        rules = list(matched_rule_ids or [])
        redacted_payload_raw = self._redactor.redact_value(payload or {})
        redacted_payload: dict[str, Any] = (
            redacted_payload_raw
            if isinstance(redacted_payload_raw, dict)
            else {"value": redacted_payload_raw}
        )

        entry_hash = compute_audit_entry_hash(
            prev_hash=prev_hash,
            entry_id=entry_id,
            timestamp=timestamp,
            trace_id=trace_id,
            event_type=event_type,
            agent_id=agent_id,
            actor_id=actor_id,
            tool_name=tool_name,
            decision=decision,
            policy_version_id=policy_version_id,
            matched_rule_ids=rules,
            redacted_payload=redacted_payload,
            outcome=outcome,
        )

        record = AuditLog(
            id=entry_id,
            timestamp=timestamp,
            trace_id=trace_id,
            event_type=event_type,
            agent_id=agent_id,
            actor_id=actor_id,
            tool_name=tool_name,
            decision=decision,
            policy_version_id=policy_version_id,
            matched_rule_ids=rules,
            redacted_payload=redacted_payload,
            outcome=outcome,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        session.add(record)
        await session.flush()
        return record

    async def verify_chain(self, session: AsyncSession) -> ChainVerificationResult:
        """Recompute and verify every hash link across the entire audit_logs sequence."""
        result = await session.execute(select(AuditLog).order_by(AuditLog.seq_id.asc()))
        rows = list(result.scalars().all())

        expected_prev = GENESIS_HASH
        last_seq: int | None = None
        for row in rows:
            if row.prev_hash != expected_prev:
                return ChainVerificationResult(
                    valid=False,
                    checked_count=len(rows),
                    last_seq_id=last_seq,
                    head_hash=expected_prev,
                    first_broken_seq_id=row.seq_id,
                    reason="prev_hash linkage mismatch",
                )
            recomputed = compute_audit_entry_hash(
                prev_hash=row.prev_hash,
                entry_id=row.id,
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
            )
            if recomputed != row.entry_hash:
                return ChainVerificationResult(
                    valid=False,
                    checked_count=len(rows),
                    last_seq_id=row.seq_id,
                    head_hash=expected_prev,
                    first_broken_seq_id=row.seq_id,
                    reason="entry_hash content digest mismatch",
                )
            expected_prev = row.entry_hash
            last_seq = row.seq_id

        return ChainVerificationResult(
            valid=True,
            checked_count=len(rows),
            last_seq_id=last_seq,
            head_hash=expected_prev,
        )
