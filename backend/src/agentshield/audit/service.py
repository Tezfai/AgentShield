"""Append-only, hash-chained, pre-redacted audit logging and signed checkpoint verification."""

from __future__ import annotations

import hashlib
import hmac
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import desc, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from agentshield.db.models import AuditCheckpoint, AuditLog
from agentshield.gateway.canonicalizer import canonicalize_json
from agentshield.redaction.redactor import RedactionPipeline

GENESIS_HASH = "0" * 64
# Fixed 64-bit PostgreSQL transaction advisory lock key for sequential audit chain appends
AUDIT_CHAIN_ADVISORY_LOCK_KEY = 724910384719283746


@dataclass(frozen=True)
class ChainVerificationResult:
    """Result of full cryptographic audit-log chain and signed checkpoint verification."""

    valid: bool
    checked_count: int
    last_seq_id: int | None
    head_hash: str
    first_broken_seq_id: int | None = None
    reason: str | None = None
    checkpoints_checked: int = 0
    checkpoints_valid: bool = True


def compute_checkpoint_signature(
    *,
    signing_key: str,
    key_id: str,
    through_seq_id: int,
    chain_head_hash: str,
) -> str:
    """Compute HMAC-SHA256 anchor signature over checkpoint sequence boundary and head hash."""
    material = f"{key_id}|{through_seq_id}|{chain_head_hash}".encode()
    return hmac.new(
        key=signing_key.encode("utf-8"),
        msg=material,
        digestmod=hashlib.sha256,
    ).hexdigest()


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
    """Appends redacted, hash-chained audit records and manages signed audit checkpoints."""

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

    async def create_checkpoint(
        self,
        session: AsyncSession,
        *,
        actor_id: str,
        signing_key: str,
        key_id: str,
    ) -> AuditCheckpoint:
        """Verify chain integrity and anchor the head with an HMAC-SHA256 signature."""
        verification = await self.verify_chain(session, signing_key=signing_key)
        if not verification.valid:
            raise ValueError(
                f"Cannot create checkpoint on invalid audit chain: {verification.reason}"
            )
        if verification.last_seq_id is None:
            raise ValueError("Cannot create checkpoint on an empty audit_logs table")

        existing = await session.execute(
            select(AuditCheckpoint).where(
                AuditCheckpoint.through_seq_id == verification.last_seq_id
            )
        )
        found = existing.scalar_one_or_none()
        if found is not None:
            return found

        signature = compute_checkpoint_signature(
            signing_key=signing_key,
            key_id=key_id,
            through_seq_id=verification.last_seq_id,
            chain_head_hash=verification.head_hash,
        )
        checkpoint = AuditCheckpoint(
            through_seq_id=verification.last_seq_id,
            chain_head_hash=verification.head_hash,
            key_id=key_id,
            signature_hmac=signature,
            created_by=actor_id,
        )
        session.add(checkpoint)
        await session.flush()
        await session.commit()
        return checkpoint

    async def list_checkpoints(self, session: AsyncSession) -> list[AuditCheckpoint]:
        result = await session.execute(
            select(AuditCheckpoint).order_by(desc(AuditCheckpoint.through_seq_id))
        )
        return list(result.scalars().all())

    async def verify_chain(
        self,
        session: AsyncSession,
        *,
        signing_key: str | None = None,
    ) -> ChainVerificationResult:
        """Recompute every hash link and verify all signed audit checkpoints."""
        result = await session.execute(select(AuditLog).order_by(AuditLog.seq_id.asc()))
        rows = list(result.scalars().all())

        expected_prev = GENESIS_HASH
        last_seq: int | None = None
        hash_by_seq: dict[int, str] = {}

        for row in rows:
            if row.prev_hash != expected_prev:
                return ChainVerificationResult(
                    valid=False,
                    checked_count=len(rows),
                    last_seq_id=last_seq,
                    head_hash=expected_prev,
                    first_broken_seq_id=row.seq_id,
                    reason="prev_hash linkage mismatch",
                    checkpoints_checked=0,
                    checkpoints_valid=False,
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
                    checkpoints_checked=0,
                    checkpoints_valid=False,
                )
            expected_prev = row.entry_hash
            last_seq = row.seq_id
            hash_by_seq[row.seq_id] = row.entry_hash

        checkpoints = await self.list_checkpoints(session)
        checkpoints_valid = True
        broken_reason: str | None = None
        for cp in checkpoints:
            recorded_hash = hash_by_seq.get(cp.through_seq_id)
            if recorded_hash is None or recorded_hash != cp.chain_head_hash:
                checkpoints_valid = False
                broken_reason = f"checkpoint seq #{cp.through_seq_id} does not match audit_logs"
                break
            if signing_key is not None:
                expected_sig = compute_checkpoint_signature(
                    signing_key=signing_key,
                    key_id=cp.key_id,
                    through_seq_id=cp.through_seq_id,
                    chain_head_hash=cp.chain_head_hash,
                )
                if not hmac.compare_digest(expected_sig, cp.signature_hmac):
                    checkpoints_valid = False
                    broken_reason = f"checkpoint seq #{cp.through_seq_id} HMAC signature invalid"
                    break

        return ChainVerificationResult(
            valid=checkpoints_valid,
            checked_count=len(rows),
            last_seq_id=last_seq,
            head_hash=expected_prev,
            reason=broken_reason,
            checkpoints_checked=len(checkpoints),
            checkpoints_valid=checkpoints_valid,
        )
