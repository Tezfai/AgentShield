"""Immutable policy versioning lifecycle, OPA synchronization, and dry-run simulation."""

from __future__ import annotations

import hashlib
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from agentshield.audit.service import AuditService
from agentshield.config.settings import Settings
from agentshield.db.models import PolicyVersion
from agentshield.policy.interface import PolicyDecision, PolicyEngine, PolicyInput
from agentshield.policy.opa_engine import OPACompilationError, OPAEngineError, OPAPolicyEngine


class PolicyNotFoundError(LookupError):
    """Raised when a requested PolicyVersion ID does not exist."""


@dataclass(frozen=True)
class SimulationResult:
    """Dry-run simulation result returned without executing any tool."""

    decision: PolicyDecision
    evaluated_source: str
    latency_ms: float


def compute_policy_sha256(rego_source: str) -> str:
    """Compute canonical SHA-256 digest of Rego policy source."""
    normalized = rego_source.replace("\r\n", "\n").strip() + "\n"
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def format_version_label(version_number: int, bundle_sha256: str) -> str:
    return f"v{version_number}:{bundle_sha256[:12]}"


def load_default_rego_source(settings: Settings) -> str:
    """Locate and read the canonical repository Rego policy file."""
    candidates = [
        Path(settings.default_policy_path),
        Path(__file__).resolve().parents[4] / "policies" / "agentshield" / "authz.rego",
        Path.cwd() / "policies" / "agentshield" / "authz.rego",
        Path.cwd().parent / "policies" / "agentshield" / "authz.rego",
    ]
    for path in candidates:
        if path.is_file():
            return path.read_text(encoding="utf-8")
    raise FileNotFoundError(
        "Could not locate default Rego policy file policies/agentshield/authz.rego"
    )


class PolicyService:
    """Manages immutable policy versions in PostgreSQL and keeps OPA synchronized."""

    def __init__(
        self,
        *,
        settings: Settings,
        policy_engine: PolicyEngine,
        audit_service: AuditService,
    ) -> None:
        self._settings = settings
        self._policy_engine = policy_engine
        self._audit = audit_service

    async def ensure_seeded_and_synced(self, session: AsyncSession) -> PolicyVersion | None:
        """Seed v1 active policy if none exist and synchronize the active bundle to OPA."""
        active = await self.get_active_version(session)
        if active is None:
            rego_source = load_default_rego_source(self._settings)
            bundle_sha256 = compute_policy_sha256(rego_source)
            now = datetime.now(UTC)
            engine_name = (
                "opa" if isinstance(self._policy_engine, OPAPolicyEngine) else "phase1_baseline"
            )
            active = PolicyVersion(
                version_number=1,
                name="default-authz-v1",
                description="Default AgentShield deterministic Rego v1 authorization policy",
                engine=engine_name,
                rego_source=rego_source,
                bundle_sha256=bundle_sha256,
                status="active",
                created_by="system:bootstrap",
                published_at=now,
            )
            session.add(active)
            await session.flush()
            await self._audit.append_event(
                session,
                trace_id=uuid.uuid4().hex,
                event_type="POLICY_SEEDED",
                decision="ALLOW",
                outcome="SUCCESS",
                actor_id="system:bootstrap",
                policy_version_id=format_version_label(active.version_number, active.bundle_sha256),
                matched_rule_ids=["SYSTEM_POLICY_BOOTSTRAP"],
                payload={
                    "policy_id": str(active.id),
                    "version_number": active.version_number,
                    "bundle_sha256": active.bundle_sha256,
                },
            )
            await session.commit()

        if isinstance(self._policy_engine, OPAPolicyEngine):
            label = format_version_label(active.version_number, active.bundle_sha256)
            await self._policy_engine.push_active_policy(
                rego_source=active.rego_source,
                version_label=label,
            )

        return active

    async def get_active_version(self, session: AsyncSession) -> PolicyVersion | None:
        result = await session.execute(
            select(PolicyVersion).where(PolicyVersion.status == "active").limit(1)
        )
        return result.scalar_one_or_none()

    async def list_versions(self, session: AsyncSession) -> list[PolicyVersion]:
        result = await session.execute(
            select(PolicyVersion).order_by(desc(PolicyVersion.version_number))
        )
        return list(result.scalars().all())

    async def create_draft(
        self,
        session: AsyncSession,
        *,
        name: str,
        description: str,
        rego_source: str,
        actor_id: str,
    ) -> PolicyVersion:
        """Compile-validate candidate Rego via OPA and store as a new immutable draft version."""
        if not rego_source.strip():
            raise OPACompilationError("Policy rego_source cannot be empty")

        if isinstance(self._policy_engine, OPAPolicyEngine):
            await self._policy_engine.validate_rego(rego_source)

        max_ver_result = await session.execute(select(func.max(PolicyVersion.version_number)))
        next_version = int(max_ver_result.scalar_one_or_none() or 0) + 1
        bundle_sha256 = compute_policy_sha256(rego_source)

        draft = PolicyVersion(
            version_number=next_version,
            name=name,
            description=description,
            engine="opa",
            rego_source=rego_source,
            bundle_sha256=bundle_sha256,
            status="draft",
            created_by=actor_id,
            published_at=None,
        )
        session.add(draft)
        await session.flush()
        await self._audit.append_event(
            session,
            trace_id=uuid.uuid4().hex,
            event_type="POLICY_DRAFT_CREATED",
            decision="ALLOW",
            outcome="SUCCESS",
            actor_id=actor_id,
            policy_version_id=format_version_label(draft.version_number, draft.bundle_sha256),
            matched_rule_ids=["ADMIN_POLICY_DRAFT"],
            payload={
                "policy_id": str(draft.id),
                "version_number": draft.version_number,
                "name": draft.name,
                "bundle_sha256": draft.bundle_sha256,
            },
        )
        await session.commit()
        return draft

    async def activate_version(
        self,
        session: AsyncSession,
        *,
        policy_id: uuid.UUID,
        actor_id: str,
    ) -> PolicyVersion:
        """Atomically activate a draft or roll back to an archived policy version."""
        target_res = await session.execute(
            select(PolicyVersion).where(PolicyVersion.id == policy_id)
        )
        target = target_res.scalar_one_or_none()
        if target is None:
            raise PolicyNotFoundError(f"Policy version {policy_id} not found")

        label = format_version_label(target.version_number, target.bundle_sha256)

        # Push to OPA BEFORE flipping DB state so OPA rejection never leaves DB out of sync
        if isinstance(self._policy_engine, OPAPolicyEngine):
            await self._policy_engine.push_active_policy(
                rego_source=target.rego_source,
                version_label=label,
            )

        current_active = await self.get_active_version(session)
        previous_version_id: str | None = None
        if current_active is not None and current_active.id != target.id:
            previous_version_id = format_version_label(
                current_active.version_number, current_active.bundle_sha256
            )
            current_active.status = "archived"
            await session.flush()

        target.status = "active"
        target.published_at = datetime.now(UTC)
        await session.flush()

        await self._audit.append_event(
            session,
            trace_id=uuid.uuid4().hex,
            event_type="POLICY_ACTIVATED",
            decision="ALLOW",
            outcome="SUCCESS",
            actor_id=actor_id,
            policy_version_id=label,
            matched_rule_ids=["ADMIN_POLICY_ACTIVATE"],
            payload={
                "policy_id": str(target.id),
                "version_number": target.version_number,
                "bundle_sha256": target.bundle_sha256,
                "previous_policy_version": previous_version_id,
            },
        )
        await session.commit()
        return target

    async def simulate(
        self,
        session: AsyncSession,
        *,
        policy_input: PolicyInput,
        policy_version_id: uuid.UUID | None = None,
        rego_source: str | None = None,
    ) -> SimulationResult:
        """Dry-run policy evaluation against active, stored, or ad-hoc candidate Rego."""
        started = time.perf_counter()

        if rego_source is not None:
            if not isinstance(self._policy_engine, OPAPolicyEngine):
                raise OPAEngineError("Ad-hoc Rego simulation requires OPA policy engine")
            candidate_sha = compute_policy_sha256(rego_source)
            decision = await self._policy_engine.simulate_rego(
                rego_source=rego_source,
                policy_input=policy_input,
                version_label=f"candidate:{candidate_sha[:12]}",
            )
            latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
            return SimulationResult(
                decision=decision,
                evaluated_source="candidate_rego",
                latency_ms=latency_ms,
            )

        if policy_version_id is not None:
            res = await session.execute(
                select(PolicyVersion).where(PolicyVersion.id == policy_version_id)
            )
            stored = res.scalar_one_or_none()
            if stored is None:
                raise PolicyNotFoundError(f"Policy version {policy_version_id} not found")
            if not isinstance(self._policy_engine, OPAPolicyEngine):
                raise OPAEngineError("Stored Rego simulation requires OPA policy engine")
            label = format_version_label(stored.version_number, stored.bundle_sha256)
            decision = await self._policy_engine.simulate_rego(
                rego_source=stored.rego_source,
                policy_input=policy_input,
                version_label=label,
            )
            latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
            return SimulationResult(
                decision=decision,
                evaluated_source=f"stored:{label}",
                latency_ms=latency_ms,
            )

        decision = await self._policy_engine.evaluate(policy_input)
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        return SimulationResult(
            decision=decision,
            evaluated_source=f"active:{decision.policy_version}",
            latency_ms=latency_ms,
        )


def build_default_policy_engine(settings: Settings) -> PolicyEngine:
    """Instantiate configured PolicyEngine (OPA primary, Phase 1 baseline fallback option)."""
    if settings.policy_engine == "opa":
        return OPAPolicyEngine(
            opa_url=settings.opa_url,
            timeout_ms=settings.opa_timeout_ms,
        )
    from agentshield.policy.phase1_baseline import Phase1BaselinePolicyEngine

    return Phase1BaselinePolicyEngine()


async def close_policy_engine(engine: Any) -> None:
    if isinstance(engine, OPAPolicyEngine):
        await engine.close()
