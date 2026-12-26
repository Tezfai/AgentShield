"""Cryptographic agent API key generation and constant-time HMAC verification."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from agentshield.config.settings import Settings
from agentshield.db.models import Agent, AgentKey


class AgentAuthError(Exception):
    """Raised whenever agent authentication fails (always fails closed with HTTP 401)."""

    def __init__(self, reason_code: str, detail: str) -> None:
        super().__init__(detail)
        self.reason_code = reason_code
        self.detail = detail


class AdminAuthError(Exception):
    """Raised whenever Phase 1 bootstrap admin authentication fails."""

    def __init__(self, detail: str = "Invalid or missing admin credentials") -> None:
        super().__init__(detail)
        self.detail = detail


@dataclass(frozen=True)
class GeneratedAgentKey:
    """Returned once upon key issuance; raw_key is never persisted in plaintext."""

    raw_key: str
    key_prefix: str
    key_hmac: str


@dataclass(frozen=True)
class AuthenticatedAgent:
    """Independently verified agent identity attached to a gateway request."""

    agent: Agent
    key_id: uuid.UUID
    key_prefix: str


def compute_key_hmac(raw_key: str, pepper: str) -> str:
    """Compute server-peppered HMAC-SHA256 hex digest for an agent API key."""
    return hmac.new(
        key=pepper.encode("utf-8"),
        msg=raw_key.encode("utf-8"),
        digestmod=hashlib.sha256,
    ).hexdigest()


def generate_agent_key(*, pepper: str, env_tag: str = "live") -> GeneratedAgentKey:
    """Generate a >=256-bit high-entropy agent API key and its peppered HMAC digest."""
    tag = "test" if env_tag == "test" else "live"
    prefix_token = secrets.token_hex(4)
    secret_part = secrets.token_urlsafe(32)
    key_prefix = f"ags_{tag}_{prefix_token}"
    raw_key = f"{key_prefix}_{secret_part}"
    key_hmac = compute_key_hmac(raw_key, pepper)
    return GeneratedAgentKey(
        raw_key=raw_key,
        key_prefix=key_prefix,
        key_hmac=key_hmac,
    )


def extract_key_prefix(raw_key: str) -> str | None:
    """Parse non-secret prefix `ags_<env>_<8hex>` from an incoming API key."""
    parts = raw_key.split("_", 3)
    if len(parts) != 4 or parts[0] != "ags" or parts[1] not in {"live", "test"}:
        return None
    if len(parts[2]) != 8 or len(parts[3]) < 16:
        return None
    return f"{parts[0]}_{parts[1]}_{parts[2]}"


async def verify_agent_credentials(
    session: AsyncSession,
    *,
    authorization_header: str | None,
    claimed_agent_id: str | None,
    settings: Settings,
) -> AuthenticatedAgent:
    """Independently verify agent bearer credentials against DB records (fail-closed)."""
    if not authorization_header:
        raise AgentAuthError("AUTH_MISSING_HEADER", "Missing Authorization header")

    scheme, _, token = authorization_header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise AgentAuthError("AUTH_INVALID_SCHEME", "Authorization header must use Bearer token")

    raw_key = token.strip()
    key_prefix = extract_key_prefix(raw_key)
    if key_prefix is None:
        raise AgentAuthError("AUTH_MALFORMED_KEY", "Malformed agent API key")

    pepper = settings.agent_key_pepper.get_secret_value()
    candidate_hmac = compute_key_hmac(raw_key, pepper)

    stmt = (
        select(AgentKey)
        .options(selectinload(AgentKey.agent))
        .where(AgentKey.key_prefix == key_prefix)
    )
    result = await session.execute(stmt)
    candidates = list(result.scalars().all())

    matched_key: AgentKey | None = None
    for candidate in candidates:
        if hmac.compare_digest(candidate.key_hmac, candidate_hmac):
            matched_key = candidate
            break

    if matched_key is None:
        raise AgentAuthError("AUTH_INVALID_KEY", "Invalid agent credentials")

    now = datetime.now(UTC)
    if matched_key.revoked_at is not None:
        raise AgentAuthError("AUTH_KEY_REVOKED", "Agent key has been revoked")

    if matched_key.expires_at is not None and matched_key.expires_at <= now:
        raise AgentAuthError("AUTH_KEY_EXPIRED", "Agent key has expired")

    agent = matched_key.agent
    if agent.status != "active":
        raise AgentAuthError("AUTH_AGENT_INACTIVE", f"Agent status is {agent.status}")

    # Never trust a mismatched self-asserted X-Agent-ID header
    if claimed_agent_id is not None and claimed_agent_id.strip():
        if claimed_agent_id.strip() != str(agent.id):
            raise AgentAuthError(
                "AUTH_IDENTITY_MISMATCH",
                "Claimed X-Agent-ID does not match verified agent credential",
            )

    matched_key.last_used_at = now
    await session.flush()

    return AuthenticatedAgent(
        agent=agent,
        key_id=matched_key.id,
        key_prefix=matched_key.key_prefix,
    )


def verify_admin_bootstrap_token(admin_token: str | None, settings: Settings) -> str:
    """Verify Phase 1 bootstrap admin token in constant time (upgraded to OIDC/RBAC in Phase 3)."""
    if not admin_token:
        raise AdminAuthError("Missing X-Admin-Token header")
    expected = settings.admin_bootstrap_token.get_secret_value()
    if not hmac.compare_digest(admin_token, expected):
        raise AdminAuthError("Invalid admin token")
    return "admin:bootstrap"
