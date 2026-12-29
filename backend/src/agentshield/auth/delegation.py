"""Cryptographically signed multi-agent delegation with strict privilege attenuation (T-04).

Security invariants:
- Delegation tokens are minted exclusively by the trusted Control Plane using HS256
  with a dedicated token type ("agentshield_delegation") so admin JWTs cannot be reused.
- Every hop strictly intersects (never expands) roles and allowed tools across the full
  ancestor chain; circular delegation chains (A -> B -> A) and excess depth fail closed.
- Verification re-queries PostgreSQL on every delegated tool invocation to confirm every
  ancestor agent remains active and recomputes the live attenuated permission set so
  mid-flight parent revocation or privilege tightening takes effect immediately.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from agentshield.config.settings import Settings
from agentshield.db.models import Agent
from agentshield.policy.interface import DelegationPolicyContext

DELEGATION_JWT_TYP = "agentshield_delegation"
DELEGATION_ISSUER = "agentshield-control-plane"


class DelegationError(Exception):
    """Fail-closed error raised when issuing or verifying a multi-agent delegation token."""

    def __init__(
        self,
        *,
        status_code: int,
        error_code: str,
        rule_id: str,
        detail: str,
    ) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.error_code = error_code
        self.rule_id = rule_id
        self.detail = detail


class DelegationTokenClaims(BaseModel):
    """Validated claims carried inside an HS256-signed delegation token."""

    model_config = ConfigDict(extra="ignore")

    jti: str
    typ: str
    iss: str
    parent_agent_id: str
    parent_agent_name: str
    child_agent_id: str
    run_id: str
    acting_user_id: str | None = None
    delegation_depth: int = Field(ge=1)
    max_depth: int = Field(ge=1)
    chain_agent_ids: list[str] = Field(min_length=1)
    scoped_tools: list[str] | None = None
    exp: int
    iat: int


@dataclass(frozen=True, slots=True)
class VerifiedDelegation:
    """Live DB-revalidated delegation context attached to a delegated tool invocation."""

    claims: DelegationTokenClaims
    parent_agent: Agent
    run_id: uuid.UUID
    policy_context: DelegationPolicyContext


def sign_delegation_token(
    *,
    parent_agent: Agent,
    child_agent: Agent,
    run_id: uuid.UUID,
    acting_user_id: str | None,
    delegation_depth: int,
    max_depth: int,
    chain_agent_ids: list[str],
    scoped_tools: list[str] | None,
    ttl_seconds: int,
    settings: Settings,
) -> tuple[str, datetime]:
    """Mint a short-lived HS256-signed multi-agent delegation token."""
    now = datetime.now(UTC)
    bounded_ttl = max(10, min(ttl_seconds, settings.delegation_max_ttl_seconds))
    expires_at = now + timedelta(seconds=bounded_ttl)
    payload: dict[str, Any] = {
        "jti": uuid.uuid4().hex,
        "typ": DELEGATION_JWT_TYP,
        "iss": DELEGATION_ISSUER,
        "sub": str(child_agent.id),
        "parent_agent_id": str(parent_agent.id),
        "parent_agent_name": parent_agent.name,
        "child_agent_id": str(child_agent.id),
        "run_id": str(run_id),
        "acting_user_id": acting_user_id,
        "delegation_depth": delegation_depth,
        "max_depth": max_depth,
        "chain_agent_ids": list(chain_agent_ids),
        "scoped_tools": list(scoped_tools) if scoped_tools is not None else None,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    encoded = jwt.encode(
        payload,
        settings.jwt_signing_secret.get_secret_value(),
        algorithm="HS256",
        headers={"kid": settings.crypto_key_id},
    )
    return str(encoded), expires_at


def decode_delegation_token(raw_token: str, *, settings: Settings) -> DelegationTokenClaims:
    """Decode and cryptographically verify an HS256 multi-agent delegation token."""
    token = raw_token.strip()
    if not token:
        raise DelegationError(
            status_code=401,
            error_code="DELEGATION_TOKEN_INVALID",
            rule_id="RULE_DELEGATION_TOKEN_INVALID",
            detail="Delegation token header is empty",
        )
    try:
        decoded = jwt.decode(
            token,
            settings.jwt_signing_secret.get_secret_value(),
            algorithms=["HS256"],
            issuer=DELEGATION_ISSUER,
            options={"require": ["exp", "iat", "jti", "typ", "iss", "sub"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise DelegationError(
            status_code=401,
            error_code="DELEGATION_TOKEN_EXPIRED",
            rule_id="RULE_DELEGATION_TOKEN_EXPIRED",
            detail="Delegation token has expired",
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise DelegationError(
            status_code=401,
            error_code="DELEGATION_TOKEN_INVALID",
            rule_id="RULE_DELEGATION_TOKEN_INVALID",
            detail="Delegation token signature or claims are invalid",
        ) from exc

    if decoded.get("typ") != DELEGATION_JWT_TYP:
        raise DelegationError(
            status_code=401,
            error_code="DELEGATION_TOKEN_INVALID",
            rule_id="RULE_DELEGATION_TOKEN_INVALID",
            detail="Token is not a valid AgentShield delegation token",
        )

    try:
        return DelegationTokenClaims.model_validate(decoded)
    except Exception as exc:
        raise DelegationError(
            status_code=401,
            error_code="DELEGATION_TOKEN_INVALID",
            rule_id="RULE_DELEGATION_TOKEN_INVALID",
            detail="Delegation token claims failed schema validation",
        ) from exc


async def verify_live_delegation(
    session: AsyncSession,
    *,
    raw_token: str,
    authenticated_agent: Agent,
    settings: Settings,
) -> VerifiedDelegation:
    """Verify signature, subject binding, ancestor liveness, and live permission intersection."""
    claims = decode_delegation_token(raw_token, settings=settings)

    if claims.child_agent_id != str(authenticated_agent.id):
        raise DelegationError(
            status_code=403,
            error_code="DELEGATION_SUBJECT_MISMATCH",
            rule_id="RULE_DELEGATION_SUBJECT_MISMATCH",
            detail="Delegation token is bound to a different child agent identity",
        )

    if str(authenticated_agent.id) in claims.chain_agent_ids:
        raise DelegationError(
            status_code=403,
            error_code="DELEGATION_CYCLE_DETECTED",
            rule_id="RULE_DELEGATION_CYCLE_DETECTED",
            detail="Circular multi-agent delegation chain rejected",
        )

    effective_max_depth = min(claims.max_depth, settings.delegation_max_depth)
    if claims.delegation_depth > effective_max_depth or (
        len(claims.chain_agent_ids) != claims.delegation_depth
    ):
        raise DelegationError(
            status_code=403,
            error_code="DELEGATION_DEPTH_EXCEEDED",
            rule_id="RULE_DELEGATION_DEPTH_EXCEEDED",
            detail=(
                f"Delegation depth {claims.delegation_depth} exceeds max depth "
                f"{effective_max_depth}"
            ),
        )

    try:
        chain_uuids = [uuid.UUID(aid) for aid in claims.chain_agent_ids]
        parent_uuid = uuid.UUID(claims.parent_agent_id)
        run_uuid = uuid.UUID(claims.run_id)
    except ValueError as exc:
        raise DelegationError(
            status_code=401,
            error_code="DELEGATION_TOKEN_INVALID",
            rule_id="RULE_DELEGATION_TOKEN_INVALID",
            detail="Delegation token contains malformed UUID identifiers",
        ) from exc

    if chain_uuids[-1] != parent_uuid:
        raise DelegationError(
            status_code=401,
            error_code="DELEGATION_TOKEN_INVALID",
            rule_id="RULE_DELEGATION_TOKEN_INVALID",
            detail="Delegation chain parent mismatch",
        )

    rows = list(
        (await session.execute(select(Agent).where(Agent.id.in_(chain_uuids)))).scalars().all()
    )
    by_id = {row.id: row for row in rows}

    # Revalidate every ancestor live in DB and compute strict intersection across the full chain
    intersected_roles: set[str] | None = None
    intersected_tools: set[str] | None = None
    for ancestor_id in chain_uuids:
        ancestor = by_id.get(ancestor_id)
        if ancestor is None or ancestor.status != "active":
            raise DelegationError(
                status_code=403,
                error_code="DELEGATION_PARENT_INACTIVE",
                rule_id="RULE_DELEGATION_PARENT_INACTIVE",
                detail="An ancestor agent in the delegation chain is inactive or revoked",
            )
        anc_roles = set(ancestor.roles)
        anc_tools = set(ancestor.allowed_tools)
        intersected_roles = (
            anc_roles if intersected_roles is None else (intersected_roles & anc_roles)
        )
        intersected_tools = (
            anc_tools if intersected_tools is None else (intersected_tools & anc_tools)
        )

    parent_agent = by_id[parent_uuid]
    final_roles = sorted(intersected_roles or set())
    final_tools_set = intersected_tools or set()
    if claims.scoped_tools is not None:
        final_tools_set = final_tools_set & set(claims.scoped_tools)
    final_tools = sorted(final_tools_set)

    policy_ctx = DelegationPolicyContext(
        parent_agent_id=str(parent_agent.id),
        parent_agent_name=parent_agent.name,
        delegation_depth=claims.delegation_depth,
        max_depth=effective_max_depth,
        chain_agent_ids=list(claims.chain_agent_ids),
        parent_roles=final_roles,
        parent_allowed_tools=final_tools,
    )
    return VerifiedDelegation(
        claims=claims,
        parent_agent=parent_agent,
        run_id=run_uuid,
        policy_context=policy_ctx,
    )
