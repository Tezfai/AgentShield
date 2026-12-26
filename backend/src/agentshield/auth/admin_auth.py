"""Admin authentication (salted scrypt + HS256 JWT / pluggable Auth0 OIDC JWKS) and RBAC."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import jwt
from jwt import InvalidTokenError, PyJWKClient

from agentshield.auth.agent_auth import AdminAuthError, verify_admin_bootstrap_token
from agentshield.config.settings import Settings
from agentshield.db.models import AdminUser

AdminRole = Literal["viewer", "operator", "approver", "security_admin"]
VALID_ROLES: frozenset[str] = frozenset({"viewer", "operator", "approver", "security_admin"})
ROLE_PRIORITY: tuple[AdminRole, ...] = ("security_admin", "approver", "operator", "viewer")

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32


class AdminForbiddenError(Exception):
    """Raised when an authenticated admin lacks the required RBAC role (HTTP 403)."""

    def __init__(self, required_roles: tuple[str, ...], actual_role: str) -> None:
        super().__init__(
            f"Role {actual_role!r} lacks permission; required one of {list(required_roles)}"
        )
        self.required_roles = required_roles
        self.actual_role = actual_role


@dataclass(frozen=True)
class AdminPrincipal:
    """Verified human administrator/approver principal attached to Control Plane API requests."""

    actor_id: str
    email: str
    role: AdminRole
    auth_method: Literal["local_jwt", "auth0_oidc", "bootstrap_token"]


def hash_password(plain_password: str) -> str:
    """Hash an admin password with per-user 16-byte salt using memory-hard OpenSSL scrypt."""
    if len(plain_password) < 12:
        raise ValueError("Admin password must be at least 12 characters long")
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        plain_password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    dk_b64 = base64.b64encode(derived).decode("ascii")
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt_b64}${dk_b64}"


def verify_password(plain_password: str, stored_hash: str) -> bool:
    """Verify an admin password in constant time against a stored scrypt hash."""
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = base64.b64decode(parts[4].encode("ascii"))
        expected = base64.b64decode(parts[5].encode("ascii"))
    except (ValueError, TypeError):
        return False
    derived = hashlib.scrypt(
        plain_password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=len(expected),
    )
    return hmac.compare_digest(derived, expected)


def issue_local_admin_jwt(user: AdminUser, settings: Settings) -> tuple[str, int]:
    """Mint a short-lived HS256 JWT for an authenticated local AdminUser."""
    now = datetime.now(UTC)
    ttl_seconds = settings.jwt_access_token_ttl_minutes * 60
    exp = now + timedelta(seconds=ttl_seconds)
    payload: dict[str, Any] = {
        "sub": str(user.id),
        "email": user.email,
        "role": user.role,
        "iss": "agentshield-local",
        "aud": "agentshield-api",
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(
        payload,
        settings.jwt_signing_secret.get_secret_value(),
        algorithm="HS256",
        headers={"kid": settings.crypto_key_id},
    )
    return token, ttl_seconds


def verify_local_admin_jwt(token: str, settings: Settings) -> AdminPrincipal:
    """Verify a local HS256 admin JWT and return its typed RBAC principal."""
    try:
        claims = jwt.decode(
            token,
            settings.jwt_signing_secret.get_secret_value(),
            algorithms=["HS256"],
            audience="agentshield-api",
            issuer="agentshield-local",
            options={"require": ["sub", "email", "role", "exp", "iat"]},
        )
    except InvalidTokenError as exc:
        raise AdminAuthError(f"Invalid or expired admin JWT: {exc}") from exc

    role = claims.get("role")
    email = claims.get("email")
    sub = claims.get("sub")
    if role not in VALID_ROLES or not isinstance(email, str) or not isinstance(sub, str):
        raise AdminAuthError("Admin JWT missing valid RBAC claims")

    return AdminPrincipal(
        actor_id=f"admin:{email}",
        email=email,
        role=role,
        auth_method="local_jwt",
    )


def _extract_highest_role(raw_roles: Any) -> AdminRole | None:
    if isinstance(raw_roles, str):
        candidates = {raw_roles}
    elif isinstance(raw_roles, list):
        candidates = {str(r) for r in raw_roles}
    else:
        return None
    for role in ROLE_PRIORITY:
        if role in candidates:
            return role
    return None


def verify_auth0_oidc_jwt(
    token: str,
    settings: Settings,
    *,
    jwks_client: PyJWKClient | None = None,
) -> AdminPrincipal:
    """Verify an Auth0 OIDC RS256 JWT against JWKS and extract RBAC role (fail-closed)."""
    if not settings.auth0_domain or not settings.auth0_audience:
        raise AdminAuthError("Auth0 OIDC is not configured")

    issuer = f"https://{settings.auth0_domain.rstrip('/')}/"
    client = jwks_client or PyJWKClient(f"{issuer}.well-known/jwks.json")
    try:
        signing_key = client.get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=settings.auth0_audience,
            issuer=issuer,
            options={"require": ["sub", "exp", "iat"]},
        )
    except Exception as exc:
        raise AdminAuthError(f"Auth0 OIDC token verification failed: {exc}") from exc

    role = _extract_highest_role(claims.get(settings.auth0_roles_claim))
    if role is None:
        raise AdminAuthError("Auth0 token lacks an authorized AgentShield RBAC role claim")

    email = str(claims.get("email") or claims.get("sub"))
    return AdminPrincipal(
        actor_id=f"oidc:{email}",
        email=email,
        role=role,
        auth_method="auth0_oidc",
    )


def authenticate_admin_request(
    *,
    authorization_header: str | None,
    x_admin_token: str | None,
    settings: Settings,
) -> AdminPrincipal:
    """Authenticate an Admin Control Plane request via JWT/OIDC or gated dev bootstrap token."""
    if authorization_header:
        scheme, _, token = authorization_header.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise AdminAuthError("Admin Authorization header must use Bearer token")
        raw_token = token.strip()
        if settings.admin_auth_mode == "auth0":
            return verify_auth0_oidc_jwt(raw_token, settings)
        return verify_local_admin_jwt(raw_token, settings)

    if x_admin_token and settings.allow_bootstrap_admin_token:
        verify_admin_bootstrap_token(x_admin_token, settings)
        return AdminPrincipal(
            actor_id="admin:bootstrap",
            email="bootstrap@agentshield.local",
            role="security_admin",
            auth_method="bootstrap_token",
        )

    raise AdminAuthError("Missing admin credentials (provide Bearer JWT or authorized token)")


def ensure_role(principal: AdminPrincipal, allowed_roles: tuple[AdminRole, ...]) -> AdminPrincipal:
    """Enforce explicit RBAC role membership on a Control Plane route."""
    if principal.role not in allowed_roles:
        raise AdminForbiddenError(allowed_roles, principal.role)
    return principal
