"""Authentication, RBAC, and cryptographic identity verification."""

from agentshield.auth.admin_auth import (
    AdminForbiddenError,
    AdminPrincipal,
    AdminRole,
    authenticate_admin_request,
    ensure_role,
    hash_password,
    issue_local_admin_jwt,
    verify_auth0_oidc_jwt,
    verify_local_admin_jwt,
    verify_password,
)
from agentshield.auth.agent_auth import (
    AdminAuthError,
    AgentAuthError,
    AuthenticatedAgent,
    GeneratedAgentKey,
    compute_key_hmac,
    generate_agent_key,
    verify_admin_bootstrap_token,
    verify_agent_credentials,
)

__all__ = [
    "AdminAuthError",
    "AdminForbiddenError",
    "AdminPrincipal",
    "AdminRole",
    "AgentAuthError",
    "AuthenticatedAgent",
    "GeneratedAgentKey",
    "authenticate_admin_request",
    "compute_key_hmac",
    "ensure_role",
    "generate_agent_key",
    "hash_password",
    "issue_local_admin_jwt",
    "verify_admin_bootstrap_token",
    "verify_agent_credentials",
    "verify_auth0_oidc_jwt",
    "verify_local_admin_jwt",
    "verify_password",
]
