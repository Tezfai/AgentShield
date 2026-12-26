"""Shared FastAPI dependency providers for database sessions and Admin RBAC."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import Depends, Header, Request
from sqlalchemy.ext.asyncio import AsyncSession

from agentshield.auth.admin_auth import (
    AdminPrincipal,
    AdminRole,
    authenticate_admin_request,
    ensure_role,
)
from agentshield.config.settings import Settings
from agentshield.db.session import DatabaseManager

ALL_ROLES: tuple[AdminRole, ...] = ("viewer", "operator", "approver", "security_admin")
OPERATOR_ROLES: tuple[AdminRole, ...] = ("operator", "security_admin")
APPROVER_ROLES: tuple[AdminRole, ...] = ("approver", "security_admin")
SECURITY_ADMIN_ROLES: tuple[AdminRole, ...] = ("security_admin",)


async def get_db_session(request: Request) -> AsyncIterator[AsyncSession]:
    """Yield an async database session from the app-scoped DatabaseManager."""
    db_manager: DatabaseManager = request.app.state.db_manager
    async for sess in db_manager.session():
        yield sess


def get_admin_principal(
    request: Request,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
    x_admin_token: Annotated[str | None, Header(alias="X-Admin-Token")] = None,
) -> AdminPrincipal:
    """Authenticate an Admin Control Plane request via JWT/OIDC or gated dev bootstrap token."""
    settings: Settings = request.app.state.settings
    return authenticate_admin_request(
        authorization_header=authorization,
        x_admin_token=x_admin_token,
        settings=settings,
    )


def require_viewer(
    principal: Annotated[AdminPrincipal, Depends(get_admin_principal)],
) -> AdminPrincipal:
    return ensure_role(principal, ALL_ROLES)


def require_operator(
    principal: Annotated[AdminPrincipal, Depends(get_admin_principal)],
) -> AdminPrincipal:
    return ensure_role(principal, OPERATOR_ROLES)


def require_approver(
    principal: Annotated[AdminPrincipal, Depends(get_admin_principal)],
) -> AdminPrincipal:
    return ensure_role(principal, APPROVER_ROLES)


def require_security_admin(
    principal: Annotated[AdminPrincipal, Depends(get_admin_principal)],
) -> AdminPrincipal:
    return ensure_role(principal, SECURITY_ADMIN_ROLES)


SessionDep = Annotated[AsyncSession, Depends(get_db_session)]
ViewerDep = Annotated[AdminPrincipal, Depends(require_viewer)]
OperatorDep = Annotated[AdminPrincipal, Depends(require_operator)]
ApproverDep = Annotated[AdminPrincipal, Depends(require_approver)]
SecurityAdminDep = Annotated[AdminPrincipal, Depends(require_security_admin)]
