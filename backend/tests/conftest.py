"""Shared Pytest fixtures running against the isolated agentshield_test PostgreSQL database."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from agentshield.api.app import create_app
from agentshield.config.settings import Settings
from agentshield.policy.interface import PolicyEngine

TEST_APP_DB_URL = (
    "postgresql+asyncpg://agentshield_app:agentshield_local_app_dev@127.0.0.1:5432/agentshield_test"
)
TEST_MIGRATOR_DB_URL = (
    "postgresql+asyncpg://agentshield_migrator:agentshield_local_migrator_dev"
    "@127.0.0.1:5432/agentshield_test"
)
TEST_READONLY_DB_URL = (
    "postgresql+asyncpg://agentshield_readonly:agentshield_local_readonly_dev"
    "@127.0.0.1:5432/agentshield_test"
)
TEST_ADMIN_TOKEN = "test-bootstrap-admin-token-0123456789abcdef"
TEST_PEPPER = "test-agent-key-pepper-0123456789abcdef0123456789abcdef"


def make_test_settings(*, opa_url: str = "http://127.0.0.1:8181") -> Settings:
    return Settings(
        app_env="test",
        database_url=SecretStr(TEST_APP_DB_URL),
        database_migration_url=SecretStr(TEST_MIGRATOR_DB_URL),
        readonly_database_url=SecretStr(TEST_READONLY_DB_URL),
        agent_key_pepper=SecretStr(TEST_PEPPER),
        admin_bootstrap_token=SecretStr(TEST_ADMIN_TOKEN),
        policy_engine="opa",
        opa_url=opa_url,
        llm_provider="mock",
        openai_tracing_disabled=True,
    )


async def reset_test_database() -> None:
    """Truncate test tables between tests using the table-owner migrator role."""
    engine = create_async_engine(TEST_MIGRATOR_DB_URL)
    try:
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    "TRUNCATE TABLE benchmark_runs, approvals, audit_checkpoints, audit_logs, "
                    "rate_limit_events, idempotency_records, policy_versions, execution_runs, "
                    "agent_keys, agents, tools, admin_users RESTART IDENTITY CASCADE"
                )
            )
    finally:
        await engine.dispose()


@pytest.fixture
def test_settings() -> Settings:
    return make_test_settings()


@pytest.fixture
def admin_headers() -> dict[str, str]:
    return {"X-Admin-Token": TEST_ADMIN_TOKEN}


@pytest.fixture
async def api_client(test_settings: Settings) -> AsyncIterator[httpx.AsyncClient]:
    await reset_test_database()
    app = create_app(settings=test_settings)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            yield client


async def create_app_client_with_policy(
    settings: Settings,
    policy_engine: PolicyEngine,
) -> tuple[Any, httpx.AsyncClient]:
    """Helper for tests injecting a custom or fault-inducing PolicyEngine."""
    await reset_test_database()
    app = create_app(settings=settings, policy_engine=policy_engine)
    return app, httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    )
