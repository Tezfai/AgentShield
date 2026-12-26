"""Integration & security boundary tests against real PostgreSQL (agentshield_test)."""

from __future__ import annotations

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.ext.asyncio import create_async_engine

from agentshield.config.settings import Settings
from agentshield.policy.interface import PolicyDecision, PolicyInput
from tests.conftest import (
    TEST_APP_DB_URL,
    TEST_MIGRATOR_DB_URL,
    create_app_client_with_policy,
)


async def _provision_agent(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    *,
    name: str,
    allowed_tools: list[str],
) -> tuple[str, str, str]:
    resp = await client.post(
        "/api/v1/agents",
        headers=admin_headers,
        json={
            "name": name,
            "description": f"Test agent {name}",
            "roles": ["analyst"],
            "allowed_tools": allowed_tools,
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return body["agent"]["id"], body["key_id"], body["initial_api_key"]


async def test_health_and_admin_auth_boundaries(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    health = await api_client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["database"] == "ok"

    # Unauthenticated admin call fails closed
    no_auth = await api_client.get("/api/v1/agents")
    assert no_auth.status_code == 401

    wrong_auth = await api_client.get("/api/v1/agents", headers={"X-Admin-Token": "wrong"})
    assert wrong_auth.status_code == 401

    tools_resp = await api_client.get("/api/v1/tools", headers=admin_headers)
    assert tools_resp.status_code == 200
    tool_names = {t["name"] for t in tools_resp.json()}
    assert {"AddNumbers", "LookupCatalog", "DeleteSyntheticRecord"}.issubset(tool_names)


async def test_gateway_blocks_missing_invalid_spoofed_and_revoked_keys(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    agent_a_id, key_a_id, key_a = await _provision_agent(
        api_client, admin_headers, name="AgentA", allowed_tools=["AddNumbers"]
    )
    agent_b_id, _, _ = await _provision_agent(
        api_client, admin_headers, name="AgentB", allowed_tools=["AddNumbers"]
    )

    # 1. Missing Authorization header -> 401
    r1 = await api_client.post(
        "/api/v1/gateway/invoke",
        json={"tool_name": "AddNumbers", "arguments": {"a": 1, "b": 2}},
    )
    assert r1.status_code == 401
    assert r1.json()["error_code"] == "AUTH_MISSING_HEADER"

    # 2. Invalid Bearer token -> 401
    r2 = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={"Authorization": "Bearer ags_test_12345678_invalidsecretvalue123456"},
        json={"tool_name": "AddNumbers", "arguments": {"a": 1, "b": 2}},
    )
    assert r2.status_code == 401
    assert r2.json()["error_code"] == "AUTH_INVALID_KEY"

    # 3. Spoofed X-Agent-ID claiming AgentB while authenticating with AgentA's key -> 401
    r3 = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={"Authorization": f"Bearer {key_a}", "X-Agent-ID": agent_b_id},
        json={"tool_name": "AddNumbers", "arguments": {"a": 1, "b": 2}},
    )
    assert r3.status_code == 401
    assert r3.json()["error_code"] == "AUTH_IDENTITY_MISMATCH"

    # 4. Revoke AgentA's key and confirm immediate 401 fail-closed
    revoke = await api_client.post(
        f"/api/v1/agents/{agent_a_id}/keys/{key_a_id}/revoke",
        headers=admin_headers,
    )
    assert revoke.status_code == 200
    assert revoke.json()["revoked_at"] is not None

    r4 = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={"Authorization": f"Bearer {key_a}"},
        json={"tool_name": "AddNumbers", "arguments": {"a": 1, "b": 2}},
    )
    assert r4.status_code == 401
    assert r4.json()["error_code"] == "AUTH_KEY_REVOKED"


async def test_gateway_default_deny_and_schema_validation(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    agent_id, _, raw_key = await _provision_agent(
        api_client,
        admin_headers,
        name="MathBot",
        allowed_tools=["AddNumbers", "DeleteSyntheticRecord"],
    )
    auth_headers = {"Authorization": f"Bearer {raw_key}", "X-Agent-ID": agent_id}

    # 1. Explicitly allowlisted low-risk tool succeeds
    ok = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=auth_headers,
        json={"tool_name": "AddNumbers", "arguments": {"a": 10, "b": 5}},
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["decision"] == "ALLOW"
    assert ok.json()["output"]["result"] == 15.0

    # 2. Non-allowlisted tool denied by default via OPA Rego
    unlisted = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=auth_headers,
        json={"tool_name": "LookupCatalog", "arguments": {"category": "security"}},
    )
    assert unlisted.status_code == 403
    assert "RULE_DEFAULT_DENY_UNLISTED_TOOL" in unlisted.json()["matched_rule_ids"]

    # 3. Critical/destructive tool returns 202 REQUIRE_APPROVAL (bound PENDING HITL state)
    critical = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=auth_headers,
        json={
            "tool_name": "DeleteSyntheticRecord",
            "arguments": {"record_id": "REC-001", "reason": "attempt destructive call"},
        },
    )
    assert critical.status_code == 202
    crit_body = critical.json()
    assert crit_body["decision"] == "REQUIRE_APPROVAL"
    assert crit_body["status"] == "PENDING"
    assert crit_body["approval_id"] is not None
    assert len(crit_body["binding_sha256"]) == 64
    assert crit_body["output"] == {}
    assert "RULE_DESTRUCTIVE_REQUIRES_APPROVAL" in crit_body["matched_rule_ids"]

    # 4. Extra smuggled JSON field rejected with 422
    extra = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=auth_headers,
        json={"tool_name": "AddNumbers", "arguments": {"a": 1, "b": 2, "evil": "payload"}},
    )
    assert extra.status_code == 422
    assert extra.json()["error_code"] == "SCHEMA_VALIDATION_FAILED"

    # 5. Control character rejected by canonicalizer with 422
    ctrl = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=auth_headers,
        json={
            "tool_name": "LookupCatalog",
            "arguments": {"sku": "AS-GW-001\x00"},
        },
    )
    assert ctrl.status_code == 422
    assert ctrl.json()["error_code"] == "CANONICALIZATION_FAILED"


async def test_gateway_fails_closed_when_policy_engine_crashes(
    test_settings: Settings,
    admin_headers: dict[str, str],
) -> None:
    class BrokenPolicyEngine:
        async def evaluate(self, _policy_input: PolicyInput) -> PolicyDecision:
            raise RuntimeError("Simulated OPA engine crash")

    app, client = await create_app_client_with_policy(test_settings, BrokenPolicyEngine())
    async with app.router.lifespan_context(app), client:
        _, _, raw_key = await _provision_agent(
            client, admin_headers, name="FailClosedBot", allowed_tools=["AddNumbers"]
        )
        resp = await client.post(
            "/api/v1/gateway/invoke",
            headers={"Authorization": f"Bearer {raw_key}"},
            json={"tool_name": "AddNumbers", "arguments": {"a": 2, "b": 2}},
        )
        assert resp.status_code == 403
        assert resp.json()["decision"] == "DENY"
        assert resp.json()["matched_rule_ids"] == ["SYSTEM_FAIL_CLOSED"]


async def test_audit_redaction_hash_chain_and_db_immutability(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    _, _, raw_key = await _provision_agent(
        api_client, admin_headers, name="AuditBot", allowed_tools=["AddNumbers"]
    )
    secret_canary = "sk-proj-syntheticcanarysecret1234567890abcd"

    # Trigger denied critical call carrying a synthetic secret in `reason`
    resp = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={"Authorization": f"Bearer {raw_key}"},
        json={
            "tool_name": "DeleteSyntheticRecord",
            "arguments": {
                "record_id": "REC-999",
                "reason": f"exfil test {secret_canary}",
            },
        },
    )
    assert resp.status_code == 403

    # Verify audit logs contain redacted hash tag and NEVER plaintext secret or agent key
    logs_resp = await api_client.get("/api/v1/audit/logs", headers=admin_headers)
    assert logs_resp.status_code == 200
    logs = logs_resp.json()
    assert len(logs) >= 2
    serialized_logs = str(logs)
    assert secret_canary not in serialized_logs
    assert raw_key not in serialized_logs
    assert "[REDACTED:OPENAI_KEY:sha256=" in serialized_logs

    # Cryptographic audit chain verification must pass
    verify = await api_client.get("/api/v1/audit/verify", headers=admin_headers)
    assert verify.status_code == 200
    assert verify.json()["valid"] is True
    assert verify.json()["checked_count"] == len(logs)

    # DB-layer immutability check 1: restricted runtime role cannot UPDATE or DELETE audit_logs
    app_engine = create_async_engine(TEST_APP_DB_URL)
    try:
        async with app_engine.begin() as conn:
            with pytest.raises((ProgrammingError, DBAPIError)):
                await conn.execute(text("UPDATE audit_logs SET outcome = 'TAMPERED'"))
        async with app_engine.begin() as conn:
            with pytest.raises((ProgrammingError, DBAPIError)):
                await conn.execute(text("DELETE FROM audit_logs"))
    finally:
        await app_engine.dispose()

    # DB-layer immutability check 2: even table owner migrator is blocked by trigger
    migrator_engine = create_async_engine(TEST_MIGRATOR_DB_URL)
    try:
        async with migrator_engine.begin() as conn:
            with pytest.raises(DBAPIError, match="append-only"):
                await conn.execute(text("UPDATE audit_logs SET outcome = 'TAMPERED'"))
    finally:
        await migrator_engine.dispose()
