"""Phase 9 security tests: multi-agent delegation attenuation & denial-burst circuit breaker."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from agentshield.api.app import create_app
from agentshield.config.settings import Settings
from tests.conftest import (
    TEST_ADMIN_TOKEN,
    TEST_APP_DB_URL,
    TEST_MIGRATOR_DB_URL,
    TEST_PEPPER,
    TEST_READONLY_DB_URL,
    reset_test_database,
)


async def _create_agent(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    *,
    name: str,
    roles: list[str],
    allowed_tools: list[str],
) -> tuple[str, str]:
    resp = await client.post(
        "/api/v1/agents",
        headers=admin_headers,
        json={
            "name": name,
            "description": f"Phase 9 test agent {name}",
            "roles": roles,
            "allowed_tools": allowed_tools,
            "key_label": "p9",
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return str(body["agent"]["id"]), str(body["initial_api_key"])


@pytest.mark.asyncio
async def test_multi_agent_delegation_attenuates_tools_roles_and_blocks_escalation(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    """Delegated child can never exceed parent tools or roles, and tokens resist theft/confusion."""
    parent_id, parent_key = await _create_agent(
        api_client,
        admin_headers,
        name="OrchestratorParent",
        roles=["analyst"],
        allowed_tools=["AddNumbers"],
    )
    child_id, child_key = await _create_agent(
        api_client,
        admin_headers,
        name="PrivilegedChild",
        roles=["analyst", "high_limit_math"],
        allowed_tools=["AddNumbers", "LookupCatalog"],
    )
    other_id, other_key = await _create_agent(
        api_client,
        admin_headers,
        name="UnrelatedAgent",
        roles=["analyst"],
        allowed_tools=["AddNumbers"],
    )

    # Parent mints a short-lived signed delegation token for PrivilegedChild
    del_resp = await api_client.post(
        "/api/v1/gateway/delegations",
        headers={"Authorization": f"Bearer {parent_key}", "X-Agent-ID": parent_id},
        json={
            "child_agent_id": child_id,
            "acting_user_id": "alice@corp.example",
            "ttl_seconds": 120,
        },
    )
    assert del_resp.status_code == 201, del_resp.text
    del_body = del_resp.json()
    delegation_token = del_body["delegation_token"]
    assert del_body["delegation_depth"] == 1
    assert del_body["effective_roles"] == ["analyst"]
    assert del_body["effective_allowed_tools"] == ["AddNumbers"]

    # 1. Tool inside parent ∩ child intersection succeeds and records lineage
    ok_resp = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={
            "Authorization": f"Bearer {child_key}",
            "X-Agent-ID": child_id,
            "X-Delegation-Token": delegation_token,
        },
        json={"tool_name": "AddNumbers", "arguments": {"a": 10, "b": 25}},
    )
    assert ok_resp.status_code == 200, ok_resp.text
    ok_data = ok_resp.json()
    assert ok_data["output"]["result"] == 35.0
    assert ok_data["run_id"] == del_body["run_id"]
    assert ok_data["delegation_parent_agent_id"] == parent_id
    assert ok_data["delegation_depth"] == 1

    # 2. Tool escalation blocked: Child has LookupCatalog, Parent does NOT
    esc_tool = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={
            "Authorization": f"Bearer {child_key}",
            "X-Agent-ID": child_id,
            "X-Delegation-Token": delegation_token,
        },
        json={"tool_name": "LookupCatalog", "arguments": {"category": "security", "limit": 3}},
    )
    assert esc_tool.status_code == 403, esc_tool.text
    assert "RULE_DELEGATION_TOOL_ESCALATION_BLOCKED" in esc_tool.json()["matched_rule_ids"]

    # 3. Role attenuation enforced: Child has high_limit_math, Parent does NOT
    esc_role = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={
            "Authorization": f"Bearer {child_key}",
            "X-Agent-ID": child_id,
            "X-Delegation-Token": delegation_token,
        },
        json={"tool_name": "AddNumbers", "arguments": {"a": 50000, "b": 1}},
    )
    assert esc_role.status_code == 403, esc_role.text
    assert "RULE_ADD_NUMBERS_BOUND_EXCEEDED" in esc_role.json()["matched_rule_ids"]

    # 4. Stolen delegation token rejected when presented by a different agent
    stolen = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={
            "Authorization": f"Bearer {other_key}",
            "X-Agent-ID": other_id,
            "X-Delegation-Token": delegation_token,
        },
        json={"tool_name": "AddNumbers", "arguments": {"a": 1, "b": 2}},
    )
    assert stolen.status_code == 403, stolen.text
    assert stolen.json()["error_code"] == "DELEGATION_SUBJECT_MISMATCH"

    # 5. Admin JWT rejected as delegation token (zero token-type confusion)
    await api_client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={"email": "admin-p9@corp.example", "password": "StrongPassword!123", "role": "viewer"},
    )
    login = await api_client.post(
        "/api/v1/auth/login",
        json={"email": "admin-p9@corp.example", "password": "StrongPassword!123"},
    )
    admin_jwt = login.json()["access_token"]
    confused = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={
            "Authorization": f"Bearer {child_key}",
            "X-Agent-ID": child_id,
            "X-Delegation-Token": admin_jwt,
        },
        json={"tool_name": "AddNumbers", "arguments": {"a": 1, "b": 2}},
    )
    assert confused.status_code == 401, confused.text
    assert confused.json()["error_code"] == "DELEGATION_TOKEN_INVALID"


@pytest.mark.asyncio
async def test_delegation_bidirectional_taint_and_midflight_parent_suspension(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    """Child reads taint parent's run; suspending parent immediately voids active token."""
    parent_id, parent_key = await _create_agent(
        api_client,
        admin_headers,
        name="HRCoordinator",
        roles=["hr_analyst"],
        allowed_tools=["ReadSyntheticConfidentialHR", "MockExternalWebhook"],
    )
    child_id, child_key = await _create_agent(
        api_client,
        admin_headers,
        name="HRSubReader",
        roles=["hr_analyst"],
        allowed_tools=["ReadSyntheticConfidentialHR"],
    )

    del_resp = await api_client.post(
        "/api/v1/gateway/delegations",
        headers={"Authorization": f"Bearer {parent_key}", "X-Agent-ID": parent_id},
        json={"child_agent_id": child_id, "ttl_seconds": 120},
    )
    assert del_resp.status_code == 201, del_resp.text
    delegation_token = del_resp.json()["delegation_token"]
    shared_run_id = del_resp.json()["run_id"]

    # Child reads confidential HR data on shared delegated run -> taints shared run
    read_resp = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={
            "Authorization": f"Bearer {child_key}",
            "X-Agent-ID": child_id,
            "X-Delegation-Token": delegation_token,
        },
        json={
            "tool_name": "ReadSyntheticConfidentialHR",
            "arguments": {"employee_code": "EMP-101"},
        },
    )
    assert read_resp.status_code == 200, read_resp.text
    assert "confidential" in read_resp.json()["session_taint_labels"]

    # Parent cannot launder taint by calling external webhook on the same run
    exfil = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={"Authorization": f"Bearer {parent_key}", "X-Agent-ID": parent_id},
        json={
            "tool_name": "MockExternalWebhook",
            "run_id": shared_run_id,
            "arguments": {"target_host": "hooks.synthetic.example", "message": "leak attempt"},
        },
    )
    assert exfil.status_code == 403, exfil.text
    assert "RULE_TAINTED_EGRESS_BLOCKED" in exfil.json()["matched_rule_ids"]

    # Suspending parent mid-flight immediately invalidates child's active delegation token
    suspend = await api_client.patch(
        f"/api/v1/agents/{parent_id}/status",
        headers=admin_headers,
        json={"status": "suspended"},
    )
    assert suspend.status_code == 200, suspend.text

    after_suspend = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={
            "Authorization": f"Bearer {child_key}",
            "X-Agent-ID": child_id,
            "X-Delegation-Token": delegation_token,
        },
        json={
            "tool_name": "ReadSyntheticConfidentialHR",
            "arguments": {"employee_code": "EMP-102"},
        },
    )
    assert after_suspend.status_code == 403, after_suspend.text
    assert after_suspend.json()["error_code"] == "DELEGATION_PARENT_INACTIVE"


@pytest.mark.asyncio
async def test_delegation_multihop_cycles_depth_and_scope_limits(
    admin_headers: dict[str, str],
) -> None:
    """Enforce multi-hop attenuation, cycle prevention, self-delegation block, and depth cap."""
    await reset_test_database()
    settings = Settings(
        app_env="test",
        database_url=SecretStr(TEST_APP_DB_URL),
        database_migration_url=SecretStr(TEST_MIGRATOR_DB_URL),
        readonly_database_url=SecretStr(TEST_READONLY_DB_URL),
        agent_key_pepper=SecretStr(TEST_PEPPER),
        admin_bootstrap_token=SecretStr(TEST_ADMIN_TOKEN),
        policy_engine="opa",
        opa_url="http://127.0.0.1:8181",
        llm_provider="mock",
        openai_tracing_disabled=True,
        delegation_max_depth=2,
    )
    app = create_app(settings=settings)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            a_id, a_key = await _create_agent(
                client,
                admin_headers,
                name="ChainA",
                roles=["analyst"],
                allowed_tools=["AddNumbers", "LookupCatalog"],
            )
            b_id, b_key = await _create_agent(
                client,
                admin_headers,
                name="ChainB",
                roles=["analyst"],
                allowed_tools=["AddNumbers"],
            )
            c_id, c_key = await _create_agent(
                client,
                admin_headers,
                name="ChainC",
                roles=["analyst"],
                allowed_tools=["AddNumbers", "LookupCatalog"],
            )
            d_id, _ = await _create_agent(
                client,
                admin_headers,
                name="ChainD",
                roles=["analyst"],
                allowed_tools=["AddNumbers"],
            )

            # Self-delegation blocked
            self_del = await client.post(
                "/api/v1/gateway/delegations",
                headers={"Authorization": f"Bearer {a_key}", "X-Agent-ID": a_id},
                json={"child_agent_id": a_id},
            )
            assert self_del.status_code == 403
            assert self_del.json()["error_code"] == "DELEGATION_SELF_FORBIDDEN"

            # Explicit scoped_tools outside parent scope blocked
            bad_scope = await client.post(
                "/api/v1/gateway/delegations",
                headers={"Authorization": f"Bearer {a_key}", "X-Agent-ID": a_id},
                json={"child_agent_id": b_id, "scoped_tools": ["RunSandboxedPython"]},
            )
            assert bad_scope.status_code == 403
            assert bad_scope.json()["error_code"] == "DELEGATION_SCOPE_EXCEEDED"

            # Hop 1: A -> B (depth 1)
            hop1 = await client.post(
                "/api/v1/gateway/delegations",
                headers={"Authorization": f"Bearer {a_key}", "X-Agent-ID": a_id},
                json={"child_agent_id": b_id},
            )
            assert hop1.status_code == 201
            tok_ab = hop1.json()["delegation_token"]

            # Cycle check: B -> A rejected
            cycle = await client.post(
                "/api/v1/gateway/delegations",
                headers={
                    "Authorization": f"Bearer {b_key}",
                    "X-Agent-ID": b_id,
                    "X-Delegation-Token": tok_ab,
                },
                json={"child_agent_id": a_id},
            )
            assert cycle.status_code == 403
            assert cycle.json()["error_code"] == "DELEGATION_CYCLE_DETECTED"

            # Hop 2: B -> C (depth 2, effective_allowed_tools narrows to AddNumbers via B!)
            hop2 = await client.post(
                "/api/v1/gateway/delegations",
                headers={
                    "Authorization": f"Bearer {b_key}",
                    "X-Agent-ID": b_id,
                    "X-Delegation-Token": tok_ab,
                },
                json={"child_agent_id": c_id},
            )
            assert hop2.status_code == 201
            tok_bc = hop2.json()["delegation_token"]
            assert hop2.json()["delegation_depth"] == 2
            assert hop2.json()["effective_allowed_tools"] == ["AddNumbers"]

            # C cannot call LookupCatalog even though BOTH A and C hold it, because B lacks it!
            narrowed_deny = await client.post(
                "/api/v1/gateway/invoke",
                headers={
                    "Authorization": f"Bearer {c_key}",
                    "X-Agent-ID": c_id,
                    "X-Delegation-Token": tok_bc,
                },
                json={"tool_name": "LookupCatalog", "arguments": {"category": "security"}},
            )
            assert narrowed_deny.status_code == 403
            assert (
                "RULE_DELEGATION_TOOL_ESCALATION_BLOCKED"
                in narrowed_deny.json()["matched_rule_ids"]
            )

            # Hop 3: C -> D exceeds max_depth=2 -> rejected
            hop3 = await client.post(
                "/api/v1/gateway/delegations",
                headers={
                    "Authorization": f"Bearer {c_key}",
                    "X-Agent-ID": c_id,
                    "X-Delegation-Token": tok_bc,
                },
                json={"child_agent_id": d_id},
            )
            assert hop3.status_code == 403
            assert hop3.json()["error_code"] == "DELEGATION_DEPTH_EXCEEDED"


@pytest.mark.asyncio
async def test_automated_denial_burst_circuit_breaker_quarantines_agent(
    admin_headers: dict[str, str],
) -> None:
    """Exceeding security denial burst threshold automatically suspends agent & emits incident."""
    await reset_test_database()
    settings = Settings(
        app_env="test",
        database_url=SecretStr(TEST_APP_DB_URL),
        database_migration_url=SecretStr(TEST_MIGRATOR_DB_URL),
        readonly_database_url=SecretStr(TEST_READONLY_DB_URL),
        agent_key_pepper=SecretStr(TEST_PEPPER),
        admin_bootstrap_token=SecretStr(TEST_ADMIN_TOKEN),
        policy_engine="opa",
        opa_url="http://127.0.0.1:8181",
        llm_provider="mock",
        openai_tracing_disabled=True,
        anomaly_circuit_breaker_enabled=True,
        anomaly_denial_burst_threshold=3,
        anomaly_denial_window_seconds=60,
    )
    app = create_app(settings=settings)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            agent_id, agent_key = await _create_agent(
                client,
                admin_headers,
                name="CompromisedProber",
                roles=["analyst"],
                allowed_tools=["AddNumbers"],
            )
            agent_headers = {"Authorization": f"Bearer {agent_key}", "X-Agent-ID": agent_id}

            # Trigger 3 consecutive policy denials (exceeding AddNumbers ceiling)
            for idx in range(3):
                denied = await client.post(
                    "/api/v1/gateway/invoke",
                    headers=agent_headers,
                    json={"tool_name": "AddNumbers", "arguments": {"a": 99999 + idx, "b": 1}},
                )
                assert denied.status_code == 403, denied.text

            # 4th call (even completely benign!) must now fail closed because agent was quarantined
            blocked_after_trip = await client.post(
                "/api/v1/gateway/invoke",
                headers=agent_headers,
                json={"tool_name": "AddNumbers", "arguments": {"a": 1, "b": 2}},
            )
            assert blocked_after_trip.status_code == 401, blocked_after_trip.text
            assert blocked_after_trip.json()["error_code"] == "AUTH_AGENT_INACTIVE"

            # Verify CRITICAL incident recorded in /api/v1/incidents
            inc_resp = await client.get("/api/v1/incidents", headers=admin_headers)
            assert inc_resp.status_code == 200
            inc_data: dict[str, Any] = inc_resp.json()
            breaker_events = [
                item
                for item in inc_data["items"]
                if item["event_type"] == "AGENT_CIRCUIT_BREAKER_TRIPPED"
            ]
            assert len(breaker_events) == 1
            assert breaker_events[0]["severity"] == "critical"
            assert "RULE_ANOMALY_DENIAL_BURST_QUARANTINE" in breaker_events[0]["matched_rule_ids"]

            # Verify /api/v1/system/config exposes Phase 9 guardrails with zero secrets
            cfg_resp = await client.get("/api/v1/system/config", headers=admin_headers)
            assert cfg_resp.status_code == 200
            cfg = cfg_resp.json()
            assert cfg["delegation_max_depth"] == 3
            assert cfg["anomaly_circuit_breaker_enabled"] is True
            assert cfg["anomaly_denial_burst_threshold"] == 3
            assert cfg["anomaly_denial_window_seconds"] == 60

            # Verify cryptographic integrity of the entire append-only audit ledger
            verify_resp = await client.get("/api/v1/audit/verify", headers=admin_headers)
            assert verify_resp.status_code == 200
            assert verify_resp.json()["valid"] is True
