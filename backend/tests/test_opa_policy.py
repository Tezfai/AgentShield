"""Integration tests for OPA/Rego evaluation, versioning, simulation, and fail-closed outage."""

from __future__ import annotations

import httpx

from agentshield.api.app import create_app
from agentshield.policy.phase1_baseline import Phase1BaselinePolicyEngine
from tests.conftest import make_test_settings, reset_test_database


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
            "description": f"OPA test agent {name}",
            "roles": roles,
            "allowed_tools": allowed_tools,
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return body["agent"]["id"], body["initial_api_key"]


async def test_opa_argument_level_policies_and_dashboard_summary(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    health = await api_client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["opa"] == "ok"

    _, standard_key = await _create_agent(
        api_client,
        admin_headers,
        name="StandardMathBot",
        roles=["analyst"],
        allowed_tools=["AddNumbers", "LookupCatalog"],
    )
    _, high_limit_key = await _create_agent(
        api_client,
        admin_headers,
        name="HighLimitMathBot",
        roles=["high_limit_math"],
        allowed_tools=["AddNumbers"],
    )

    # 1. Within Rego argument bound (<= 10000) -> ALLOW
    ok = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={"Authorization": f"Bearer {standard_key}"},
        json={"tool_name": "AddNumbers", "arguments": {"a": 100, "b": 250}},
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["output"]["result"] == 350.0
    assert ok.json()["policy_version"].startswith("v1:")

    # 2. Exceeds Rego argument bound (> 10000) without role -> DENY
    blocked = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={"Authorization": f"Bearer {standard_key}"},
        json={"tool_name": "AddNumbers", "arguments": {"a": 25000, "b": 1}},
    )
    assert blocked.status_code == 403
    assert "RULE_ADD_NUMBERS_BOUND_EXCEEDED" in blocked.json()["matched_rule_ids"]

    # 3. Same large argument WITH high_limit_math role -> ALLOW
    elevated = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={"Authorization": f"Bearer {high_limit_key}"},
        json={"tool_name": "AddNumbers", "arguments": {"a": 25000, "b": 1}},
    )
    assert elevated.status_code == 200
    assert elevated.json()["output"]["result"] == 25001.0

    # 4. Dashboard summary returns real PostgreSQL counts
    summary = await api_client.get("/api/v1/dashboard/summary", headers=admin_headers)
    assert summary.status_code == 200
    data = summary.json()
    assert data["agents_total"] == 2
    assert data["tools_total"] >= 3
    assert data["opa_status"] == "ok"
    assert data["audit_allowed_count"] == 2
    assert data["audit_denied_count"] == 1
    assert data["audit_chain_valid"] is True


async def test_policy_versioning_validation_simulation_activation_and_rollback(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    agent_id, api_key = await _create_agent(
        api_client,
        admin_headers,
        name="PolicyLifecycleBot",
        roles=["analyst"],
        allowed_tools=["AddNumbers", "DeleteSyntheticRecord"],
    )

    # 1. Active policy v1 seeded automatically
    active_v1 = await api_client.get("/api/v1/policies/active", headers=admin_headers)
    assert active_v1.status_code == 200
    v1_body = active_v1.json()
    assert v1_body["version_number"] == 1
    assert v1_body["status"] == "active"

    # 2. Invalid Rego syntax rejected with 422 without disturbing active v1
    invalid_draft = await api_client.post(
        "/api/v1/policies",
        headers=admin_headers,
        json={
            "name": "broken-policy",
            "description": "Invalid Rego syntax test",
            "rego_source": "package agentshield.authz\nimport rego.v1\ndecision := { broken syntax",
        },
    )
    assert invalid_draft.status_code == 422
    assert invalid_draft.json()["error_code"] == "POLICY_COMPILATION_ERROR"

    # Missing package declaration also rejected
    wrong_pkg = await api_client.post(
        "/api/v1/policies",
        headers=admin_headers,
        json={
            "name": "wrong-package",
            "description": "Wrong package name",
            "rego_source": "package wrong.pkg\nimport rego.v1\ndecision := {}",
        },
    )
    assert wrong_pkg.status_code == 422

    # 3. Create valid stricter v2 draft (tightens AddNumbers bound from 10000 to 50)
    v2_rego = v1_body["rego_source"].replace("> 10000", "> 50")
    draft_resp = await api_client.post(
        "/api/v1/policies",
        headers=admin_headers,
        json={
            "name": "strict-math-v2",
            "description": "Tighten AddNumbers argument limit to 50",
            "rego_source": v2_rego,
        },
    )
    assert draft_resp.status_code == 201, draft_resp.text
    v2_body = draft_resp.json()
    assert v2_body["version_number"] == 2
    assert v2_body["status"] == "draft"

    # 4. Simulate active v1 vs draft v2 BEFORE activation (dry-run; no side effects)
    sim_v1 = await api_client.post(
        "/api/v1/policies/simulate",
        headers=admin_headers,
        json={
            "agent_id": agent_id,
            "tool_name": "AddNumbers",
            "arguments": {"a": 100, "b": 1},
        },
    )
    assert sim_v1.status_code == 200
    assert sim_v1.json()["decision"]["effect"] == "ALLOW"

    sim_v2 = await api_client.post(
        "/api/v1/policies/simulate",
        headers=admin_headers,
        json={
            "agent_id": agent_id,
            "tool_name": "AddNumbers",
            "arguments": {"a": 100, "b": 1},
            "policy_version_id": v2_body["id"],
        },
    )
    assert sim_v2.status_code == 200
    assert sim_v2.json()["decision"]["effect"] == "DENY"
    assert "RULE_ADD_NUMBERS_BOUND_EXCEEDED" in sim_v2.json()["decision"]["matched_rule_ids"]

    # Live gateway STILL uses v1 before activation -> ALLOW for a=100
    pre_act = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"tool_name": "AddNumbers", "arguments": {"a": 100, "b": 1}},
    )
    assert pre_act.status_code == 200

    # 5. Activate v2 -> live gateway immediately enforces strict bound -> DENY for a=100
    act_v2 = await api_client.post(
        f"/api/v1/policies/{v2_body['id']}/activate",
        headers=admin_headers,
    )
    assert act_v2.status_code == 200
    assert act_v2.json()["status"] == "active"

    post_act = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"tool_name": "AddNumbers", "arguments": {"a": 100, "b": 1}},
    )
    assert post_act.status_code == 403
    assert post_act.json()["policy_version"].startswith("v2:")
    assert "RULE_ADD_NUMBERS_BOUND_EXCEEDED" in post_act.json()["matched_rule_ids"]

    # 6. Roll back to archived v1 -> a=100 immediately allowed again
    rollback = await api_client.post(
        f"/api/v1/policies/{v1_body['id']}/activate",
        headers=admin_headers,
    )
    assert rollback.status_code == 200
    assert rollback.json()["status"] == "active"

    after_rollback = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"tool_name": "AddNumbers", "arguments": {"a": 100, "b": 1}},
    )
    assert after_rollback.status_code == 200
    assert after_rollback.json()["policy_version"].startswith("v1:")

    # Confirm hash chain remains valid across all policy mutations
    verify = await api_client.get("/api/v1/audit/verify", headers=admin_headers)
    assert verify.status_code == 200
    assert verify.json()["valid"] is True


async def test_gateway_fails_closed_when_opa_is_unreachable(
    admin_headers: dict[str, str],
) -> None:
    await reset_test_database()
    unreachable_settings = make_test_settings(opa_url="http://127.0.0.1:19999")
    app = create_app(settings=unreachable_settings)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            health = await client.get("/api/v1/health")
            assert health.status_code == 503
            assert health.json()["opa"] == "unavailable"

            _, raw_key = await _create_agent(
                client,
                admin_headers,
                name="OutageBot",
                roles=["analyst"],
                allowed_tools=["AddNumbers"],
            )
            invoke = await client.post(
                "/api/v1/gateway/invoke",
                headers={"Authorization": f"Bearer {raw_key}"},
                json={"tool_name": "AddNumbers", "arguments": {"a": 1, "b": 2}},
            )
            assert invoke.status_code == 403
            assert invoke.json()["decision"] == "DENY"
            assert invoke.json()["matched_rule_ids"] == ["SYSTEM_FAIL_CLOSED"]


async def test_phase1_baseline_engine_remains_pluggable(
    admin_headers: dict[str, str],
) -> None:
    await reset_test_database()
    settings = make_test_settings()
    app = create_app(settings=settings, policy_engine=Phase1BaselinePolicyEngine())
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            _, raw_key = await _create_agent(
                client,
                admin_headers,
                name="BaselinePlugBot",
                roles=["analyst"],
                allowed_tools=["AddNumbers"],
            )
            ok = await client.post(
                "/api/v1/gateway/invoke",
                headers={"Authorization": f"Bearer {raw_key}"},
                json={"tool_name": "AddNumbers", "arguments": {"a": 50000, "b": 1}},
            )
            assert ok.status_code == 200
            assert ok.json()["policy_version"] == "phase1-baseline-default-deny-v1"
