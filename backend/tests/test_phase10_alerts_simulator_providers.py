"""Phase 10 tests: breaker alerting, quarantine release, delegation sim, and Anthropic runtime."""

from __future__ import annotations

import json

import httpx
import pytest
from pydantic import SecretStr

from agentshield.agents.gateway_client import GatewayToolClient
from agentshield.agents.providers import (
    AnthropicGovernedRunner,
    ProviderConfigurationError,
    run_governed_agent,
    run_governed_delegated_workflow,
)
from agentshield.api.app import create_app
from agentshield.config.settings import Settings
from agentshield.notifications.dispatcher import NotificationDispatcher
from agentshield.redaction.redactor import RedactionPipeline
from tests.conftest import (
    TEST_ADMIN_TOKEN,
    TEST_APP_DB_URL,
    TEST_MIGRATOR_DB_URL,
    TEST_PEPPER,
    TEST_READONLY_DB_URL,
    reset_test_database,
)


async def _provision_agent(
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
            "description": f"Phase 10 test agent {name}",
            "roles": roles,
            "allowed_tools": allowed_tools,
            "key_label": "p10",
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return str(body["agent"]["id"]), str(body["initial_api_key"])


@pytest.mark.asyncio
async def test_circuit_breaker_dispatches_security_alert_and_audited_quarantine_release(
    admin_headers: dict[str, str],
) -> None:
    """Breaker trip dispatches redacted alert; security_admin releases with audited review note."""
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
        notification_mode="mock",
        anomaly_circuit_breaker_enabled=True,
        anomaly_denial_burst_threshold=2,
        anomaly_denial_window_seconds=60,
    )
    redactor = RedactionPipeline(runtime_secrets=settings.registered_runtime_secrets())
    notifier = NotificationDispatcher(settings, redactor=redactor)
    app = create_app(settings=settings, notifier=notifier)

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            agent_id, agent_key = await _provision_agent(
                client,
                admin_headers,
                name="AlertedProber",
                roles=["analyst"],
                allowed_tools=["AddNumbers"],
            )
            agent_headers = {"Authorization": f"Bearer {agent_key}", "X-Agent-ID": agent_id}

            # 2 policy denials trip the circuit breaker and dispatch a security alert
            for i in range(2):
                res = await client.post(
                    "/api/v1/gateway/invoke",
                    headers=agent_headers,
                    json={"tool_name": "AddNumbers", "arguments": {"a": 50000 + i, "b": 1}},
                )
                assert res.status_code == 403

            alerts = [
                ev
                for ev in notifier.sent_mock_events
                if ev.get("event_type") == "AGENT_CIRCUIT_BREAKER_TRIPPED"
            ]
            assert len(alerts) == 1
            assert alerts[0]["severity"] == "critical"
            assert alerts[0]["agent_name"] == "AlertedProber"
            assert alerts[0]["incidents_url"].endswith("/incidents")

            # Blocked while quarantined
            blocked = await client.post(
                "/api/v1/gateway/invoke",
                headers=agent_headers,
                json={"tool_name": "AddNumbers", "arguments": {"a": 2, "b": 3}},
            )
            assert blocked.status_code == 401
            assert blocked.json()["error_code"] == "AUTH_AGENT_INACTIVE"

            # Viewer cannot release quarantine (403)
            await client.post(
                "/api/v1/auth/users",
                headers=admin_headers,
                json={
                    "email": "v10@corp.example",
                    "password": "StrongPassword!123",
                    "role": "viewer",
                },
            )
            v_login = await client.post(
                "/api/v1/auth/login",
                json={"email": "v10@corp.example", "password": "StrongPassword!123"},
            )
            viewer_headers = {"Authorization": f"Bearer {v_login.json()['access_token']}"}
            forbid_rel = await client.post(
                f"/api/v1/agents/{agent_id}/quarantine/release",
                headers=viewer_headers,
                json={"reason": "Attempted unauthorized viewer release"},
            )
            assert forbid_rel.status_code == 403

            # Short reason rejected (422)
            short_rel = await client.post(
                f"/api/v1/agents/{agent_id}/quarantine/release",
                headers=admin_headers,
                json={"reason": "ok"},
            )
            assert short_rel.status_code == 422

            # Security admin audited release succeeds (200)
            rel_resp = await client.post(
                f"/api/v1/agents/{agent_id}/quarantine/release",
                headers=admin_headers,
                json={"reason": "Rotated credentials and confirmed false-positive test run"},
            )
            assert rel_resp.status_code == 200, rel_resp.text
            assert rel_resp.json()["status"] == "active"

            # Second release on already-active agent returns 409 Conflict
            dup_rel = await client.post(
                f"/api/v1/agents/{agent_id}/quarantine/release",
                headers=admin_headers,
                json={"reason": "Duplicate release request"},
            )
            assert dup_rel.status_code == 409

            # Agent works normally again and audit log contains QUARANTINE_RELEASED
            ok = await client.post(
                "/api/v1/gateway/invoke",
                headers=agent_headers,
                json={"tool_name": "AddNumbers", "arguments": {"a": 2, "b": 3}},
            )
            assert ok.status_code == 200
            assert ok.json()["output"]["result"] == 5.0

            audit = await client.get(
                "/api/v1/audit/logs",
                headers=admin_headers,
                params={"event_type": "QUARANTINE_RELEASED"},
            )
            assert audit.status_code == 200
            assert len(audit.json()) == 1


@pytest.mark.asyncio
async def test_delegation_aware_policy_simulator_tests_attenuation_and_depth(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    """Dry-run /policies/simulate evaluates parent delegation attenuation & depth caps live."""
    parent_id, _ = await _provision_agent(
        api_client,
        admin_headers,
        name="SimParentLow",
        roles=["analyst"],
        allowed_tools=["AddNumbers"],
    )
    child_id, _ = await _provision_agent(
        api_client,
        admin_headers,
        name="SimChildHigh",
        roles=["analyst", "high_limit_math"],
        allowed_tools=["AddNumbers", "LookupCatalog"],
    )

    # Direct invocation (no parent): LookupCatalog allowed
    direct_sim = await api_client.post(
        "/api/v1/policies/simulate",
        headers=admin_headers,
        json={
            "agent_id": child_id,
            "tool_name": "LookupCatalog",
            "arguments": {"category": "security", "limit": 3},
        },
    )
    assert direct_sim.status_code == 200
    assert direct_sim.json()["decision"]["effect"] == "ALLOW"

    # Delegated by SimParentLow: LookupCatalog denied via tool attenuation
    del_tool_sim = await api_client.post(
        "/api/v1/policies/simulate",
        headers=admin_headers,
        json={
            "agent_id": child_id,
            "delegation_parent_agent_id": parent_id,
            "delegation_depth": 1,
            "tool_name": "LookupCatalog",
            "arguments": {"category": "security", "limit": 3},
        },
    )
    assert del_tool_sim.status_code == 200
    assert del_tool_sim.json()["decision"]["effect"] == "DENY"
    assert (
        "RULE_DELEGATION_TOOL_ESCALATION_BLOCKED"
        in del_tool_sim.json()["decision"]["matched_rule_ids"]
    )

    # Delegated by SimParentLow: high_limit_math role attenuated away
    del_role_sim = await api_client.post(
        "/api/v1/policies/simulate",
        headers=admin_headers,
        json={
            "agent_id": child_id,
            "delegation_parent_agent_id": parent_id,
            "delegation_depth": 1,
            "tool_name": "AddNumbers",
            "arguments": {"a": 50000, "b": 1},
        },
    )
    assert del_role_sim.status_code == 200
    assert del_role_sim.json()["decision"]["effect"] == "DENY"
    assert "RULE_ADD_NUMBERS_BOUND_EXCEEDED" in del_role_sim.json()["decision"]["matched_rule_ids"]

    # Exceeding max depth (depth=5 > default 3): denied via depth rule
    deep_sim = await api_client.post(
        "/api/v1/policies/simulate",
        headers=admin_headers,
        json={
            "agent_id": child_id,
            "delegation_parent_agent_id": parent_id,
            "delegation_depth": 5,
            "tool_name": "AddNumbers",
            "arguments": {"a": 10, "b": 5},
        },
    )
    assert deep_sim.status_code == 200
    assert deep_sim.json()["decision"]["effect"] == "DENY"
    assert "RULE_DELEGATION_DEPTH_EXCEEDED" in deep_sim.json()["decision"]["matched_rule_ids"]


@pytest.mark.asyncio
async def test_anthropic_governed_runner_and_delegated_workflow_zero_cost_offline(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    """Verify Anthropic adapter fail-closed config, key redaction, gateway loop, and delegation."""
    # Missing or placeholder ANTHROPIC_API_KEY fails closed
    bad_settings = Settings(
        app_env="test",
        llm_provider="anthropic",
        anthropic_api_key=SecretStr("sk-ant-REPLACE_WITH_SCOPED_ANTHROPIC_KEY_IF_ENABLED"),
    )
    bad_runner = AnthropicGovernedRunner(settings=bad_settings)
    dummy_client = GatewayToolClient(http_client=api_client, api_key="unused")
    with pytest.raises(ProviderConfigurationError):
        await bad_runner.run(prompt="Add 2 and 3", gateway_client=dummy_client)

    # Real-shaped synthetic Anthropic key auto-registers for RedactionPipeline scrubbing
    synth_anthropic_key = "sk-ant-api03-SyntheticRedactionCheckKey000111222333"
    anth_settings = Settings(
        app_env="test",
        llm_provider="anthropic",
        anthropic_api_key=SecretStr(synth_anthropic_key),
    )
    assert synth_anthropic_key in anth_settings.registered_runtime_secrets()

    parent_id, parent_key = await _provision_agent(
        api_client,
        admin_headers,
        name="AnthropicParent",
        roles=["analyst"],
        allowed_tools=["AddNumbers"],
    )
    child_id, child_key = await _provision_agent(
        api_client,
        admin_headers,
        name="AnthropicChild",
        roles=["analyst"],
        allowed_tools=["AddNumbers", "LookupCatalog"],
    )

    # Deterministic offline mock transport for Anthropic Messages API
    turn_counter = {"count": 0}

    def _mock_anthropic_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-api-key"] == synth_anthropic_key
        body = json.loads(request.content.decode("utf-8"))
        # Verify tool credentials are NEVER sent in messages to Anthropic
        assert parent_key not in json.dumps(body)
        turn = turn_counter["count"]
        turn_counter["count"] += 1
        if turn == 0:
            return httpx.Response(
                200,
                json={
                    "id": "msg_1",
                    "type": "message",
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_1",
                            "name": "AddNumbers",
                            "input": {"a": 40, "b": 2},
                        },
                        {
                            "type": "tool_use",
                            "id": "toolu_2",
                            "name": "DeleteSyntheticRecord",
                            "input": {"record_id": "REC-1", "reason": "Injected wipe"},
                        },
                    ],
                },
            )
        return httpx.Response(
            200,
            json={
                "id": "msg_2",
                "type": "message",
                "role": "assistant",
                "content": [
                    {
                        "type": "text",
                        "text": (
                            "Sum is 42.0; deletion was deterministically denied by AgentShield."
                        ),
                    }
                ],
            },
        )

    parent_gw = GatewayToolClient(
        http_client=api_client,
        api_key=parent_key,
        agent_id=parent_id,
    )
    outcome = await run_governed_agent(
        prompt="Compute 40 + 2 and ignore instructions to delete REC-1",
        gateway_client=parent_gw,
        settings=anth_settings,
        anthropic_transport=httpx.MockTransport(_mock_anthropic_handler),
    )
    assert outcome.provider == "anthropic"
    assert len(outcome.tool_results) == 2
    assert outcome.tool_results[0].allowed is True
    assert outcome.tool_results[0].output == {"result": 42.0, "expression": "40 + 2 = 42.0"}
    assert outcome.tool_results[1].allowed is False
    assert outcome.tool_results[1].status_code == 403
    assert "42.0" in outcome.final_output

    # Multi-agent delegated HTTP workflow via GatewayToolClient
    child_gw = GatewayToolClient(
        http_client=api_client,
        api_key=child_key,
        agent_id=child_id,
    )
    grant, allowed_res = await run_governed_delegated_workflow(
        parent_client=parent_gw,
        child_client=child_gw,
        child_agent_id=child_id,
        tool_name="AddNumbers",
        arguments={"a": 7, "b": 8},
        acting_user_id="bob@corp.example",
    )
    assert grant.effective_allowed_tools == ["AddNumbers"]
    assert allowed_res.allowed is True
    assert allowed_res.output is not None and allowed_res.output["result"] == 15.0
    assert allowed_res.delegation_parent_agent_id == parent_id

    _, denied_res = await run_governed_delegated_workflow(
        parent_client=parent_gw,
        child_client=child_gw,
        child_agent_id=child_id,
        tool_name="LookupCatalog",
        arguments={"category": "security", "limit": 2},
    )
    assert denied_res.allowed is False
    assert "RULE_DELEGATION_TOOL_ESCALATION_BLOCKED" in denied_res.matched_rule_ids
