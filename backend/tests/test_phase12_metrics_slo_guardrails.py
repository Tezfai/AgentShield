"""Phase 12 tests: Prometheus metrics, live SLO telemetry, and Rego security guardrails."""

from __future__ import annotations

import httpx
import pytest
from pydantic import SecretStr

from agentshield.api.app import create_app
from agentshield.config.settings import Settings
from agentshield.policy.guardrails import DEFAULT_POLICY_GUARDRAILS
from tests.conftest import (
    TEST_ADMIN_TOKEN,
    TEST_APP_DB_URL,
    TEST_MIGRATOR_DB_URL,
    TEST_PEPPER,
    TEST_READONLY_DB_URL,
    reset_test_database,
)

TEST_AUDIT_SIGNING_KEY = "phase12-test-audit-signing-key-0123456789abcdef0123456789abcdef"


def _build_test_settings(*, burst_threshold: int = 3) -> Settings:
    return Settings(
        app_env="test",
        database_url=SecretStr(TEST_APP_DB_URL),
        database_migration_url=SecretStr(TEST_MIGRATOR_DB_URL),
        readonly_database_url=SecretStr(TEST_READONLY_DB_URL),
        agent_key_pepper=SecretStr(TEST_PEPPER),
        admin_bootstrap_token=SecretStr(TEST_ADMIN_TOKEN),
        audit_signing_key=SecretStr(TEST_AUDIT_SIGNING_KEY),
        policy_engine="opa",
        opa_url="http://127.0.0.1:8181",
        llm_provider="mock",
        openai_tracing_disabled=True,
        notification_mode="mock",
        anomaly_circuit_breaker_enabled=True,
        anomaly_denial_burst_threshold=burst_threshold,
        anomaly_denial_window_seconds=60,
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
            "description": f"Phase 12 test agent {name}",
            "roles": roles,
            "allowed_tools": allowed_tools,
            "key_label": "initial",
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return str(body["agent"]["id"]), str(body["initial_api_key"])


async def _create_role_headers(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    *,
    email: str,
    role: str,
) -> dict[str, str]:
    created = await client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={"email": email, "password": "StrongPassword!123", "role": role},
    )
    assert created.status_code == 201, created.text
    login = await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "StrongPassword!123"},
    )
    assert login.status_code == 200, login.text
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


@pytest.mark.asyncio
async def test_prometheus_metrics_and_live_slo_snapshot_bounded_cardinality(
    admin_headers: dict[str, str],
) -> None:
    """Verify RBAC-gated Prometheus 0.0.4 export and live SLO telemetry without secret leakage."""
    await reset_test_database()
    settings = _build_test_settings(burst_threshold=2)
    app = create_app(settings=settings)

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            # Unauthenticated access to metrics and SLO must fail closed (401)
            assert (await client.get("/api/v1/metrics")).status_code == 401
            assert (await client.get("/api/v1/system/slo")).status_code == 401

            viewer_headers = await _create_role_headers(
                client, admin_headers, email="viewer12@agentshield.local", role="viewer"
            )
            approver_headers = await _create_role_headers(
                client, admin_headers, email="approver12@agentshield.local", role="approver"
            )

            agent_id, raw_key = await _provision_agent(
                client,
                admin_headers,
                name="MetricsTelemetryAgent",
                roles=["analyst"],
                allowed_tools=["AddNumbers", "DeleteSyntheticRecord"],
            )
            breaker_id, breaker_key = await _provision_agent(
                client,
                admin_headers,
                name="BurstDeniedAgent",
                roles=["analyst"],
                allowed_tools=["AddNumbers"],
            )

            # 1. Allowed tool invocation
            allow_resp = await client.post(
                "/api/v1/gateway/invoke",
                headers={"Authorization": f"Bearer {raw_key}", "X-Agent-ID": agent_id},
                json={"tool_name": "AddNumbers", "arguments": {"a": 7, "b": 5}},
            )
            assert allow_resp.status_code == 200, allow_resp.text

            # 2. HITL REQUIRE_APPROVAL creation + execution
            secret_canary = "sk-live-canary-NEVER-EMIT-IN-METRICS-99999"
            pending_resp = await client.post(
                "/api/v1/gateway/invoke",
                headers={"Authorization": f"Bearer {raw_key}", "X-Agent-ID": agent_id},
                json={
                    "tool_name": "DeleteSyntheticRecord",
                    "arguments": {
                        "record_id": "REC-1200",
                        "reason": f"cleanup with {secret_canary}",
                    },
                    "acting_user_id": "requester-user-12",
                },
            )
            assert pending_resp.status_code == 202, pending_resp.text
            approval_id = str(pending_resp.json()["approval_id"])

            approve_resp = await client.post(
                f"/api/v1/approvals/{approval_id}/decide",
                headers=approver_headers,
                json={"decision": "APPROVED", "note": "Verified synthetic delete"},
            )
            assert approve_resp.status_code == 200, approve_resp.text
            assert approve_resp.json()["status"] == "EXECUTED"

            # 3. Deterministic policy denials to trip anomaly circuit breaker (threshold=2)
            for _ in range(2):
                denied = await client.post(
                    "/api/v1/gateway/invoke",
                    headers={"Authorization": f"Bearer {breaker_key}", "X-Agent-ID": breaker_id},
                    json={"tool_name": "LookupCatalog", "arguments": {"limit": 2}},
                )
                assert denied.status_code == 403, denied.text

            # 4. SOC emergency containment on agent_id
            contain_resp = await client.post(
                f"/api/v1/agents/{agent_id}/contain",
                headers=admin_headers,
                json={"reason": "Phase 12 telemetry verification containment"},
            )
            assert contain_resp.status_code == 200, contain_resp.text

            # Inspect authenticated Prometheus exposition text as viewer
            prom_resp = await client.get("/api/v1/metrics", headers=viewer_headers)
            assert prom_resp.status_code == 200
            assert prom_resp.headers["content-type"].startswith("text/plain; version=0.0.4")
            prom_text = prom_resp.text

            # Required metric families exist with expected values
            assert "agentshield_gateway_requests_total" in prom_text
            assert (
                'agentshield_gateway_requests_total{outcome="ALLOW",tool="AddNumbers"} 1'
                in prom_text
            )
            hitl_metric = (
                'agentshield_gateway_requests_total'
                '{outcome="REQUIRE_APPROVAL",tool="DeleteSyntheticRecord"} 1'
            )
            assert hitl_metric in prom_text
            assert (
                'agentshield_gateway_requests_total{outcome="POLICY_DENIED",tool="LookupCatalog"} 2'
                in prom_text
            )
            assert "agentshield_policy_decisions_total" in prom_text
            assert 'agentshield_approvals_total{status="PENDING"} 1' in prom_text
            assert 'agentshield_approvals_total{status="EXECUTED"} 1' in prom_text
            assert "agentshield_circuit_breaker_trips_total 1" in prom_text
            assert "agentshield_emergency_containments_total 1" in prom_text
            assert "agentshield_policy_eval_duration_ms_bucket" in prom_text
            assert "agentshield_gateway_mediation_duration_ms_bucket" in prom_text

            # Bounded-cardinality & secret-isolation invariant: NO agent IDs, raw keys, or args
            assert agent_id not in prom_text
            assert breaker_id not in prom_text
            assert raw_key not in prom_text
            assert secret_canary not in prom_text

            # Inspect structured SLO snapshot
            slo_resp = await client.get("/api/v1/system/slo", headers=viewer_headers)
            assert slo_resp.status_code == 200, slo_resp.text
            slo = slo_resp.json()
            assert slo["total_gateway_requests"] >= 4
            assert slo["total_policy_evaluations"] >= 4
            assert slo["decisions"]["ALLOW"] >= 1
            assert slo["decisions"]["REQUIRE_APPROVAL"] >= 1
            assert slo["decisions"]["DENY"] >= 2
            assert slo["fail_closed_events"] == 0
            assert slo["fail_closed_zero_target_met"] is True
            assert slo["circuit_breaker_trips"] == 1
            assert slo["emergency_containments"] == 1
            assert slo["approvals_created"] == 1
            assert slo["approvals_executed"] == 1
            assert slo["policy_eval_p50_ms"] is not None
            assert slo["policy_eval_p95_ms"] is not None
            assert slo["policy_eval_p99_ms"] is not None
            assert slo["gateway_p50_ms"] is not None
            assert slo["gateway_p95_ms"] is not None


@pytest.mark.asyncio
async def test_pre_activation_policy_guardrails_pass_default_and_catch_weakened_draft(
    admin_headers: dict[str, str],
) -> None:
    """Verify 8-case Rego guardrails pass live authz.rego and reject weakened drafts."""
    await reset_test_database()
    settings = _build_test_settings()
    app = create_app(settings=settings)

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            # Unauthenticated access must fail closed
            unauth = await client.post("/api/v1/policies/verify-guardrails", json={})
            assert unauth.status_code == 401

            viewer_headers = await _create_role_headers(
                client, admin_headers, email="guardrail-viewer@agentshield.local", role="viewer"
            )

            # 1. Default active authz.rego must pass all 8 mandatory invariants
            active_resp = await client.post(
                "/api/v1/policies/verify-guardrails",
                headers=viewer_headers,
                json={},
            )
            assert active_resp.status_code == 200, active_resp.text
            active_report = active_resp.json()
            assert active_report["all_passed"] is True
            assert active_report["total_count"] == len(DEFAULT_POLICY_GUARDRAILS) == 8
            assert active_report["passed_count"] == 8
            assert active_report["failed_count"] == 0
            returned_ids = [r["id"] for r in active_report["results"]]
            assert returned_ids == [spec.id for spec in DEFAULT_POLICY_GUARDRAILS]
            assert all(r["passed"] is True for r in active_report["results"])

            # 2. Weakened candidate Rego that unconditionally ALLOWs must fail all 8 invariants
            weakened_rego = """package agentshield.authz

import rego.v1

decision := {
    "effect": "ALLOW",
    "matched_rule_ids": ["WEAK_ALLOW_ALL"],
    "rationale": "Insecure draft removing guardrails",
    "obligations": {
        "timeout_ms": 5000,
        "sandbox_profile": "none",
        "redact_output": false
    }
}
"""
            weak_resp = await client.post(
                "/api/v1/policies/verify-guardrails",
                headers=viewer_headers,
                json={"rego_source": weakened_rego},
            )
            assert weak_resp.status_code == 200, weak_resp.text
            weak_report = weak_resp.json()
            assert weak_report["all_passed"] is False
            assert weak_report["failed_count"] == 8
            assert weak_report["passed_count"] == 0
            assert weak_report["evaluated_source"] == "candidate_rego"
            assert all(r["actual_effect"] == "ALLOW" for r in weak_report["results"])

            # 3. Syntactically invalid Rego fails closed with 422 POLICY_COMPILATION_ERROR
            bad_resp = await client.post(
                "/api/v1/policies/verify-guardrails",
                headers=viewer_headers,
                json={"rego_source": "package agentshield.authz\nthis is not valid rego {{"},
            )
            assert bad_resp.status_code == 422, bad_resp.text
            assert bad_resp.json()["error_code"] == "POLICY_COMPILATION_ERROR"

            # 4. Live active policy stays untouched after isolated draft verification
            agent_id, raw_key = await _provision_agent(
                client,
                admin_headers,
                name="IsolationCheckAgent",
                roles=["analyst"],
                allowed_tools=["AddNumbers"],
            )
            still_denied = await client.post(
                "/api/v1/gateway/invoke",
                headers={"Authorization": f"Bearer {raw_key}", "X-Agent-ID": agent_id},
                json={"tool_name": "LookupCatalog", "arguments": {"limit": 1}},
            )
            assert still_denied.status_code == 403, still_denied.text
            assert still_denied.json()["error_code"] == "POLICY_DENIED"
