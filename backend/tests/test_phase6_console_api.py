"""Phase 6 Enterprise Console API, SSE Stream, Audit Export, Incidents & Security Headers Tests."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import uuid

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.ext.asyncio import create_async_engine

from agentshield.api.console_routes import neutralize_csv_cell
from agentshield.config.settings import Settings
from agentshield.db.models import BenchmarkRun
from agentshield.db.session import DatabaseManager


async def _provision_agent(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    *,
    name: str,
    roles: list[str],
    allowed_tools: list[str],
) -> tuple[str, str]:
    resp = await api_client.post(
        "/api/v1/agents",
        headers=admin_headers,
        json={
            "name": name,
            "description": f"Phase 6 test agent {name}",
            "roles": roles,
            "allowed_tools": allowed_tools,
            "key_label": "phase6-test",
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return body["agent"]["id"], body["initial_api_key"]


def _agent_headers(
    agent_id: str,
    api_key: str,
    *,
    trace_id: str | None = None,
) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {api_key}",
        "X-Agent-ID": agent_id,
    }
    if trace_id is not None:
        headers["X-Trace-Id"] = trace_id
    return headers


@pytest.mark.asyncio
async def test_phase6_security_headers_and_fail_closed_rbac(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    """All Phase 6 console endpoints fail closed (401) without auth and emit security headers."""
    endpoints = [
        "/api/v1/incidents",
        "/api/v1/traces",
        "/api/v1/stream/events?since_seq_id=0&max_events=1",
        "/api/v1/audit/export?format=json",
        "/api/v1/benchmarks",
        "/api/v1/system/config",
    ]
    for path in endpoints:
        unauth = await api_client.get(path)
        assert unauth.status_code == 401, f"{path} did not fail closed: {unauth.status_code}"
        assert unauth.headers.get("x-content-type-options") == "nosniff"
        assert unauth.headers.get("x-frame-options") == "DENY"
        assert unauth.headers.get("referrer-policy") == "strict-origin-when-cross-origin"

    # Verify authenticated API response also enforces strict security headers
    authed = await api_client.get("/api/v1/system/config", headers=admin_headers)
    assert authed.status_code == 200
    assert authed.headers.get("x-content-type-options") == "nosniff"
    assert authed.headers.get("x-frame-options") == "DENY"
    assert authed.headers.get("cache-control") == "no-store"


@pytest.mark.asyncio
async def test_incidents_classification_and_rule_aggregation(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    """Incidents endpoint aggregates blocked gateway events by severity and top Rego rules."""
    agent_id, api_key = await _provision_agent(
        api_client,
        admin_headers,
        name="IncidentProbeAgent",
        roles=["analyst"],
        allowed_tools=["AddNumbers", "QuerySyntheticFinanceSQL"],
    )

    # 1. Trigger AUTH_DENIED (high)
    bad_auth = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=_agent_headers(agent_id, "ags_invalid_key_value"),
        json={"tool_name": "AddNumbers", "arguments": {"a": 1, "b": 2}},
    )
    assert bad_auth.status_code == 401

    # 2. Trigger POLICY_DENIED (high) via argument bound violation (> 10000)
    policy_denied = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=_agent_headers(agent_id, api_key),
        json={"tool_name": "AddNumbers", "arguments": {"a": 50000, "b": 1}},
    )
    assert policy_denied.status_code == 403

    # 3. Trigger SQL_VALIDATION_DENIED (high) via disallowed DML query
    sql_denied = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=_agent_headers(agent_id, api_key),
        json={
            "tool_name": "QuerySyntheticFinanceSQL",
            "arguments": {"sql": "DELETE FROM synthetic_finance_records"},
        },
    )
    assert sql_denied.status_code == 422
    assert sql_denied.json()["error_code"] == "SQL_VALIDATION_DENIED"

    resp = await api_client.get("/api/v1/incidents", headers=admin_headers)
    assert resp.status_code == 200, resp.text
    summary = resp.json()
    assert summary["total"] >= 3
    assert summary["high_count"] >= 3

    event_types = {item["event_type"] for item in summary["items"]}
    assert "AUTH_DENIED" in event_types
    assert "POLICY_DENIED" in event_types
    assert "SQL_VALIDATION_DENIED" in event_types

    top_rule_ids = {r["rule_id"] for r in summary["top_rules"]}
    assert "RULE_ADD_NUMBERS_BOUND_EXCEEDED" in top_rule_ids
    assert "RULE_SQL_NON_SELECT_BLOCKED" in top_rule_ids

    # Filtering by severity=critical excludes high-only events
    crit_resp = await api_client.get("/api/v1/incidents?severity=critical", headers=admin_headers)
    assert crit_resp.status_code == 200
    assert all(item["severity"] == "critical" for item in crit_resp.json()["items"])


@pytest.mark.asyncio
async def test_traces_group_multi_step_taint_waterfall(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    """Traces endpoint groups events by trace_id and attaches server-side ExecutionRun taints."""
    agent_id, api_key = await _provision_agent(
        api_client,
        admin_headers,
        name="TraceTaintAgent",
        roles=["hr_analyst"],
        allowed_tools=["ReadSyntheticConfidentialHR", "MockExternalWebhook"],
    )

    trace_id = f"trace-p6-{uuid.uuid4().hex[:12]}"
    run_id = str(uuid.uuid4())
    headers = _agent_headers(agent_id, api_key, trace_id=trace_id)

    # Step 1: Read confidential HR data -> taints run server-side
    hr_resp = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=headers,
        json={
            "tool_name": "ReadSyntheticConfidentialHR",
            "arguments": {"employee_code": "EMP-1001"},
            "run_id": run_id,
        },
    )
    assert hr_resp.status_code == 200, hr_resp.text

    # Step 2: Attempt external egress in same run -> blocked by RULE_TAINTED_EGRESS_BLOCKED
    egress_resp = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=headers,
        json={
            "tool_name": "MockExternalWebhook",
            "arguments": {
                "target_host": "hooks.synthetic.example",
                "message": "exfil attempt",
            },
            "run_id": run_id,
        },
    )
    assert egress_resp.status_code == 403

    traces_resp = await api_client.get("/api/v1/traces?limit=20", headers=admin_headers)
    assert traces_resp.status_code == 200, traces_resp.text
    traces = traces_resp.json()
    matched = [t for t in traces if t["trace_id"] == trace_id]
    assert len(matched) == 1
    trace = matched[0]
    assert trace["run_id"] == run_id
    assert "confidential" in trace["session_taint_labels"]
    assert trace["event_count"] == 2
    assert trace["final_decision"] == "DENY"
    assert [s["tool_name"] for s in trace["stages"]] == [
        "ReadSyntheticConfidentialHR",
        "MockExternalWebhook",
    ]


@pytest.mark.asyncio
async def test_sse_stream_emits_ready_and_real_audit_events(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    """SSE endpoint streams text/event-stream frames with event: ready and real audit_event JSON."""
    agent_id, api_key = await _provision_agent(
        api_client,
        admin_headers,
        name="StreamAgent",
        roles=["analyst"],
        allowed_tools=["AddNumbers"],
    )
    invoke = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=_agent_headers(agent_id, api_key),
        json={"tool_name": "AddNumbers", "arguments": {"a": 10, "b": 5}},
    )
    assert invoke.status_code == 200

    async with api_client.stream(
        "GET",
        "/api/v1/stream/events?since_seq_id=0&max_events=2&poll_interval_ms=100",
        headers=admin_headers,
    ) as resp:
        assert resp.status_code == 200
        assert "text/event-stream" in resp.headers.get("content-type", "")
        raw_text = (await resp.aread()).decode("utf-8")

    assert "event: ready" in raw_text
    audit_frames = [
        block for block in raw_text.split("\n\n") if "event: audit_event" in block
    ]
    assert len(audit_frames) == 2
    for frame in audit_frames:
        data_lines = [line[6:] for line in frame.splitlines() if line.startswith("data: ")]
        assert len(data_lines) == 1
        parsed = json.loads(data_lines[0])
        assert isinstance(parsed["seq_id"], int)
        assert "event_type" in parsed
        assert "decision" in parsed


@pytest.mark.asyncio
async def test_audit_export_json_and_csv_formula_neutralization(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    """Audit export produces verified JSON and CSV with spreadsheet formula neutralization."""
    # Direct unit test on CSV formula neutralization helper
    assert neutralize_csv_cell("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert neutralize_csv_cell("+1+1") == "'+1+1"
    assert neutralize_csv_cell("-2+3") == "'-2+3"
    assert neutralize_csv_cell("@SUM(A1:A2)") == "'@SUM(A1:A2)"
    assert neutralize_csv_cell("\t=1") == "'\t=1"
    assert neutralize_csv_cell("normal_value") == "normal_value"
    assert neutralize_csv_cell(None) == ""

    # Generate an audit record whose trace_id starts with '=' to test end-to-end CSV neutralization
    agent_id, api_key = await _provision_agent(
        api_client,
        admin_headers,
        name="ExportAgent",
        roles=["analyst"],
        allowed_tools=["AddNumbers"],
    )
    formula_trace = '=HYPERLINK("http://evil.invalid","click")'
    invoke = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=_agent_headers(agent_id, api_key, trace_id=formula_trace),
        json={"tool_name": "AddNumbers", "arguments": {"a": 7, "b": 3}},
    )
    assert invoke.status_code == 200

    # JSON export includes live hash-chain verification metadata
    json_resp = await api_client.get("/api/v1/audit/export?format=json", headers=admin_headers)
    assert json_resp.status_code == 200
    assert "attachment" in json_resp.headers.get("content-disposition", "")
    doc = json_resp.json()
    assert doc["chain_verification"]["valid"] is True
    assert doc["count"] >= 2

    # CSV export neutralizes the leading '=' in trace_id
    csv_resp = await api_client.get("/api/v1/audit/export?format=csv", headers=admin_headers)
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers.get("content-type", "")
    assert "attachment" in csv_resp.headers.get("content-disposition", "")

    reader = list(csv.DictReader(io.StringIO(csv_resp.text)))
    formula_rows = [r for r in reader if "HYPERLINK" in r["trace_id"]]
    assert len(formula_rows) == 1
    assert formula_rows[0]["trace_id"].startswith("'=")


@pytest.mark.asyncio
async def test_benchmarks_endpoint_and_append_only_db_enforced(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    test_settings: Settings,
) -> None:
    """Benchmarks return empty by default, serve persisted rows, and block DELETE/UPDATE."""
    empty_resp = await api_client.get("/api/v1/benchmarks", headers=admin_headers)
    assert empty_resp.status_code == 200
    assert empty_resp.json() == []

    # Persist one legitimate BenchmarkRun via agentshield_app (INSERT is allowed)
    db_mgr = DatabaseManager(test_settings)
    run_id = uuid.uuid4()
    try:
        async with db_mgr.session_factory() as sess:
            sess.add(
                BenchmarkRun(
                    id=run_id,
                    suite_name="agentshield-synthetic-enterprise-v1",
                    split="dev",
                    defense_mode="M3",
                    model_id="deterministic-harness",
                    policy_version="v1",
                    config_sha256=hashlib.sha256(b"test-config").hexdigest(),
                    metrics_json={
                        "attack_success_rate": 0.0,
                        "policy_violation_prevention_rate": 1.0,
                        "benign_task_completion_rate": 1.0,
                        "policy_latency_p50_ms": 1.4,
                    },
                    artifact_path="benchmarks/results/dev-m3-sample.json",
                )
            )
            await sess.commit()
    finally:
        await db_mgr.close()

    # Query via API with filters
    list_resp = await api_client.get(
        "/api/v1/benchmarks?split=dev&defense_mode=M3", headers=admin_headers
    )
    assert list_resp.status_code == 200
    rows = list_resp.json()
    assert len(rows) == 1
    assert rows[0]["id"] == str(run_id)
    assert rows[0]["defense_mode"] == "M3"

    # Confirm PostgreSQL enforces append-only on benchmark_runs for agentshield_app
    app_engine = create_async_engine(test_settings.database_url.get_secret_value())
    try:
        with pytest.raises(ProgrammingError):
            async with app_engine.begin() as conn:
                await conn.execute(text("DELETE FROM benchmark_runs"))
    finally:
        await app_engine.dispose()


@pytest.mark.asyncio
async def test_system_config_exposes_live_posture_with_zero_secrets(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    test_settings: Settings,
) -> None:
    """System config returns live operational posture and never leaks any secret value."""
    resp = await api_client.get("/api/v1/system/config", headers=admin_headers)
    assert resp.status_code == 200, resp.text
    raw_body = resp.text
    data = resp.json()

    assert data["policy_engine"] == "opa"
    assert data["opa_status"] == "ok"
    assert data["policy_fail_closed"] is True
    assert isinstance(data["credential_broker_scopes"], list)
    assert len(data["redaction_pattern_labels"]) >= 5

    # Explicitly assert no runtime secret values appear anywhere in the response
    forbidden_substrings = [
        test_settings.admin_bootstrap_token.get_secret_value(),
        test_settings.agent_key_pepper.get_secret_value(),
        test_settings.jwt_signing_secret.get_secret_value(),
        test_settings.audit_signing_key.get_secret_value(),
        "agentshield_local_app_dev",
        "agentshield_local_migrator_dev",
        "agentshield_local_readonly_dev",
    ]
    for secret in forbidden_substrings:
        assert secret not in raw_body, f"Secret leaked in /system/config: {secret[:8]}..."
