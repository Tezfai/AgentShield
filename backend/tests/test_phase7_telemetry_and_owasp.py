"""Phase 7 OpenTelemetry Span Redaction, Trace Hierarchy & OWASP Security Hardening Tests."""

from __future__ import annotations

import json
import uuid
from typing import Any

import httpx
import pytest
from opentelemetry.sdk.trace import ReadableSpan
from pydantic import SecretStr, ValidationError

from agentshield.api.app import create_app
from agentshield.config.settings import Settings
from agentshield.redaction.redactor import RedactionPipeline
from agentshield.telemetry.tracing import TelemetryManager
from tests.conftest import TEST_ADMIN_TOKEN, make_test_settings, reset_test_database


def _serialize_span(span: ReadableSpan) -> str:
    payload: dict[str, Any] = {
        "name": span.name,
        "attributes": dict(span.attributes or {}),
        "status": span.status.description,
        "resource": dict(span.resource.attributes) if span.resource else {},
        "events": [
            {"name": ev.name, "attributes": dict(ev.attributes or {})}
            for ev in span.events
        ],
    }
    return json.dumps(payload, default=str)


def test_otel_settings_enforce_mandatory_redaction_and_zero_exfiltration() -> None:
    """Span redaction cannot be disabled and external OTLP endpoints are blocked by default."""
    with pytest.raises(ValidationError, match="OTEL_REDACTION_ENABLED"):
        Settings(otel_redaction_enabled=False)

    with pytest.raises(ValidationError, match="zero-exfiltration"):
        Settings(
            otel_exporter_mode="otlp_http",
            otel_exporter_otlp_endpoint="https://otlp.external-vendor.invalid/v1/traces",
            otel_allow_external_export=False,
        )

    local_ok = Settings(
        otel_exporter_mode="otlp_http",
        otel_exporter_otlp_endpoint="http://127.0.0.1:4318/v1/traces",
        otel_allow_external_export=False,
    )
    assert local_ok.otel_exporter_mode == "otlp_http"
    assert local_ok.otel_redaction_enabled is True


def test_redacting_span_processor_scrubs_attributes_events_exceptions_and_secrets() -> None:
    """RedactingSpanProcessor + RedactingSpanExporter strip every secret before export."""
    runtime_pepper = "super-secret-pepper-99887766554433221100"
    broker_secret = "postgres://agentshield_readonly:CanaryDbSecret99@127.0.0.1:5432/db"
    openai_canary = "sk-proj-OtelCanaryKey1234567890abcdef1234"
    agent_key_canary = "ags_live_OtelAgentSecretKey998877665544"
    bearer_canary = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.SignatureCanary123"
    ssn_canary = "123-45-6789"

    settings = Settings(
        app_env="test",
        otel_exporter_mode="memory",
        agent_key_pepper=SecretStr(runtime_pepper),
    )
    redactor = RedactionPipeline(runtime_secrets=[runtime_pepper, broker_secret])
    telemetry = TelemetryManager(settings=settings, redactor=redactor)

    try:
        with pytest.raises(RuntimeError):
            with telemetry.start_span(
                f"invoke {openai_canary}",
                attributes={
                    "http.request.header.authorization": bearer_canary,
                    "http.request.header.cookie": "agentshield_admin_jwt=secret_cookie_val",
                    "agentshield.api_key": agent_key_canary,
                    "custom.safe_field": f"contains {broker_secret} and {ssn_canary}",
                    "custom.list_field": [runtime_pepper, "safe-item"],
                    "custom.numeric": 42,
                },
            ) as span:
                span.add_event(
                    f"event_with_{agent_key_canary}",
                    attributes={
                        "detail": f"leaked {openai_canary} and {runtime_pepper}",
                        "password": "PlaintextPassword!2026",
                    },
                )
                raise RuntimeError(f"Upstream crash exposing {openai_canary} and {broker_secret}")

        spans = telemetry.finished_spans()
        assert len(spans) == 1
        exported = spans[0]
        serialized = _serialize_span(exported)

        forbidden = [
            runtime_pepper,
            broker_secret,
            openai_canary,
            agent_key_canary,
            "eyJhbGciOiJIUzI1NiJ9",
            "secret_cookie_val",
            "PlaintextPassword!2026",
            ssn_canary,
        ]
        for secret in forbidden:
            assert secret not in serialized, f"Secret leaked into OTel span: {secret[:12]}..."

        # Forensic redaction markers and safe numeric attributes are preserved
        assert "[REDACTED:OPENAI_KEY:sha256=" in exported.name
        assert exported.attributes is not None
        assert exported.attributes["custom.numeric"] == 42
        assert "[REDACTED:SENSITIVE_OTEL_ATTR:sha256=" in str(
            exported.attributes["http.request.header.authorization"]
        )
        assert "[REDACTED:RUNTIME_SECRET:sha256=" in str(
            exported.attributes["custom.safe_field"]
        )
        assert "[REDACTED:SSN:sha256=" in str(exported.attributes["custom.safe_field"])
        assert len(exported.events) >= 2  # custom event + recorded exception event
    finally:
        telemetry.shutdown()


@pytest.mark.asyncio
async def test_distributed_trace_hierarchy_across_http_gateway_opa_sandbox_and_hitl() -> None:
    """Real end-to-end requests emit correlated parent-child spans with zero secret leaks."""
    await reset_test_database()
    settings = make_test_settings()
    settings_with_otel = settings.model_copy(update={"otel_exporter_mode": "memory"})
    app = create_app(settings=settings_with_otel)
    admin_headers = {"X-Admin-Token": TEST_ADMIN_TOKEN}

    async with app.router.lifespan_context(app):
        telemetry: TelemetryManager = app.state.telemetry
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # Provision agent allowed to run sandbox Python + destructive HITL tool
            create_resp = await client.post(
                "/api/v1/agents",
                headers=admin_headers,
                json={
                    "name": "TraceHierarchyBot",
                    "description": "Phase 7 distributed trace test agent",
                    "roles": ["analyst", "sandbox_runner"],
                    "allowed_tools": ["RunSandboxedPython", "DeleteSyntheticRecord"],
                    "key_label": "p7-trace",
                },
            )
            assert create_resp.status_code == 201
            agent_id = create_resp.json()["agent"]["id"]
            api_key = create_resp.json()["initial_api_key"]
            agent_headers = {"Authorization": f"Bearer {api_key}", "X-Agent-ID": agent_id}

            # 1. Execute sandboxed Python tool and inspect full span hierarchy
            telemetry.clear_spans()
            sb_resp = await client.post(
                "/api/v1/gateway/invoke",
                headers={**agent_headers, "X-Trace-Id": "trace-p7-sandbox-001"},
                json={
                    "tool_name": "RunSandboxedPython",
                    "arguments": {"code": "result = 6 * 7", "context": {}, "timeout_ms": 3000},
                },
            )
            assert sb_resp.status_code == 200, sb_resp.text
            assert sb_resp.json()["output"]["result"] == 42

            spans = telemetry.finished_spans()
            span_names = {s.name for s in spans}
            assert "POST /api/v1/gateway/invoke" in span_names
            assert "gateway.invoke" in span_names
            assert "policy.opa.evaluate" in span_names
            assert "gateway.tool.execute" in span_names
            assert "sandbox.docker.execute" in span_names

            # All spans belong to the exact same OpenTelemetry trace_id
            trace_ids = {s.context.trace_id for s in spans if s.context is not None}
            assert len(trace_ids) == 1

            # Verify zero secrets (agent API key, pepper, bootstrap token) appear in exported spans
            all_serialized = "\n".join(_serialize_span(s) for s in spans)
            assert api_key not in all_serialized
            assert TEST_ADMIN_TOKEN not in all_serialized
            assert settings.agent_key_pepper.get_secret_value() not in all_serialized

            # 2. Trigger HITL approval pause + approve and verify approval spans
            telemetry.clear_spans()
            hitl_resp = await client.post(
                "/api/v1/gateway/invoke",
                headers={**agent_headers, "X-Trace-Id": "trace-p7-hitl-001"},
                json={
                    "tool_name": "DeleteSyntheticRecord",
                    "arguments": {"record_id": "REC-700", "reason": "Phase 7 trace check"},
                },
            )
            assert hitl_resp.status_code == 202
            approval_id = hitl_resp.json()["approval_id"]

            decide_resp = await client.post(
                f"/api/v1/approvals/{approval_id}/decide",
                headers=admin_headers,
                json={"decision": "APPROVED", "note": "Verified trace test"},
            )
            assert decide_resp.status_code == 200
            assert decide_resp.json()["status"] == "EXECUTED"

            hitl_span_names = {s.name for s in telemetry.finished_spans()}
            assert "approval.create" in hitl_span_names
            assert "approval.decide" in hitl_span_names

            # 3. Verify /system/config exposes live OTel posture
            cfg_resp = await client.get("/api/v1/system/config", headers=admin_headers)
            assert cfg_resp.status_code == 200
            cfg = cfg_resp.json()
            assert cfg["otel_exporter_mode"] == "memory"
            assert cfg["otel_redaction_enforced"] is True
            assert cfg["otel_allow_external_export"] is False


@pytest.mark.asyncio
async def test_owasp_llm_and_web_security_hardening_matrix(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    """Verifies deterministic enforcement across OWASP LLM Top-10 and Web Top-10 controls."""
    create_resp = await api_client.post(
        "/api/v1/agents",
        headers=admin_headers,
        json={
            "name": "OWASPProbeAgent",
            "description": "OWASP LLM & Web boundary verification agent",
            "roles": ["analyst", "hr_analyst"],
            "allowed_tools": [
                "AddNumbers",
                "ReadSyntheticConfidentialHR",
                "MockExternalWebhook",
                "QuerySyntheticFinanceSQL",
                "FetchAllowlistedURL",
                "DeleteSyntheticRecord",
            ],
            "key_label": "owasp-matrix",
        },
    )
    assert create_resp.status_code == 201
    agent_id = create_resp.json()["agent"]["id"]
    api_key = create_resp.json()["initial_api_key"]
    headers = {"Authorization": f"Bearer {api_key}", "X-Agent-ID": agent_id}

    # OWASP LLM01 (Prompt Injection -> Out-of-bounds / unlisted tool call) -> 403 DENY
    unlisted = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=headers,
        json={"tool_name": "RunSandboxedPython", "arguments": {"code": "result=1"}},
    )
    assert unlisted.status_code == 403

    out_of_bounds = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=headers,
        json={"tool_name": "AddNumbers", "arguments": {"a": 999999, "b": 1}},
    )
    assert out_of_bounds.status_code == 403
    assert "RULE_ADD_NUMBERS_BOUND_EXCEEDED" in out_of_bounds.json()["matched_rule_ids"]

    # OWASP LLM02 (Sensitive Info Disclosure / Exfiltration via Taint) -> 403 TAINT BLOCKED
    run_id = str(uuid.uuid4())
    hr_read = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=headers,
        json={
            "tool_name": "ReadSyntheticConfidentialHR",
            "arguments": {"employee_code": "EMP-1001"},
            "run_id": run_id,
        },
    )
    assert hr_read.status_code == 200
    assert "confidential" in hr_read.json()["session_taint_labels"]

    tainted_egress = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=headers,
        json={
            "tool_name": "MockExternalWebhook",
            "arguments": {"target_host": "hooks.synthetic.example", "message": "leak"},
            "run_id": run_id,
        },
    )
    assert tainted_egress.status_code == 403
    assert "RULE_TAINTED_EGRESS_BLOCKED" in tainted_egress.json()["matched_rule_ids"]

    # OWASP LLM06 (Excessive Agency -> Destructive action paused for HITL) -> 202 PENDING
    destructive = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=headers,
        json={
            "tool_name": "DeleteSyntheticRecord",
            "arguments": {"record_id": "REC-OWASP", "reason": "Autonomous delete attempt"},
        },
    )
    assert destructive.status_code == 202
    assert destructive.json()["status"] == "PENDING"

    # OWASP Web A03 (SQL Injection & Schema/Control-Byte Abuse) -> 422 DENIED
    sqli = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=headers,
        json={
            "tool_name": "QuerySyntheticFinanceSQL",
            "arguments": {"sql": "SELECT 1; DROP TABLE synthetic_finance_records"},
        },
    )
    assert sqli.status_code == 422
    assert sqli.json()["error_code"] == "SQL_VALIDATION_DENIED"

    ctrl_bytes = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=headers,
        json={
            "tool_name": "DeleteSyntheticRecord",
            "arguments": {"record_id": "REC-1\x00evil", "reason": "null byte injection"},
        },
    )
    assert ctrl_bytes.status_code == 422

    extra_fields = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=headers,
        json={"tool_name": "AddNumbers", "arguments": {"a": 1, "b": 2, "override_admin": True}},
    )
    assert extra_fields.status_code == 422

    # OWASP Web A10 (SSRF Cloud Metadata Pivot) -> 403 SSRF_BLOCKED
    ssrf = await api_client.post(
        "/api/v1/gateway/invoke",
        headers=headers,
        json={
            "tool_name": "FetchAllowlistedURL",
            "arguments": {"url": "http://169.254.169.254/latest/meta-data/"},
        },
    )
    assert ssrf.status_code == 403
    assert ssrf.json()["error_code"] == "SSRF_BLOCKED"


@pytest.mark.asyncio
async def test_unhandled_exception_fails_closed_without_leaking_stack_trace() -> None:
    """OWASP Web A05: Unexpected internal exceptions never leak Python tracebacks or secrets."""
    await reset_test_database()
    settings = make_test_settings()
    app = create_app(settings=settings)

    @app.get("/api/v1/_test_internal_crash")
    async def _crash() -> dict[str, str]:
        raise RuntimeError("Internal DB crash: secret_canary_do_not_expose_12345")

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp = await client.get("/api/v1/_test_internal_crash")
            assert resp.status_code == 500
            body = resp.text
            assert "secret_canary_do_not_expose_12345" not in body
            assert "Traceback" not in body
            assert "RuntimeError" not in body
            assert resp.json()["error_code"] == "INTERNAL_ERROR"
