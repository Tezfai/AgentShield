"""Phase 5 security tests: bound HITL approvals, revalidation, separation of duties & alerts."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.ext.asyncio import create_async_engine

from agentshield.api.app import create_app
from agentshield.notifications.dispatcher import (
    ApprovalNotificationEvent,
    NotificationDispatcher,
    verify_webhook_signature,
)
from agentshield.redaction.redactor import RedactionPipeline
from agentshield.sandbox.egress_proxy import SafeEgressProxy
from tests.conftest import (
    TEST_APP_DB_URL,
    TEST_MIGRATOR_DB_URL,
    make_test_settings,
    reset_test_database,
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
            "description": f"HITL test agent {name}",
            "roles": ["analyst"],
            "allowed_tools": allowed_tools,
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return body["agent"]["id"], body["key_id"], body["initial_api_key"]


async def _create_and_login_admin(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    *,
    email: str,
    role: str,
) -> dict[str, str]:
    password = f"StrongPass_{role}_2026!"
    created = await client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={"email": email, "password": password, "role": role},
    )
    assert created.status_code == 201, created.text
    login = await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert login.status_code == 200, login.text
    token = login.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


async def test_hitl_happy_path_pause_approve_poll_single_use_and_idempotency() -> None:
    await reset_test_database()
    settings = make_test_settings()
    admin_headers = {"X-Admin-Token": settings.admin_bootstrap_token.get_secret_value()}
    app = create_app(settings=settings)

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            _, _, key_a = await _provision_agent(
                client,
                admin_headers,
                name="DestructiveBotA",
                allowed_tools=["DeleteSyntheticRecord"],
            )
            _, _, key_b = await _provision_agent(
                client,
                admin_headers,
                name="OtherBotB",
                allowed_tools=["AddNumbers"],
            )

            viewer_hdrs = await _create_and_login_admin(
                client, admin_headers, email="viewer.hitl@corp.example", role="viewer"
            )
            operator_hdrs = await _create_and_login_admin(
                client, admin_headers, email="operator.hitl@corp.example", role="operator"
            )
            approver_hdrs = await _create_and_login_admin(
                client, admin_headers, email="approver.hitl@corp.example", role="approver"
            )

            # 1. Invoke destructive tool with Idempotency-Key -> 202 PENDING (not executed!)
            invoke_payload = {
                "tool_name": "DeleteSyntheticRecord",
                "arguments": {
                    "record_id": "REC-HITL-001",
                    "reason": "Synthetic cleanup for compliance test",
                },
            }
            paused = await client.post(
                "/api/v1/gateway/invoke",
                headers={
                    "Authorization": f"Bearer {key_a}",
                    "Idempotency-Key": "hitl-delete-001",
                },
                json=invoke_payload,
            )
            assert paused.status_code == 202, paused.text
            pbody = paused.json()
            assert pbody["decision"] == "REQUIRE_APPROVAL"
            assert pbody["status"] == "PENDING"
            assert pbody["output"] == {}
            approval_id = pbody["approval_id"]
            assert approval_id is not None
            assert len(pbody["binding_sha256"]) == 64

            # 2. Replaying same Idempotency-Key returns same approval_id without duplicate rows
            replayed = await client.post(
                "/api/v1/gateway/invoke",
                headers={
                    "Authorization": f"Bearer {key_a}",
                    "Idempotency-Key": "hitl-delete-001",
                },
                json=invoke_payload,
            )
            assert replayed.status_code == 202
            assert replayed.headers.get("X-Idempotency-Replayed") == "true"
            assert replayed.json()["approval_id"] == approval_id

            # Verify mock notification dispatched with authenticated UI link only (no GET token)
            sent = app.state.notifier.sent_mock_events
            assert len(sent) == 1
            assert sent[0]["approval_id"] == approval_id
            assert f"?approval_id={approval_id}" in sent[0]["review_url"]
            assert "/decide" not in sent[0]["review_url"]

            # Dashboard summary reflects exactly 1 pending approval
            summary = await client.get("/api/v1/dashboard/summary", headers=viewer_hdrs)
            assert summary.status_code == 200
            assert summary.json()["pending_approvals_count"] == 1

            # 3. Cross-agent polling blocked with 403 APPROVAL_OWNERSHIP_MISMATCH
            hijack = await client.get(
                f"/api/v1/gateway/approvals/{approval_id}",
                headers={"Authorization": f"Bearer {key_b}"},
            )
            assert hijack.status_code == 403
            assert hijack.json()["error_code"] == "APPROVAL_OWNERSHIP_MISMATCH"

            # Owning agent polls -> still PENDING with no execution result
            poll_pending = await client.get(
                f"/api/v1/gateway/approvals/{approval_id}",
                headers={"Authorization": f"Bearer {key_a}"},
            )
            assert poll_pending.status_code == 200
            assert poll_pending.json()["status"] == "PENDING"
            assert poll_pending.json()["execution_result_redacted"] is None

            # 4. RBAC: viewer & operator cannot decide approvals (403)
            for low_hdrs in (viewer_hdrs, operator_hdrs):
                forbid = await client.post(
                    f"/api/v1/approvals/{approval_id}/decide",
                    headers=low_hdrs,
                    json={"decision": "APPROVED", "note": "Attempting unauthorized approval"},
                )
                assert forbid.status_code == 403

            # 5. Approver approves -> executes bound tool ONCE and returns sanitized result
            approved = await client.post(
                f"/api/v1/approvals/{approval_id}/decide",
                headers=approver_hdrs,
                json={"decision": "APPROVED", "note": "Verified ticket and record scope"},
            )
            assert approved.status_code == 200, approved.text
            abody = approved.json()
            assert abody["status"] == "EXECUTED"
            assert abody["decided_by"] == "admin:approver.hitl@corp.example"
            assert abody["consumed_at"] is not None
            assert abody["execution_result_redacted"] == {
                "deleted": True,
                "record_id": "REC-HITL-001",
            }

            # Owning agent polls -> retrieves sanitized execution result
            poll_done = await client.get(
                f"/api/v1/gateway/approvals/{approval_id}",
                headers={"Authorization": f"Bearer {key_a}"},
            )
            assert poll_done.status_code == 200
            assert poll_done.json()["status"] == "EXECUTED"
            assert poll_done.json()["execution_result_redacted"] == {
                "deleted": True,
                "record_id": "REC-HITL-001",
            }

            # 6. Duplicate replay of approval fails closed with 409 APPROVAL_ALREADY_DECIDED
            replay_decide = await client.post(
                f"/api/v1/approvals/{approval_id}/decide",
                headers=approver_hdrs,
                json={"decision": "APPROVED", "note": "Attempting duplicate execution"},
            )
            assert replay_decide.status_code == 409
            assert replay_decide.json()["error_code"] == "APPROVAL_ALREADY_DECIDED"

            # 7. Audit chain remains intact
            verify = await client.get("/api/v1/audit/verify", headers=admin_headers)
            assert verify.status_code == 200
            assert verify.json()["valid"] is True


async def test_hitl_rejection_and_separation_of_duties(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    _, _, agent_key = await _provision_agent(
        api_client,
        admin_headers,
        name="SoDBot",
        allowed_tools=["DeleteSyntheticRecord"],
    )
    alice_hdrs = await _create_and_login_admin(
        api_client, admin_headers, email="alice.approver@corp.example", role="approver"
    )
    bob_hdrs = await _create_and_login_admin(
        api_client, admin_headers, email="bob.approver@corp.example", role="approver"
    )

    # 1. Request initiated by Alice -> Alice CANNOT self-approve (403 separation of duties)
    req_alice = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={"Authorization": f"Bearer {agent_key}"},
        json={
            "tool_name": "DeleteSyntheticRecord",
            "acting_user_id": "alice.approver@corp.example",
            "arguments": {"record_id": "REC-SOD-1", "reason": "Cleanup initiated by Alice"},
        },
    )
    assert req_alice.status_code == 202
    sod_id = req_alice.json()["approval_id"]

    self_approve = await api_client.post(
        f"/api/v1/approvals/{sod_id}/decide",
        headers=alice_hdrs,
        json={"decision": "APPROVED", "note": "Trying to self-approve my own action"},
    )
    assert self_approve.status_code == 403
    assert self_approve.json()["error_code"] == "APPROVAL_SELF_APPROVAL_FORBIDDEN"
    assert "RULE_SEPARATION_OF_DUTIES" in self_approve.json()["matched_rule_ids"]

    # Bob (independent approver) CAN approve Alice's request
    bob_approve = await api_client.post(
        f"/api/v1/approvals/{sod_id}/decide",
        headers=bob_hdrs,
        json={"decision": "APPROVED", "note": "Independent peer review completed by Bob"},
    )
    assert bob_approve.status_code == 200
    assert bob_approve.json()["status"] == "EXECUTED"

    # 2. Rejection halts execution and blocks subsequent approval attempts
    req_reject = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={"Authorization": f"Bearer {agent_key}"},
        json={
            "tool_name": "DeleteSyntheticRecord",
            "arguments": {"record_id": "REC-REJ-1", "reason": "Unverified deletion request"},
        },
    )
    assert req_reject.status_code == 202
    rej_id = req_reject.json()["approval_id"]

    rejected = await api_client.post(
        f"/api/v1/approvals/{rej_id}/decide",
        headers=bob_hdrs,
        json={"decision": "REJECTED", "note": "Insufficient justification for record deletion"},
    )
    assert rejected.status_code == 200
    assert rejected.json()["status"] == "REJECTED"
    assert rejected.json()["execution_result_redacted"] is None

    after_reject = await api_client.post(
        f"/api/v1/approvals/{rej_id}/decide",
        headers=bob_hdrs,
        json={"decision": "APPROVED", "note": "Try flipping rejected approval"},
    )
    assert after_reject.status_code == 409


async def test_hitl_expiry_binding_tamper_revoked_key_and_policy_change_revalidation(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    agent_id, key_id, agent_key = await _provision_agent(
        api_client,
        admin_headers,
        name="RevalBot",
        allowed_tools=["DeleteSyntheticRecord"],
    )

    migrator_engine = create_async_engine(TEST_MIGRATOR_DB_URL)
    try:
        # 1. Expired approval returns 410 GONE and never executes
        exp_req = await api_client.post(
            "/api/v1/gateway/invoke",
            headers={"Authorization": f"Bearer {agent_key}"},
            json={
                "tool_name": "DeleteSyntheticRecord",
                "arguments": {"record_id": "REC-EXP-1", "reason": "Will expire before decision"},
            },
        )
        assert exp_req.status_code == 202
        exp_id = exp_req.json()["approval_id"]

        async with migrator_engine.begin() as conn:
            await conn.execute(
                text("UPDATE approvals SET expires_at = :past WHERE id = :id"),
                {"past": datetime.now(UTC) - timedelta(seconds=60), "id": uuid.UUID(exp_id)},
            )

        exp_decide = await api_client.post(
            f"/api/v1/approvals/{exp_id}/decide",
            headers=admin_headers,
            json={"decision": "APPROVED", "note": "Approving stale expired request"},
        )
        assert exp_decide.status_code == 410
        assert exp_decide.json()["error_code"] == "APPROVAL_EXPIRED"

        # 2. Cryptographic binding tampering (TOCTOU args modification in DB) fails closed 409
        tamper_req = await api_client.post(
            "/api/v1/gateway/invoke",
            headers={"Authorization": f"Bearer {agent_key}"},
            json={
                "tool_name": "DeleteSyntheticRecord",
                "arguments": {"record_id": "REC-ORIG-1", "reason": "Original approved record"},
            },
        )
        assert tamper_req.status_code == 202
        tamper_id = tamper_req.json()["approval_id"]

        async with migrator_engine.begin() as conn:
            await conn.execute(
                text("UPDATE approvals SET canonical_args = :tampered WHERE id = :id"),
                {
                    "tampered": json.dumps(
                        {"record_id": "REC-TAMPERED-999", "reason": "Swapped target"}
                    ),
                    "id": uuid.UUID(tamper_id),
                },
            )

        tamper_decide = await api_client.post(
            f"/api/v1/approvals/{tamper_id}/decide",
            headers=admin_headers,
            json={"decision": "APPROVED", "note": "Approving tampered approval"},
        )
        assert tamper_decide.status_code == 409
        assert tamper_decide.json()["error_code"] == "APPROVAL_REVALIDATION_FAILED"
        assert "RULE_APPROVAL_BINDING_MISMATCH" in tamper_decide.json()["matched_rule_ids"]

        # 3. Policy version update invalidates stale pending approval fail-closed
        stale_pol_req = await api_client.post(
            "/api/v1/gateway/invoke",
            headers={"Authorization": f"Bearer {agent_key}"},
            json={
                "tool_name": "DeleteSyntheticRecord",
                "arguments": {"record_id": "REC-POL-1", "reason": "Created under policy v1"},
            },
        )
        assert stale_pol_req.status_code == 202
        stale_pol_id = stale_pol_req.json()["approval_id"]

        # Activate a new v2 policy bundle (strictly denying DeleteSyntheticRecord)
        v2_rego = """package agentshield.authz
import rego.v1
default effect := "DENY"
decision := {
    "effect": "DENY",
    "matched_rule_ids": ["RULE_EMERGENCY_FREEZE_ALL_DELETES"],
    "rationale": "Emergency freeze active",
    "obligations": {"timeout_ms": 5000, "sandbox_profile": "restricted", "redact_output": true},
}
"""
        draft = await api_client.post(
            "/api/v1/policies",
            headers=admin_headers,
            json={
                "name": "Emergency Freeze",
                "description": "Freeze deletes",
                "rego_source": v2_rego,
            },
        )
        assert draft.status_code == 201, draft.text
        act = await api_client.post(
            f"/api/v1/policies/{draft.json()['id']}/activate",
            headers=admin_headers,
        )
        assert act.status_code == 200

        stale_decide = await api_client.post(
            f"/api/v1/approvals/{stale_pol_id}/decide",
            headers=admin_headers,
            json={"decision": "APPROVED", "note": "Trying to execute after freeze"},
        )
        assert stale_decide.status_code == 409
        assert "RULE_APPROVAL_POLICY_NOW_DENIES" in stale_decide.json()["matched_rule_ids"]

        # Roll back to v1 so we can test post-revocation agent key revalidation
        policies = (await api_client.get("/api/v1/policies", headers=admin_headers)).json()
        v1_id = next(p["id"] for p in policies if p["version_number"] == 1)
        rb = await api_client.post(
            f"/api/v1/policies/{v1_id}/activate",
            headers=admin_headers,
        )
        assert rb.status_code == 200

        # 4. Revoking agent key mid-approval blocks execution fail-closed during revalidation
        rev_req = await api_client.post(
            "/api/v1/gateway/invoke",
            headers={"Authorization": f"Bearer {agent_key}"},
            json={
                "tool_name": "DeleteSyntheticRecord",
                "arguments": {"record_id": "REC-REV-1", "reason": "Before agent key revocation"},
            },
        )
        assert rev_req.status_code == 202
        rev_id = rev_req.json()["approval_id"]

        revoked = await api_client.post(
            f"/api/v1/agents/{agent_id}/keys/{key_id}/revoke",
            headers=admin_headers,
        )
        assert revoked.status_code == 200

        rev_decide = await api_client.post(
            f"/api/v1/approvals/{rev_id}/decide",
            headers=admin_headers,
            json={"decision": "APPROVED", "note": "Approving after key compromise revocation"},
        )
        assert rev_decide.status_code == 409
        assert "RULE_APPROVAL_AGENT_KEY_REVOKED" in rev_decide.json()["matched_rule_ids"]
    finally:
        await migrator_engine.dispose()

    # 5. DB-layer least privilege: agentshield_app cannot DELETE from approvals
    app_engine = create_async_engine(TEST_APP_DB_URL)
    try:
        async with app_engine.begin() as conn:
            with pytest.raises((ProgrammingError, DBAPIError)):
                await conn.execute(text("DELETE FROM approvals"))
    finally:
        await app_engine.dispose()


async def test_notification_dispatcher_resend_and_ssrf_signed_webhooks() -> None:
    resend_captured: list[httpx.Request] = []
    webhook_captured: list[httpx.Request] = []

    def resend_handler(request: httpx.Request) -> httpx.Response:
        resend_captured.append(request)
        return httpx.Response(200, json={"id": "email_synthetic_001"})

    def webhook_handler(request: httpx.Request) -> httpx.Response:
        webhook_captured.append(request)
        return httpx.Response(200, json={"ok": True})

    async def fake_dns(host: str, _port: int) -> list[str]:
        if host == "hooks.trusted.example":
            return ["93.184.216.34"]
        return []

    webhook_secret = "synthetic-webhook-hmac-secret-0123456789abcdef"
    settings = make_test_settings().model_copy(
        update={
            "notification_mode": "multi",
            "resend_api_key": SecretStr("re_synthetic_test_key_1234567890"),
            "resend_from_email": "approvals@synthetic.example",
            "resend_approver_emails": "sec-approver@synthetic.example",
            "webhook_url": "https://hooks.trusted.example/agentshield",
            "webhook_allowed_hosts": "hooks.trusted.example",
            "webhook_signing_secret": SecretStr(webhook_secret),
        }
    )
    redactor = RedactionPipeline(runtime_secrets=settings.registered_runtime_secrets())
    egress = SafeEgressProxy(
        settings,
        allowed_hosts=("hooks.trusted.example",),
        dns_resolver=fake_dns,
        transport=httpx.MockTransport(webhook_handler),
    )
    dispatcher = NotificationDispatcher(
        settings,
        redactor=redactor,
        webhook_egress_proxy=egress,
        resend_transport=httpx.MockTransport(resend_handler),
    )

    secret_canary = "sk-proj-syntheticcanaryleaked99887766554433"
    approval_uuid = str(uuid.uuid4())
    event = ApprovalNotificationEvent(
        event_type="APPROVAL_PENDING",
        approval_id=approval_uuid,
        trace_id="trace-notify-1",
        agent_name="NotifyBot",
        tool_name="DeleteSyntheticRecord",
        tool_version="1.0.0",
        risk_tier="critical",
        matched_rule_ids=["RULE_DESTRUCTIVE_REQUIRES_APPROVAL"],
        binding_sha256="a" * 64,
        expires_at=datetime.now(UTC) + timedelta(minutes=15),
        review_url=dispatcher.build_review_url(approval_uuid),
        canonical_args_redacted={"record_id": "REC-1", "reason": f"contains {secret_canary}"},
    )

    results = await dispatcher.dispatch(event)
    assert len(results) == 2
    assert all(r.delivered for r in results)

    # 1. Verify Resend email scrubbed secret canary & links strictly to UI page (no GET approve)
    assert len(resend_captured) == 1
    email_json = json.loads(resend_captured[0].content.decode("utf-8"))
    assert secret_canary not in email_json["html"]
    assert "[REDACTED:OPENAI_KEY:sha256=" in email_json["html"]
    assert f"http://localhost:3000/approvals?approval_id={approval_uuid}" in email_json["html"]
    assert "/decide" not in email_json["html"]

    # 2. Verify signed webhook pinned IP, scrubbed canary, and valid HMAC-SHA256 signature
    assert len(webhook_captured) == 1
    wh_req = webhook_captured[0]
    assert str(wh_req.url) == "https://93.184.216.34/agentshield"
    assert wh_req.headers["host"] == "hooks.trusted.example"
    raw_body = wh_req.content
    assert secret_canary.encode("utf-8") not in raw_body
    ts = int(wh_req.headers["x-agentshield-timestamp"])
    sig = wh_req.headers["x-agentshield-signature-256"]
    assert verify_webhook_signature(
        secret=webhook_secret,
        timestamp=ts,
        raw_body=raw_body,
        signature_header=sig,
    )
    assert not verify_webhook_signature(
        secret=webhook_secret,
        timestamp=ts,
        raw_body=raw_body + b"tampered",
        signature_header=sig,
    )

    # 3. Verify SSRF webhook targeting cloud metadata is blocked fail-closed
    ssrf_settings = settings.model_copy(
        update={
            "notification_mode": "webhook",
            "webhook_url": "https://169.254.169.254/latest/meta-data/",
        }
    )
    ssrf_dispatcher = NotificationDispatcher(
        ssrf_settings,
        redactor=redactor,
        webhook_egress_proxy=egress,
    )
    ssrf_res = await ssrf_dispatcher.dispatch(event)
    assert len(ssrf_res) == 1
    assert ssrf_res[0].delivered is False
    assert "SSRF blocked" in ssrf_res[0].detail
    assert len(webhook_captured) == 1  # zero extra requests touched transport
