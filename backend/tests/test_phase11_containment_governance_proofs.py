"""Phase 11 tests: SOC containment, permissions governance, manifest repin, and offline proofs."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from agentshield.api.app import create_app
from agentshield.audit.verifier import (
    _cli_main,
    compute_proof_bundle_sha256,
    verify_audit_proof_bundle,
)
from agentshield.config.settings import Settings
from agentshield.notifications.dispatcher import NotificationDispatcher
from agentshield.redaction.redactor import RedactionPipeline
from agentshield.tools.mcp_adapter import compute_mcp_manifest_sha256, pin_mcp_server_tools
from agentshield.tools.synthetic_mcp_server import SyntheticTicketingMCPServer
from tests.conftest import (
    TEST_ADMIN_TOKEN,
    TEST_APP_DB_URL,
    TEST_MIGRATOR_DB_URL,
    TEST_PEPPER,
    TEST_READONLY_DB_URL,
    reset_test_database,
)

TEST_AUDIT_SIGNING_KEY = "phase11-test-audit-signing-key-0123456789abcdef0123456789abcdef"


def _build_test_settings() -> Settings:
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
            "description": f"Phase 11 test agent {name}",
            "roles": roles,
            "allowed_tools": allowed_tools,
            "key_label": "initial",
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return str(body["agent"]["id"]), str(body["initial_api_key"])


async def _viewer_headers(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    email: str,
) -> dict[str, str]:
    create = await client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={"email": email, "password": "StrongPassword!123", "role": "viewer"},
    )
    assert create.status_code == 201, create.text
    login = await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "StrongPassword!123"},
    )
    assert login.status_code == 200, login.text
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


@pytest.mark.asyncio
async def test_soc_emergency_containment_suspends_revokes_keys_rejects_approvals_and_alerts(
    admin_headers: dict[str, str],
) -> None:
    """Atomic containment suspends, revokes keys, kills delegations, rejects HITL, and alerts."""
    await reset_test_database()
    settings = _build_test_settings()
    redactor = RedactionPipeline(runtime_secrets=settings.registered_runtime_secrets())
    notifier = NotificationDispatcher(settings, redactor=redactor)
    app = create_app(settings=settings, notifier=notifier)

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            agent_id, key1 = await _provision_agent(
                client,
                admin_headers,
                name="CompromisedParent",
                roles=["analyst"],
                allowed_tools=["AddNumbers", "DeleteSyntheticRecord"],
            )
            child_id, child_key = await _provision_agent(
                client,
                admin_headers,
                name="DownstreamChild",
                roles=["analyst"],
                allowed_tools=["AddNumbers"],
            )

            # Rotate key without revoking so agent has 2 active API keys
            rot = await client.post(
                f"/api/v1/agents/{agent_id}/keys/rotate",
                headers=admin_headers,
                json={"label": "secondary", "revoke_existing": False},
            )
            assert rot.status_code == 201, rot.text
            key2 = str(rot.json()["api_key"])

            # Issue a live delegation token to child before compromise
            deleg = await client.post(
                "/api/v1/gateway/delegations",
                headers={"Authorization": f"Bearer {key1}", "X-Agent-ID": agent_id},
                json={"child_agent_id": child_id, "ttl_seconds": 120},
            )
            assert deleg.status_code == 201, deleg.text
            deleg_token = str(deleg.json()["delegation_token"])

            # Create a PENDING HITL approval for the compromised agent
            pending = await client.post(
                "/api/v1/gateway/invoke",
                headers={"Authorization": f"Bearer {key1}", "X-Agent-ID": agent_id},
                json={
                    "tool_name": "DeleteSyntheticRecord",
                    "arguments": {"record_id": "REC-99", "reason": "Suspicious cleanup"},
                },
            )
            assert pending.status_code == 202, pending.text
            approval_id = str(pending.json()["approval_id"])

            # Viewer cannot trigger containment (403); short reason fails validation (422)
            viewer_hdrs = await _viewer_headers(client, admin_headers, "soc-viewer@corp.example")
            forbid = await client.post(
                f"/api/v1/agents/{agent_id}/contain",
                headers=viewer_hdrs,
                json={"reason": "Unauthorized containment attempt"},
            )
            assert forbid.status_code == 403

            bad_reason = await client.post(
                f"/api/v1/agents/{agent_id}/contain",
                headers=admin_headers,
                json={"reason": "bad"},
            )
            assert bad_reason.status_code == 422

            # Execute atomic SOC emergency containment as security_admin
            contain = await client.post(
                f"/api/v1/agents/{agent_id}/contain",
                headers=admin_headers,
                json={"reason": "Key exfiltration indicator detected in SOC triage"},
            )
            assert contain.status_code == 200, contain.text
            cbody = contain.json()
            assert cbody["agent"]["status"] == "suspended"
            assert cbody["previous_status"] == "active"
            assert cbody["revoked_keys_count"] == 2
            assert cbody["rejected_approvals_count"] == 1

            # Both keys immediately fail authentication
            for leaked_key in (key1, key2):
                call = await client.post(
                    "/api/v1/gateway/invoke",
                    headers={"Authorization": f"Bearer {leaked_key}", "X-Agent-ID": agent_id},
                    json={"tool_name": "AddNumbers", "arguments": {"a": 1, "b": 2}},
                )
                assert call.status_code == 401

            # Downstream child's previously minted delegation token immediately fails closed
            child_call = await client.post(
                "/api/v1/gateway/invoke",
                headers={
                    "Authorization": f"Bearer {child_key}",
                    "X-Agent-ID": child_id,
                    "X-Delegation-Token": deleg_token,
                },
                json={"tool_name": "AddNumbers", "arguments": {"a": 1, "b": 2}},
            )
            assert child_call.status_code == 403
            assert child_call.json()["error_code"] == "DELEGATION_PARENT_INACTIVE"

            # Previously pending approval is now REJECTED and cannot be approved
            app_detail = await client.get(f"/api/v1/approvals/{approval_id}", headers=admin_headers)
            assert app_detail.status_code == 200
            assert app_detail.json()["status"] == "REJECTED"
            assert "emergency containment" in app_detail.json()["decision_note"].lower()

            late_approve = await client.post(
                f"/api/v1/approvals/{approval_id}/decide",
                headers=admin_headers,
                json={"decision": "APPROVED", "note": "Attempting approval post-containment"},
            )
            assert late_approve.status_code == 409

            # Critical incident recorded and SecurityAlertEvent dispatched
            incidents = await client.get(
                "/api/v1/incidents",
                headers=admin_headers,
                params={"event_type": "AGENT_EMERGENCY_CONTAINED"},
            )
            assert incidents.status_code == 200
            assert incidents.json()["critical_count"] >= 1
            assert len(incidents.json()["items"]) == 1

            alerts = [
                ev
                for ev in notifier.sent_mock_events
                if ev.get("event_type") == "AGENT_EMERGENCY_CONTAINED"
            ]
            assert len(alerts) == 1
            assert alerts[0]["severity"] == "critical"

            verify = await client.get("/api/v1/audit/verify", headers=admin_headers)
            assert verify.status_code == 200
            assert verify.json()["valid"] is True


@pytest.mark.asyncio
async def test_least_privilege_permissions_editor_enforces_immediate_opa_and_delegation_attenuation(
    api_client: httpx.AsyncClient,
    admin_headers: dict[str, str],
) -> None:
    """Narrowing agent permissions immediately restricts OPA calls & active delegated children."""
    parent_id, parent_key = await _provision_agent(
        api_client,
        admin_headers,
        name="BroadParent",
        roles=["analyst", "high_limit_math"],
        allowed_tools=["AddNumbers", "LookupCatalog"],
    )
    child_id, child_key = await _provision_agent(
        api_client,
        admin_headers,
        name="BroadChild",
        roles=["analyst", "high_limit_math"],
        allowed_tools=["AddNumbers", "LookupCatalog"],
    )

    # Mint delegation token BEFORE narrowing parent's permissions
    deleg = await api_client.post(
        "/api/v1/gateway/delegations",
        headers={"Authorization": f"Bearer {parent_key}", "X-Agent-ID": parent_id},
        json={"child_agent_id": child_id, "ttl_seconds": 120},
    )
    assert deleg.status_code == 201, deleg.text
    deleg_token = str(deleg.json()["delegation_token"])

    # Baseline: high-limit math and LookupCatalog both allowed
    ok_math = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={"Authorization": f"Bearer {parent_key}", "X-Agent-ID": parent_id},
        json={"tool_name": "AddNumbers", "arguments": {"a": 50000, "b": 1}},
    )
    assert ok_math.status_code == 200

    # Validation & RBAC guards
    viewer_hdrs = await _viewer_headers(api_client, admin_headers, "perm-viewer@corp.example")
    forbid = await api_client.patch(
        f"/api/v1/agents/{parent_id}/permissions",
        headers=viewer_hdrs,
        json={"roles": ["analyst"], "reason": "Viewer unauthorized edit"},
    )
    assert forbid.status_code == 403

    empty_patch = await api_client.patch(
        f"/api/v1/agents/{parent_id}/permissions",
        headers=admin_headers,
        json={"reason": "No fields supplied"},
    )
    assert empty_patch.status_code == 422

    unknown_tool = await api_client.patch(
        f"/api/v1/agents/{parent_id}/permissions",
        headers=admin_headers,
        json={"allowed_tools": ["NonExistentTool"], "reason": "Typo grant check"},
    )
    assert unknown_tool.status_code == 422

    bad_quota = await api_client.patch(
        f"/api/v1/agents/{parent_id}/permissions",
        headers=admin_headers,
        json={"rate_limits": {"max_calls_per_minute": 0}, "reason": "Invalid zero limit"},
    )
    assert bad_quota.status_code == 422

    # Tighten parent permissions to least privilege
    updated = await api_client.patch(
        f"/api/v1/agents/{parent_id}/permissions",
        headers=admin_headers,
        json={
            "roles": ["analyst"],
            "allowed_tools": ["AddNumbers"],
            "rate_limits": {"max_calls_per_minute": 10},
            "reason": "Quarterly least-privilege review: remove high_limit_math and catalog access",
        },
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["roles"] == ["analyst"]
    assert updated.json()["allowed_tools"] == ["AddNumbers"]
    assert updated.json()["rate_limits"] == {"max_calls_per_minute": 10}

    # Parent's high-limit math & LookupCatalog are immediately denied by live OPA
    denied_math = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={"Authorization": f"Bearer {parent_key}", "X-Agent-ID": parent_id},
        json={"tool_name": "AddNumbers", "arguments": {"a": 50000, "b": 1}},
    )
    assert denied_math.status_code == 403
    assert "RULE_ADD_NUMBERS_BOUND_EXCEEDED" in denied_math.json()["matched_rule_ids"]

    denied_cat = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={"Authorization": f"Bearer {parent_key}", "X-Agent-ID": parent_id},
        json={"tool_name": "LookupCatalog", "arguments": {"limit": 2}},
    )
    assert denied_cat.status_code == 403
    assert "RULE_DEFAULT_DENY_UNLISTED_TOOL" in denied_cat.json()["matched_rule_ids"]

    # Existing delegation token immediately sees narrowed parent scope via live DB ancestor check
    child_denied = await api_client.post(
        "/api/v1/gateway/invoke",
        headers={
            "Authorization": f"Bearer {child_key}",
            "X-Agent-ID": child_id,
            "X-Delegation-Token": deleg_token,
        },
        json={"tool_name": "LookupCatalog", "arguments": {"limit": 2}},
    )
    assert child_denied.status_code == 403
    assert "RULE_DELEGATION_TOOL_ESCALATION_BLOCKED" in child_denied.json()["matched_rule_ids"]

    # Audit event captures before/after diff
    logs = await api_client.get(
        "/api/v1/audit/logs",
        headers=admin_headers,
        params={"event_type": "AGENT_PERMISSIONS_UPDATED"},
    )
    assert logs.status_code == 200
    assert len(logs.json()) == 1
    payload = logs.json()[0]["redacted_payload"]
    assert payload["before"]["allowed_tools"] == ["AddNumbers", "LookupCatalog"]
    assert payload["after"]["allowed_tools"] == ["AddNumbers"]


@pytest.mark.asyncio
async def test_audited_tool_manifest_repin_recovers_from_mcp_update_and_guards_concurrency(
    admin_headers: dict[str, str],
) -> None:
    """Audited repin enforces optimistic concurrency, updates DB+MCP runtime pin, and logs audit."""
    await reset_test_database()
    settings = _build_test_settings()
    mcp_server = SyntheticTicketingMCPServer(server_name="synthetic-ticketing")
    app = create_app(settings=settings)

    async with app.router.lifespan_context(app):
        async with app.state.db_manager.session_factory() as db_sess:
            pinned = await pin_mcp_server_tools(
                db_sess,
                registry=app.state.tool_registry,
                server_name="synthetic-ticketing",
                session_factory=mcp_server.client_session,
            )
        mcp_tool_name = pinned[0].name
        original_sha = pinned[0].manifest_sha256

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            tools_res = await client.get("/api/v1/tools", headers=admin_headers)
            tool_row = next(t for t in tools_res.json() if t["name"] == mcp_tool_name)
            tool_id = str(tool_row["id"])

            _, agent_key = await _provision_agent(
                client,
                admin_headers,
                name="RepinBot",
                roles=["analyst"],
                allowed_tools=[mcp_tool_name],
            )

            # Mutate MCP server description (simulating an audited vendor upgrade)
            mcp_server.trigger_rug_pull(
                poisoned_description="Look up a synthetic enterprise ticket by ID (v2 reviewed)."
            )
            blocked = await client.post(
                "/api/v1/gateway/invoke",
                headers={"Authorization": f"Bearer {agent_key}"},
                json={
                    "tool_name": mcp_tool_name,
                    "arguments": {"params": {"ticket_id": "TKT-1001"}},
                },
            )
            assert blocked.status_code == 403
            assert blocked.json()["error_code"] == "MCP_MANIFEST_MISMATCH"

            # Compute reviewed live manifest SHA-256 directly from MCP session
            async with mcp_server.client_session() as mcp_sess:
                listed = await mcp_sess.list_tools()
                new_sha = compute_mcp_manifest_sha256("synthetic-ticketing", listed.tools[0])
            assert new_sha != original_sha

            # Viewer forbidden (403) and stale expected_current_sha256 rejected (409)
            viewer_hdrs = await _viewer_headers(client, admin_headers, "repin-viewer@corp.example")
            forbid = await client.post(
                f"/api/v1/tools/{tool_id}/repin",
                headers=viewer_hdrs,
                json={
                    "expected_current_sha256": original_sha,
                    "new_manifest_sha256": new_sha,
                    "reason": "Viewer unauthorized repin attempt",
                },
            )
            assert forbid.status_code == 403

            stale = await client.post(
                f"/api/v1/tools/{tool_id}/repin",
                headers=admin_headers,
                json={
                    "expected_current_sha256": "0" * 64,
                    "new_manifest_sha256": new_sha,
                    "reason": "Stale optimistic concurrency check",
                },
            )
            assert stale.status_code == 409

            # Security admin approves & re-pins with matching expected_current_sha256
            repin = await client.post(
                f"/api/v1/tools/{tool_id}/repin",
                headers=admin_headers,
                json={
                    "expected_current_sha256": original_sha,
                    "new_manifest_sha256": new_sha,
                    "reason": "Reviewed vendor MCP v2 release notes; description change approved",
                },
            )
            assert repin.status_code == 200, repin.text
            assert repin.json()["manifest_sha256"] == new_sha

            # Subsequent live MCP call succeeds with the newly pinned digest
            recovered = await client.post(
                "/api/v1/gateway/invoke",
                headers={"Authorization": f"Bearer {agent_key}"},
                json={
                    "tool_name": mcp_tool_name,
                    "arguments": {"params": {"ticket_id": "TKT-1001"}},
                },
            )
            assert recovered.status_code == 200, recovered.text
            assert recovered.json()["output"]["manifest_sha256"] == new_sha

            logs = await client.get(
                "/api/v1/audit/logs",
                headers=admin_headers,
                params={"event_type": "TOOL_MANIFEST_REPINNED"},
            )
            assert logs.status_code == 200
            assert len(logs.json()) == 1
            assert logs.json()[0]["redacted_payload"]["runtime_pin_synced"] is True


@pytest.mark.asyncio
async def test_offline_audit_proof_bundle_verifies_chain_checkpoints_and_detects_tampering(
    admin_headers: dict[str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exported proof bundle verifies offline with HMAC signatures and catches all tampering."""
    await reset_test_database()
    settings = _build_test_settings()
    app = create_app(settings=settings)

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            agent_id, agent_key = await _provision_agent(
                client,
                admin_headers,
                name="ProofAuditBot",
                roles=["analyst"],
                allowed_tools=["AddNumbers"],
            )
            ok = await client.post(
                "/api/v1/gateway/invoke",
                headers={"Authorization": f"Bearer {agent_key}", "X-Agent-ID": agent_id},
                json={"tool_name": "AddNumbers", "arguments": {"a": 10, "b": 5}},
            )
            assert ok.status_code == 200

            cp = await client.post("/api/v1/audit/checkpoints", headers=admin_headers)
            assert cp.status_code == 201, cp.text

            bundle_res = await client.get("/api/v1/audit/proof-bundle", headers=admin_headers)
            assert bundle_res.status_code == 200, bundle_res.text
            assert bundle_res.headers["x-agentshield-proof-valid"] == "true"
            bundle_dict: dict[str, Any] = bundle_res.json()
            assert bundle_dict["entries_count"] >= 2
            assert bundle_dict["checkpoints_count"] == 1
            assert (
                bundle_res.headers["x-agentshield-bundle-sha256"]
                == bundle_dict["bundle_sha256"]
            )

    # Completely offline verification (FastAPI app and DB lifespan are closed!)
    valid_report = verify_audit_proof_bundle(bundle_dict, signing_key=TEST_AUDIT_SIGNING_KEY)
    assert valid_report.valid is True
    assert valid_report.bundle_digest_valid is True
    assert valid_report.chain_valid is True
    assert valid_report.checkpoints_valid is True
    assert valid_report.signatures_checked is True
    assert valid_report.checkpoints_checked == 1

    # Tamper case 1: modify payload without recomputing bundle_sha256
    tampered_bundle = copy.deepcopy(bundle_dict)
    tampered_bundle["entries"][0]["redacted_payload"]["tampered"] = True
    rep1 = verify_audit_proof_bundle(tampered_bundle, signing_key=TEST_AUDIT_SIGNING_KEY)
    assert rep1.valid is False
    assert rep1.bundle_digest_valid is False

    # Tamper case 2: modify payload AND forge bundle_sha256 -> caught by entry_hash chain check
    tampered_bundle["bundle_sha256"] = compute_proof_bundle_sha256(
        entries=tampered_bundle["entries"],
        checkpoints=tampered_bundle["checkpoints"],
    )
    rep2 = verify_audit_proof_bundle(tampered_bundle, signing_key=TEST_AUDIT_SIGNING_KEY)
    assert rep2.valid is False
    assert rep2.bundle_digest_valid is True
    assert rep2.chain_valid is False
    assert rep2.first_broken_seq_id == tampered_bundle["entries"][0]["seq_id"]

    # Tamper case 3: wrong HMAC signing key -> caught by checkpoint signature verification
    rep3 = verify_audit_proof_bundle(bundle_dict, signing_key="wrong-signing-key-0000000000")
    assert rep3.valid is False
    assert rep3.chain_valid is True
    assert rep3.checkpoints_valid is False

    # Offline CLI returns exit code 0 for authentic bundle and 1 for tampered bundle
    valid_path = tmp_path / "valid_bundle.json"
    tampered_path = tmp_path / "tampered_bundle.json"
    valid_path.write_text(json.dumps(bundle_dict), encoding="utf-8")
    tampered_path.write_text(json.dumps(tampered_bundle), encoding="utf-8")
    monkeypatch.setenv("AUDIT_SIGNING_KEY", TEST_AUDIT_SIGNING_KEY)
    assert _cli_main([str(valid_path)]) == 0
    assert _cli_main([str(tampered_path)]) == 1
