"""Authenticated HTTP client enforcing the Data-Plane to Control-Plane gateway boundary."""

from __future__ import annotations

from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict


class GatewayToolResult(BaseModel):
    """Structured gateway mediation outcome returned back to an untrusted agent."""

    model_config = ConfigDict(extra="forbid")

    allowed: bool
    status_code: int
    trace_id: str | None = None
    run_id: str | None = None
    decision: str | None = None
    matched_rule_ids: list[str] = []
    output: dict[str, Any] | None = None
    error_code: str | None = None
    error_message: str | None = None
    delegation_parent_agent_id: str | None = None
    delegation_depth: int | None = None


class DelegationGrantResult(BaseModel):
    """Signed multi-agent delegation grant issued by POST /api/v1/gateway/delegations."""

    model_config = ConfigDict(extra="forbid")

    delegation_token: str
    run_id: str
    parent_agent_id: str
    child_agent_id: str
    delegation_depth: int
    max_depth: int
    effective_roles: list[str]
    effective_allowed_tools: list[str]
    expires_at: str


class GatewayToolClient:
    """Routes agent tool calls & delegations strictly through AgentShield Gateway HTTP routes."""

    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient,
        api_key: str,
        agent_id: str | None = None,
        gateway_path: str = "/api/v1/gateway/invoke",
        delegations_path: str = "/api/v1/gateway/delegations",
    ) -> None:
        self._http_client = http_client
        self._api_key = api_key
        self._agent_id = agent_id
        self._gateway_path = gateway_path
        self._delegations_path = delegations_path

    async def invoke(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        run_id: str | None = None,
        acting_user_id: str | None = None,
        delegation_token: str | None = None,
    ) -> GatewayToolResult:
        headers: dict[str, str] = {"Authorization": f"Bearer {self._api_key}"}
        if self._agent_id is not None:
            headers["X-Agent-ID"] = self._agent_id
        if delegation_token is not None:
            headers["X-Delegation-Token"] = delegation_token

        body: dict[str, Any] = {
            "tool_name": tool_name,
            "arguments": arguments,
        }
        if run_id is not None:
            body["run_id"] = run_id
        if acting_user_id is not None:
            body["acting_user_id"] = acting_user_id

        response = await self._http_client.post(
            self._gateway_path,
            json=body,
            headers=headers,
        )
        data = response.json()
        if response.status_code == 200:
            return GatewayToolResult(
                allowed=True,
                status_code=response.status_code,
                trace_id=data.get("trace_id"),
                run_id=data.get("run_id"),
                decision=data.get("decision"),
                matched_rule_ids=data.get("matched_rule_ids", []),
                output=data.get("output"),
                delegation_parent_agent_id=data.get("delegation_parent_agent_id"),
                delegation_depth=data.get("delegation_depth"),
            )

        return GatewayToolResult(
            allowed=False,
            status_code=response.status_code,
            trace_id=data.get("trace_id"),
            decision=data.get("decision", "DENY"),
            matched_rule_ids=data.get("matched_rule_ids", []),
            error_code=data.get("error_code", "GATEWAY_DENIED"),
            error_message=data.get("message", "Denied by AgentShield Gateway"),
        )

    async def issue_delegation(
        self,
        *,
        child_agent_id: str,
        run_id: str | None = None,
        acting_user_id: str | None = None,
        scoped_tools: list[str] | None = None,
        ttl_seconds: int = 120,
        incoming_delegation_token: str | None = None,
    ) -> DelegationGrantResult:
        """Request a signed privilege-attenuated delegation token from the Control Plane."""
        headers: dict[str, str] = {"Authorization": f"Bearer {self._api_key}"}
        if self._agent_id is not None:
            headers["X-Agent-ID"] = self._agent_id
        if incoming_delegation_token is not None:
            headers["X-Delegation-Token"] = incoming_delegation_token

        body: dict[str, Any] = {
            "child_agent_id": child_agent_id,
            "ttl_seconds": ttl_seconds,
        }
        if run_id is not None:
            body["run_id"] = run_id
        if acting_user_id is not None:
            body["acting_user_id"] = acting_user_id
        if scoped_tools is not None:
            body["scoped_tools"] = scoped_tools

        response = await self._http_client.post(
            self._delegations_path,
            json=body,
            headers=headers,
        )
        if response.status_code != 201:
            raise RuntimeError(
                f"Delegation issuance denied ({response.status_code}): {response.text}"
            )
        return DelegationGrantResult.model_validate(response.json())
