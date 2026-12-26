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
    decision: str | None = None
    matched_rule_ids: list[str] = []
    output: dict[str, Any] | None = None
    error_code: str | None = None
    error_message: str | None = None


class GatewayToolClient:
    """Routes every agent tool call through POST /api/v1/gateway/invoke with Agent Bearer auth."""

    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient,
        api_key: str,
        agent_id: str | None = None,
        gateway_path: str = "/api/v1/gateway/invoke",
    ) -> None:
        self._http_client = http_client
        self._api_key = api_key
        self._agent_id = agent_id
        self._gateway_path = gateway_path

    async def invoke(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        run_id: str | None = None,
        acting_user_id: str | None = None,
    ) -> GatewayToolResult:
        headers: dict[str, str] = {"Authorization": f"Bearer {self._api_key}"}
        if self._agent_id is not None:
            headers["X-Agent-ID"] = self._agent_id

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
                decision=data.get("decision"),
                matched_rule_ids=data.get("matched_rule_ids", []),
                output=data.get("output"),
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
