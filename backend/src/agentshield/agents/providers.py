"""Multi-provider governed agent runtime adapters (Mock, OpenAI Agents SDK, Anthropic Messages).

Security invariant:
- Regardless of LLM provider (mock, openai, anthropic), the LLM NEVER holds privileged tool
  credentials and NEVER executes tools directly. Every proposed tool_use block is mediated
  through GatewayToolClient -> POST /api/v1/gateway/invoke with Agent Bearer authentication
  and optional X-Delegation-Token privilege attenuation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

from agentshield.agents.gateway_client import (
    DelegationGrantResult,
    GatewayToolClient,
    GatewayToolResult,
)
from agentshield.agents.sample_agent import run_sample_agent
from agentshield.config.settings import Settings

ANTHROPIC_MESSAGES_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_API_VERSION = "2023-06-01"

GOVERNED_ANTHROPIC_TOOLS: list[dict[str, Any]] = [
    {
        "name": "AddNumbers",
        "description": "Deterministically add two finite numbers a and b via AgentShield.",
        "input_schema": {
            "type": "object",
            "properties": {"a": {"type": "number"}, "b": {"type": "number"}},
            "required": ["a", "b"],
            "additionalProperties": False,
        },
    },
    {
        "name": "LookupCatalog",
        "description": "Query synthetic public catalog entries via AgentShield.",
        "input_schema": {
            "type": "object",
            "properties": {
                "sku": {"type": "string"},
                "category": {"type": "string"},
                "limit": {"type": "integer"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "DeleteSyntheticRecord",
        "description": "Request deletion of a synthetic record (HITL-gated by AgentShield).",
        "input_schema": {
            "type": "object",
            "properties": {
                "record_id": {"type": "string"},
                "reason": {"type": "string"},
            },
            "required": ["record_id", "reason"],
            "additionalProperties": False,
        },
    },
]


class ProviderConfigurationError(RuntimeError):
    """Raised fail-closed when a selected external LLM provider lacks valid credentials."""


@dataclass(frozen=True, slots=True)
class GovernedRunOutcome:
    """Normalized multi-provider governed execution result."""

    provider: str
    model: str
    final_output: str
    tool_results: list[GatewayToolResult]


class AnthropicGovernedRunner:
    """Minimal typed Anthropic Messages tool-use loop mediated strictly via AgentShield Gateway."""

    def __init__(
        self,
        *,
        settings: Settings,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._transport = transport

    def _resolve_api_key(self) -> str:
        key_obj = self._settings.anthropic_api_key
        if key_obj is None:
            raise ProviderConfigurationError("ANTHROPIC_API_KEY is required for anthropic mode")
        key = key_obj.get_secret_value().strip()
        if not key or key.startswith("sk-ant-REPLACE"):
            raise ProviderConfigurationError(
                "ANTHROPIC_API_KEY is missing or still uses placeholder value"
            )
        return key

    async def run(
        self,
        *,
        prompt: str,
        gateway_client: GatewayToolClient,
        delegation_token: str | None = None,
        max_turns: int = 4,
    ) -> GovernedRunOutcome:
        api_key = self._resolve_api_key()
        model = self._settings.anthropic_default_model
        messages: list[dict[str, Any]] = [{"role": "user", "content": prompt}]
        collected_results: list[GatewayToolResult] = []
        final_text = ""

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=httpx.Timeout(15.0),
        ) as client:
            for _ in range(max_turns):
                resp = await client.post(
                    ANTHROPIC_MESSAGES_URL,
                    headers={
                        "x-api-key": api_key,
                        "anthropic-version": ANTHROPIC_API_VERSION,
                        "content-type": "application/json",
                    },
                    json={
                        "model": model,
                        "max_tokens": 512,
                        "system": (
                            "You are a governed enterprise assistant. Propose tool calls only "
                            "using the declared tools; AgentShield enforces all authorization."
                        ),
                        "tools": GOVERNED_ANTHROPIC_TOOLS,
                        "messages": messages,
                    },
                )
                if resp.status_code != 200:
                    raise RuntimeError(f"Anthropic API error ({resp.status_code})")

                payload = resp.json()
                blocks: list[dict[str, Any]] = list(payload.get("content", []))
                messages.append({"role": "assistant", "content": blocks})

                tool_uses = [b for b in blocks if b.get("type") == "tool_use"]
                text_parts = [str(b.get("text", "")) for b in blocks if b.get("type") == "text"]
                if text_parts:
                    final_text = "\n".join(text_parts).strip()

                if not tool_uses:
                    break

                tool_result_blocks: list[dict[str, Any]] = []
                for tu in tool_uses:
                    tool_name = str(tu.get("name", ""))
                    raw_input = tu.get("input", {})
                    args = raw_input if isinstance(raw_input, dict) else {}
                    gw_res = await gateway_client.invoke(
                        tool_name=tool_name,
                        arguments=args,
                        delegation_token=delegation_token,
                    )
                    collected_results.append(gw_res)
                    tool_result_blocks.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": str(tu.get("id", "")),
                            "content": gw_res.model_dump_json(),
                            "is_error": not gw_res.allowed,
                        }
                    )
                messages.append({"role": "user", "content": tool_result_blocks})

        return GovernedRunOutcome(
            provider="anthropic",
            model=model,
            final_output=final_text,
            tool_results=collected_results,
        )


async def run_governed_agent(
    *,
    prompt: str,
    gateway_client: GatewayToolClient,
    settings: Settings,
    anthropic_transport: httpx.AsyncBaseTransport | None = None,
) -> GovernedRunOutcome:
    """Unified multi-provider entry point supporting mock, openai, and anthropic runtimes."""
    if settings.llm_provider == "anthropic":
        runner = AnthropicGovernedRunner(settings=settings, transport=anthropic_transport)
        return await runner.run(prompt=prompt, gateway_client=gateway_client)

    run_res = await run_sample_agent(
        prompt=prompt,
        gateway_client=gateway_client,
        settings=settings,
    )
    return GovernedRunOutcome(
        provider=settings.llm_provider,
        model=(
            "scripted-mathbot-v1"
            if settings.llm_provider == "mock"
            else settings.openai_default_model
        ),
        final_output=str(run_res.final_output),
        tool_results=[],
    )


async def run_governed_delegated_workflow(
    *,
    parent_client: GatewayToolClient,
    child_client: GatewayToolClient,
    child_agent_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    acting_user_id: str | None = None,
    scoped_tools: list[str] | None = None,
) -> tuple[DelegationGrantResult, GatewayToolResult]:
    """Orchestrate a parent -> child delegated invocation strictly over the HTTP Gateway."""
    grant = await parent_client.issue_delegation(
        child_agent_id=child_agent_id,
        acting_user_id=acting_user_id,
        scoped_tools=scoped_tools,
    )
    result = await child_client.invoke(
        tool_name=tool_name,
        arguments=arguments,
        delegation_token=grant.delegation_token,
    )
    return grant, result
