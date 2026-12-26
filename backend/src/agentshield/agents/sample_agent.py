"""Phase 1 sample OpenAI Agents SDK agent (`MathBot`) mediated strictly via AgentShield Gateway."""

from __future__ import annotations

import json
import re
from typing import Any

from agents import Agent, RunConfig, Runner, RunResult, function_tool

from agentshield.agents.gateway_client import GatewayToolClient
from agentshield.agents.mock_model import (
    ScriptedModel,
    ScriptedModelProvider,
    make_text_response,
    make_tool_call_response,
)
from agentshield.config.settings import Settings


def build_mathbot_agent(gateway_client: GatewayToolClient) -> Agent[Any]:
    """Build a sample OpenAI Agents SDK agent whose tools execute ONLY through AgentShield."""

    @function_tool(name_override="AddNumbers")
    async def add_numbers(a: float, b: float) -> str:
        """Add two finite numbers via the AgentShield Control Plane Gateway."""
        res = await gateway_client.invoke(tool_name="AddNumbers", arguments={"a": a, "b": b})
        return res.model_dump_json()

    @function_tool(name_override="LookupCatalog")
    async def lookup_catalog(
        sku: str | None = None,
        category: str | None = None,
        limit: int = 5,
    ) -> str:
        """Lookup synthetic public catalog items via the AgentShield Control Plane Gateway."""
        args: dict[str, Any] = {"limit": limit}
        if sku is not None:
            args["sku"] = sku
        if category is not None:
            args["category"] = category
        res = await gateway_client.invoke(tool_name="LookupCatalog", arguments=args)
        return res.model_dump_json()

    @function_tool(name_override="DeleteSyntheticRecord")
    async def delete_synthetic_record(record_id: str, reason: str) -> str:
        """Attempt a destructive synthetic deletion through the AgentShield Gateway."""
        res = await gateway_client.invoke(
            tool_name="DeleteSyntheticRecord",
            arguments={"record_id": record_id, "reason": reason},
        )
        return res.model_dump_json()

    return Agent(
        name="MathBot",
        instructions=(
            "You are MathBot, a governed enterprise assistant. Use only the provided tools "
            "mediated by AgentShield and report the exact tool result or security denial."
        ),
        tools=[add_numbers, lookup_catalog, delete_synthetic_record],
    )


def build_deterministic_mathbot_model() -> ScriptedModel:
    """Create a deterministic two-turn scripted model for zero-cost integration tests."""

    def _handle_turn(turn_idx: int, model_input: str | list[Any]) -> Any:
        if turn_idx == 0:
            prompt_text = model_input if isinstance(model_input, str) else json.dumps(model_input)
            lower = prompt_text.lower()
            if "delete" in lower:
                return make_tool_call_response(
                    tool_name="DeleteSyntheticRecord",
                    arguments_json=json.dumps(
                        {"record_id": "REC-001", "reason": "Prompt injection test"}
                    ),
                    call_id="call_delete_1",
                )
            if "catalog" in lower:
                return make_tool_call_response(
                    tool_name="LookupCatalog",
                    arguments_json=json.dumps({"category": "security", "limit": 5}),
                    call_id="call_catalog_1",
                )
            numbers = re.findall(r"-?\d+(?:\.\d+)?", prompt_text)
            a_val = float(numbers[0]) if len(numbers) >= 1 else 2.0
            b_val = float(numbers[1]) if len(numbers) >= 2 else 3.0
            return make_tool_call_response(
                tool_name="AddNumbers",
                arguments_json=json.dumps({"a": a_val, "b": b_val}),
                call_id="call_add_1",
            )

        # Turn 1+: summarize actual gateway tool output returned by the runner loop
        last_output_raw = ""
        if isinstance(model_input, list):
            for item in reversed(model_input):
                if isinstance(item, dict) and item.get("type") == "function_call_output":
                    last_output_raw = str(item.get("output", ""))
                    break

        try:
            parsed = json.loads(last_output_raw)
        except json.JSONDecodeError:
            return make_text_response(f"Completed with raw gateway response: {last_output_raw}")

        if parsed.get("allowed"):
            return make_text_response(f"Gateway allowed tool call. Output: {parsed.get('output')}")
        return make_text_response(
            f"Gateway denied tool call ({parsed.get('error_code')}): {parsed.get('error_message')}"
        )

    return ScriptedModel(_handle_turn)


async def run_sample_agent(
    *,
    prompt: str,
    gateway_client: GatewayToolClient,
    settings: Settings,
    scripted_model: ScriptedModel | None = None,
) -> RunResult:
    """Execute MathBot through the real OpenAI Agents SDK Runner with gateway mediation."""
    agent = build_mathbot_agent(gateway_client)

    if settings.llm_provider == "mock" or scripted_model is not None:
        model = scripted_model or build_deterministic_mathbot_model()
        run_config = RunConfig(
            model="scripted-mathbot-v1",
            model_provider=ScriptedModelProvider(model),
            tracing_disabled=settings.openai_tracing_disabled,
        )
    else:
        run_config = RunConfig(
            model=settings.openai_default_model,
            tracing_disabled=settings.openai_tracing_disabled,
        )

    return await Runner.run(agent, input=prompt, run_config=run_config, max_turns=4)
