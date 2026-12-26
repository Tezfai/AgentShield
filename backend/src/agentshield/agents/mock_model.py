"""Deterministic ScriptedModel implementing the OpenAI Agents SDK Model interface.

Allows running the real OpenAI Agents SDK `Agent` + `Runner.run()` loop in CI and local dev
with zero paid API calls and 100% deterministic reproducibility.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from typing import Any

from agents import ModelResponse, Usage
from agents.models.interface import Model, ModelProvider, ModelTracing
from openai.types.responses import (
    ResponseFunctionToolCall,
    ResponseOutputMessage,
    ResponseOutputText,
)

TurnHandler = Callable[[int, str | list[Any]], ModelResponse]


def make_tool_call_response(
    *,
    tool_name: str,
    arguments_json: str,
    call_id: str = "call_scripted_1",
    response_id: str = "resp_scripted_tool",
) -> ModelResponse:
    """Build a valid OpenAI Responses function_call ModelResponse for deterministic tests."""
    return ModelResponse(
        output=[
            ResponseFunctionToolCall(
                id=f"fc_{call_id}",
                call_id=call_id,
                name=tool_name,
                arguments=arguments_json,
                type="function_call",
                status="completed",
            )
        ],
        usage=Usage(requests=1, input_tokens=20, output_tokens=15, total_tokens=35),
        response_id=response_id,
    )


def make_text_response(
    text: str,
    *,
    response_id: str = "resp_scripted_final",
) -> ModelResponse:
    """Build a valid OpenAI Responses assistant message ModelResponse."""
    return ModelResponse(
        output=[
            ResponseOutputMessage(
                id=f"msg_{response_id}",
                role="assistant",
                status="completed",
                type="message",
                content=[
                    ResponseOutputText(
                        type="output_text",
                        text=text,
                        annotations=[],
                    )
                ],
            )
        ],
        usage=Usage(requests=1, input_tokens=25, output_tokens=15, total_tokens=40),
        response_id=response_id,
    )


class ScriptedModel(Model):
    """Deterministic OpenAI Agents SDK Model for reproducible local/CI agent execution."""

    def __init__(self, handler: TurnHandler) -> None:
        self._handler = handler
        self._turn = 0

    async def get_response(
        self,
        system_instructions: str | None,
        input: str | list[Any],  # noqa: A002
        model_settings: Any,
        tools: list[Any],
        output_schema: Any,
        handoffs: list[Any],
        tracing: ModelTracing,
        *,
        previous_response_id: str | None,
        conversation_id: str | None,
        prompt: Any,
    ) -> ModelResponse:
        turn_idx = self._turn
        self._turn += 1
        return self._handler(turn_idx, input)

    def stream_response(
        self,
        system_instructions: str | None,
        input: str | list[Any],  # noqa: A002
        model_settings: Any,
        tools: list[Any],
        output_schema: Any,
        handoffs: list[Any],
        tracing: ModelTracing,
        *,
        previous_response_id: str | None,
        conversation_id: str | None,
        prompt: Any,
    ) -> AsyncIterator[Any]:
        raise NotImplementedError("ScriptedModel supports non-streaming Runner.run() in Phase 1")


class ScriptedModelProvider(ModelProvider):
    """ModelProvider returning a fixed ScriptedModel instance for RunConfig injection."""

    def __init__(self, model: ScriptedModel) -> None:
        self._model = model

    def get_model(self, model_name: str | None) -> Model:
        return self._model
