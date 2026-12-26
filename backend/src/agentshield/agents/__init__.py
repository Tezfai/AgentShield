"""Agent runtime adapters using OpenAI Agents SDK mediated via AgentShield Gateway."""

from agentshield.agents.gateway_client import GatewayToolClient, GatewayToolResult
from agentshield.agents.mock_model import ScriptedModel, ScriptedModelProvider
from agentshield.agents.sample_agent import build_mathbot_agent, run_sample_agent

__all__ = [
    "GatewayToolClient",
    "GatewayToolResult",
    "ScriptedModel",
    "ScriptedModelProvider",
    "build_mathbot_agent",
    "run_sample_agent",
]
