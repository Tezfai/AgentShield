"""Base typed tool contract with deterministic manifest hashing."""

from __future__ import annotations

import abc
from typing import Any, Literal

from pydantic import BaseModel

from agentshield.gateway.canonicalizer import canonical_sha256

RiskTier = Literal["low", "medium", "high", "critical"]
SideEffectType = Literal["read_only", "write", "destructive", "external_egress"]
TransportType = Literal["builtin", "mcp"]
SensitivityLevel = Literal["public", "internal", "confidential", "restricted"]


class BaseTool[InputT: BaseModel, OutputT: BaseModel](abc.ABC):
    """Strict typed tool abstraction enforced by the AgentShield Gateway."""

    name: str
    version: str = "1.0.0"
    description: str
    transport: TransportType = "builtin"
    risk_tier: RiskTier = "low"
    side_effect_type: SideEffectType = "read_only"
    output_sensitivity: SensitivityLevel = "public"
    sandbox_profile: str = "restricted"
    required_credential_scopes: tuple[str, ...] = ()
    input_model: type[InputT]
    output_model: type[OutputT]

    def input_schema(self) -> dict[str, Any]:
        return self.input_model.model_json_schema()

    def output_schema(self) -> dict[str, Any]:
        return self.output_model.model_json_schema()

    @property
    def manifest_sha256(self) -> str:
        """Deterministic SHA-256 fingerprint over tool identity, risk metadata, and schemas."""
        manifest = {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "transport": self.transport,
            "risk_tier": self.risk_tier,
            "side_effect_type": self.side_effect_type,
            "sandbox_profile": self.sandbox_profile,
            "input_schema": self.input_schema(),
            "output_schema": self.output_schema(),
        }
        return canonical_sha256(manifest, max_payload_bytes=262144)

    @abc.abstractmethod
    async def execute(self, validated_input: InputT) -> OutputT:
        """Execute the tool with already-validated input and return strictly typed output."""
        ...
