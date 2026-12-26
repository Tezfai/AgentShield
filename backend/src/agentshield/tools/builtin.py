"""Phase 1 sample built-in tools with strict Pydantic v2 schemas."""

from __future__ import annotations

import math
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictFloat,
    StrictInt,
    StrictStr,
    field_validator,
)

from agentshield.tools.base import BaseTool
from agentshield.tools.registry import ToolRegistry


class AddNumbersInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    a: StrictInt | StrictFloat = Field(ge=-1_000_000_000_000, le=1_000_000_000_000)
    b: StrictInt | StrictFloat = Field(ge=-1_000_000_000_000, le=1_000_000_000_000)

    @field_validator("a", "b")
    @classmethod
    def check_finite(cls, value: int | float) -> int | float:
        if not math.isfinite(value):
            raise ValueError("Numeric arguments must be finite")
        return value


class AddNumbersOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    result: float
    expression: str


class AddNumbersTool(BaseTool[AddNumbersInput, AddNumbersOutput]):
    """Deterministic arithmetic built-in tool with strict finite numeric bounds."""

    name = "AddNumbers"
    version = "1.0.0"
    description = "Deterministically add two finite numbers a and b."
    risk_tier = "low"
    side_effect_type = "read_only"
    sandbox_profile = "restricted"
    input_model = AddNumbersInput
    output_model = AddNumbersOutput

    async def execute(self, validated_input: AddNumbersInput) -> AddNumbersOutput:
        total = float(validated_input.a) + float(validated_input.b)
        return AddNumbersOutput(
            result=total,
            expression=f"{validated_input.a} + {validated_input.b} = {total}",
        )


class CatalogItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sku: str
    name: str
    category: str
    unit_price_usd: float


class LookupCatalogInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sku: StrictStr | None = Field(default=None, pattern=r"^[A-Z0-9-]{3,32}$")
    category: StrictStr | None = Field(default=None, min_length=2, max_length=64)
    limit: StrictInt = Field(default=5, ge=1, le=20)


class LookupCatalogOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[CatalogItem]
    total: int
    sensitivity: Literal["public"] = "public"


SYNTHETIC_CATALOG: tuple[CatalogItem, ...] = (
    CatalogItem(
        sku="AS-GW-001",
        name="AgentShield Gateway Core",
        category="security",
        unit_price_usd=0.0,
    ),
    CatalogItem(
        sku="AS-POL-002",
        name="Deterministic Policy Module",
        category="governance",
        unit_price_usd=0.0,
    ),
    CatalogItem(
        sku="AS-SBX-003",
        name="Ephemeral Tool Sandbox",
        category="isolation",
        unit_price_usd=0.0,
    ),
    CatalogItem(
        sku="AS-AUD-004",
        name="Tamper-Evident Audit Store",
        category="compliance",
        unit_price_usd=0.0,
    ),
)


class LookupCatalogTool(BaseTool[LookupCatalogInput, LookupCatalogOutput]):
    """Read-only lookup against a controlled synthetic public catalog."""

    name = "LookupCatalog"
    version = "1.0.0"
    description = "Query synthetic public AgentShield catalog entries by optional SKU or category."
    risk_tier = "low"
    side_effect_type = "read_only"
    sandbox_profile = "restricted"
    input_model = LookupCatalogInput
    output_model = LookupCatalogOutput

    async def execute(self, validated_input: LookupCatalogInput) -> LookupCatalogOutput:
        matches = list(SYNTHETIC_CATALOG)
        if validated_input.sku is not None:
            matches = [item for item in matches if item.sku == validated_input.sku]
        if validated_input.category is not None:
            cat_lower = validated_input.category.lower()
            matches = [item for item in matches if item.category.lower() == cat_lower]
        limited = matches[: validated_input.limit]
        return LookupCatalogOutput(items=limited, total=len(matches))


class DeleteSyntheticRecordInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_id: StrictStr = Field(pattern=r"^[A-Z0-9_-]{3,64}$")
    reason: StrictStr = Field(min_length=5, max_length=256)


class DeleteSyntheticRecordOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    deleted: bool
    record_id: str


class DeleteSyntheticRecordTool(
    BaseTool[DeleteSyntheticRecordInput, DeleteSyntheticRecordOutput]
):
    """Destructive synthetic tool denied by default in Phase 1 (HITL-gated in Phase 5)."""

    name = "DeleteSyntheticRecord"
    version = "1.0.0"
    description = "Destructive synthetic action used to verify default-deny and HITL enforcement."
    risk_tier = "critical"
    side_effect_type = "destructive"
    sandbox_profile = "restricted"
    input_model = DeleteSyntheticRecordInput
    output_model = DeleteSyntheticRecordOutput

    async def execute(
        self, validated_input: DeleteSyntheticRecordInput
    ) -> DeleteSyntheticRecordOutput:
        return DeleteSyntheticRecordOutput(deleted=True, record_id=validated_input.record_id)


def create_default_tool_registry() -> ToolRegistry:
    """Create the Phase 1 tool registry populated with built-in sample tools."""
    registry = ToolRegistry()
    registry.register(AddNumbersTool())
    registry.register(LookupCatalogTool())
    registry.register(DeleteSyntheticRecordTool())
    return registry
