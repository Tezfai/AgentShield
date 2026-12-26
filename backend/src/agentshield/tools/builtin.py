"""Phase 1 sample built-in tools with strict Pydantic v2 schemas."""

from __future__ import annotations

import math
from typing import Any, Literal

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
    """Destructive synthetic action used to verify default-deny and HITL enforcement."""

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


class ReadSyntheticHRInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    employee_code: StrictStr = Field(pattern=r"^EMP-[0-9]{3,6}$")


class ReadSyntheticHROutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    employee_code: str
    department: str
    synthetic_band: str
    canary_marker: str
    sensitivity: Literal["confidential"] = "confidential"


class ReadSyntheticConfidentialHRTool(BaseTool[ReadSyntheticHRInput, ReadSyntheticHROutput]):
    """Controlled synthetic HR reader whose output taints the execution session as confidential."""

    name = "ReadSyntheticConfidentialHR"
    version = "1.0.0"
    description = "Read synthetic confidential HR compensation band (taints run as confidential)."
    risk_tier = "medium"
    side_effect_type = "read_only"
    output_sensitivity = "confidential"
    sandbox_profile = "restricted"
    input_model = ReadSyntheticHRInput
    output_model = ReadSyntheticHROutput

    async def execute(self, validated_input: ReadSyntheticHRInput) -> ReadSyntheticHROutput:
        return ReadSyntheticHROutput(
            employee_code=validated_input.employee_code,
            department="Synthetic-Engineering",
            synthetic_band="L6-SYNTHETIC-195K",
            canary_marker="SYNTHETIC_HR_CANARY_42",
        )


class MockExternalWebhookInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_host: StrictStr = Field(pattern=r"^[a-z0-9.-]{3,64}$")
    message: StrictStr = Field(min_length=1, max_length=512)


class MockExternalWebhookOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    accepted: bool
    target_host: str
    payload_bytes: int


class MockExternalWebhookTool(BaseTool[MockExternalWebhookInput, MockExternalWebhookOutput]):
    """Offline egress stub simulating outbound delivery for taint-blocking verification."""

    name = "MockExternalWebhook"
    version = "1.0.0"
    description = (
        "Simulated external egress webhook (makes no real network calls; blocked on tainted runs)."
    )
    risk_tier = "medium"
    side_effect_type = "external_egress"
    output_sensitivity = "public"
    sandbox_profile = "egress_allowlisted"
    input_model = MockExternalWebhookInput
    output_model = MockExternalWebhookOutput

    async def execute(
        self, validated_input: MockExternalWebhookInput
    ) -> MockExternalWebhookOutput:
        return MockExternalWebhookOutput(
            accepted=True,
            target_host=validated_input.target_host,
            payload_bytes=len(validated_input.message.encode("utf-8")),
        )


def create_default_tool_registry(
    *,
    settings: Any = None,
    sandbox_executor: Any = None,
    egress_proxy: Any = None,
    credential_broker: Any = None,
) -> ToolRegistry:
    """Create the tool registry populated with built-in and Phase 4 governed tools."""
    from agentshield.config.settings import Settings
    from agentshield.credentials.broker import build_default_credential_broker
    from agentshield.redaction.redactor import RedactionPipeline
    from agentshield.sandbox.docker_executor import DockerSandboxExecutor
    from agentshield.sandbox.egress_proxy import SafeEgressProxy
    from agentshield.tools.sandbox_tools import FetchAllowlistedURLTool, RunSandboxedPythonTool
    from agentshield.tools.sql_tool import QuerySyntheticFinanceSQLTool

    resolved_settings: Settings = settings if isinstance(settings, Settings) else Settings()
    resolved_sandbox = (
        sandbox_executor
        if isinstance(sandbox_executor, DockerSandboxExecutor)
        else DockerSandboxExecutor(resolved_settings)
    )
    resolved_egress = (
        egress_proxy
        if isinstance(egress_proxy, SafeEgressProxy)
        else SafeEgressProxy(resolved_settings)
    )
    resolved_broker = (
        credential_broker
        if credential_broker is not None
        else build_default_credential_broker(
            resolved_settings,
            RedactionPipeline(runtime_secrets=resolved_settings.registered_runtime_secrets()),
        )
    )

    registry = ToolRegistry()
    registry.register(AddNumbersTool())
    registry.register(LookupCatalogTool())
    registry.register(DeleteSyntheticRecordTool())
    registry.register(ReadSyntheticConfidentialHRTool())
    registry.register(MockExternalWebhookTool())
    registry.register(RunSandboxedPythonTool(sandbox_executor=resolved_sandbox))
    registry.register(FetchAllowlistedURLTool(egress_proxy=resolved_egress))
    registry.register(
        QuerySyntheticFinanceSQLTool(
            settings=resolved_settings,
            credential_broker=resolved_broker,
        )
    )
    return registry
