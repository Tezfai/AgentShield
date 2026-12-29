"""Governed MCP client adapter with RFC 8785 SHA-256 manifest pinning (T-11 defense).

Security guarantees:
- Treats external MCP servers as untrusted data-plane components.
- Computes a deterministic SHA-256 digest over each MCP tool's canonical manifest
  (server_name, name, title, description, inputSchema, outputSchema) at admin pin time.
- Re-verifies the live MCP server's tool manifest digest on EVERY invocation BEFORE
  calling call_tool(); any silent rug-pull mutation to description or schema immediately
  fails closed with MCPManifestMismatchError.
- Marks MCP outputs as untrusted (default sensitivity="internal" or stricter) and runs
  all MCP calls through the standard GatewayService mediation, OPA policy, taint,
  redaction, and tamper-evident audit pipeline.
"""

from __future__ import annotations

import hmac
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from typing import Any

from mcp import types as mcp_types
from mcp.client.session import ClientSession
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from agentshield.db.models import Tool
from agentshield.gateway.canonicalizer import canonical_sha256
from agentshield.tools.base import BaseTool, RiskTier, SensitivityLevel, SideEffectType
from agentshield.tools.registry import ToolRegistry

MCPSessionFactory = Callable[[], AbstractAsyncContextManager[ClientSession]]


class MCPManifestMismatchError(Exception):
    """Raised fail-closed when a live MCP server alters a pinned tool manifest (rug pull)."""

    def __init__(
        self,
        *,
        tool_name: str,
        server_name: str,
        expected_sha256: str,
        actual_sha256: str | None,
        reason: str,
    ) -> None:
        super().__init__(reason)
        self.tool_name = tool_name
        self.server_name = server_name
        self.expected_sha256 = expected_sha256
        self.actual_sha256 = actual_sha256
        self.reason = reason


def compute_mcp_manifest_sha256(server_name: str, remote_tool: mcp_types.Tool) -> str:
    """Compute RFC 8785 canonical SHA-256 pin for an MCP tool's full metadata & schemas."""
    manifest = {
        "server_name": server_name,
        "name": remote_tool.name,
        "title": remote_tool.title,
        "description": remote_tool.description or "",
        "input_schema": remote_tool.inputSchema,
        "output_schema": remote_tool.outputSchema,
    }
    return canonical_sha256(manifest, max_payload_bytes=262144)


class MCPInvokeInput(BaseModel):
    """Validated envelope passed through GatewayService to a governed MCP tool."""

    model_config = ConfigDict(extra="forbid")

    params: dict[str, Any] = Field(default_factory=dict)


class MCPInvokeOutput(BaseModel):
    """Structured sanitized result returned from a pinned MCP server tool."""

    model_config = ConfigDict(extra="forbid")

    server_name: str
    remote_tool_name: str
    manifest_sha256: str
    is_error: bool
    content: list[dict[str, Any]]
    structured_content: dict[str, Any] | None = None


class GovernedMCPTool(BaseTool[MCPInvokeInput, MCPInvokeOutput]):
    """BaseTool wrapper mediating an external MCP tool with live SHA-256 manifest verification."""

    transport = "mcp"
    sandbox_profile = "mcp_pinned"
    input_model = MCPInvokeInput
    output_model = MCPInvokeOutput

    def __init__(
        self,
        *,
        server_name: str,
        remote_tool: mcp_types.Tool,
        session_factory: MCPSessionFactory,
        registered_name: str | None = None,
        risk_tier: RiskTier = "medium",
        side_effect_type: SideEffectType = "read_only",
        output_sensitivity: SensitivityLevel = "internal",
    ) -> None:
        self.server_name = server_name
        self.remote_tool_name = remote_tool.name
        self.name = registered_name or f"mcp.{server_name}.{remote_tool.name}"
        self.version = "1.0.0"
        self.description = (
            f"[MCP:{server_name}] {remote_tool.description or remote_tool.name}"
        )
        self.risk_tier = risk_tier
        self.side_effect_type = side_effect_type
        self.output_sensitivity = output_sensitivity
        self._remote_input_schema = dict(remote_tool.inputSchema)
        self._pinned_manifest_sha256 = compute_mcp_manifest_sha256(server_name, remote_tool)
        self._session_factory = session_factory

    @property
    def manifest_sha256(self) -> str:
        """Return the admin-pinned SHA-256 digest of the MCP server tool manifest."""
        return self._pinned_manifest_sha256

    def update_pinned_manifest(self, new_sha256: str) -> None:
        """Explicitly update the runtime manifest pin after security_admin approval."""
        normalized = new_sha256.strip().lower()
        if len(normalized) != 64 or any(ch not in "0123456789abcdef" for ch in normalized):
            raise ValueError("Manifest SHA-256 pin must be a 64-character lowercase hex digest")
        self._pinned_manifest_sha256 = normalized

    def input_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "params": self._remote_input_schema,
            },
        }

    async def verify_live_manifest(self, mcp_session: ClientSession) -> str:
        """Fetch live MCP tools list and fail closed if the tool manifest mutated."""
        listed = await mcp_session.list_tools()
        matched: mcp_types.Tool | None = None
        for tool in listed.tools:
            if tool.name == self.remote_tool_name:
                matched = tool
                break

        if matched is None:
            raise MCPManifestMismatchError(
                tool_name=self.name,
                server_name=self.server_name,
                expected_sha256=self._pinned_manifest_sha256,
                actual_sha256=None,
                reason=(
                    f"Pinned MCP tool {self.remote_tool_name!r} no longer exists on "
                    f"server {self.server_name!r}"
                ),
            )

        live_digest = compute_mcp_manifest_sha256(self.server_name, matched)
        if not hmac.compare_digest(live_digest, self._pinned_manifest_sha256):
            raise MCPManifestMismatchError(
                tool_name=self.name,
                server_name=self.server_name,
                expected_sha256=self._pinned_manifest_sha256,
                actual_sha256=live_digest,
                reason=(
                    f"MCP rug-pull detected: live manifest digest for {self.name!r} "
                    f"diverged from pinned SHA-256"
                ),
            )
        return live_digest

    async def execute(self, validated_input: MCPInvokeInput) -> MCPInvokeOutput:
        mismatch_error: MCPManifestMismatchError | None = None
        verified_digest: str = ""
        call_result: mcp_types.CallToolResult | None = None

        async with self._session_factory() as mcp_session:
            try:
                verified_digest = await self.verify_live_manifest(mcp_session)
            except MCPManifestMismatchError as exc:
                mismatch_error = exc
            else:
                call_result = await mcp_session.call_tool(
                    self.remote_tool_name,
                    arguments=validated_input.params,
                )

        if mismatch_error is not None:
            raise mismatch_error
        if call_result is None:
            raise RuntimeError("MCP tool invocation produced no result")

        serialized_content: list[dict[str, Any]] = []
        for item in call_result.content:
            serialized_content.append(item.model_dump(mode="json"))

        structured: dict[str, Any] | None = None
        if isinstance(call_result.structuredContent, dict):
            structured = dict(call_result.structuredContent)

        return MCPInvokeOutput(
            server_name=self.server_name,
            remote_tool_name=self.remote_tool_name,
            manifest_sha256=verified_digest,
            is_error=bool(call_result.isError),
            content=serialized_content,
            structured_content=structured,
        )


async def pin_mcp_server_tools(
    db_session: AsyncSession,
    *,
    registry: ToolRegistry,
    server_name: str,
    session_factory: MCPSessionFactory,
    risk_tier: RiskTier = "medium",
    side_effect_type: SideEffectType = "read_only",
    output_sensitivity: SensitivityLevel = "internal",
) -> list[GovernedMCPTool]:
    """Discover tools on an MCP server, pin their SHA-256 manifests in DB, and register them."""
    async with session_factory() as mcp_session:
        listed = await mcp_session.list_tools()

    pinned_tools: list[GovernedMCPTool] = []
    for remote_tool in listed.tools:
        governed = GovernedMCPTool(
            server_name=server_name,
            remote_tool=remote_tool,
            session_factory=session_factory,
            risk_tier=risk_tier,
            side_effect_type=side_effect_type,
            output_sensitivity=output_sensitivity,
        )
        registry.register(governed, replace=True)

        existing_res = await db_session.execute(select(Tool).where(Tool.name == governed.name))
        existing = existing_res.scalar_one_or_none()
        if existing is None:
            db_session.add(
                Tool(
                    name=governed.name,
                    version=governed.version,
                    description=governed.description,
                    transport="mcp",
                    input_schema=governed.input_schema(),
                    output_schema=governed.output_schema(),
                    risk_tier=governed.risk_tier,
                    side_effect_type=governed.side_effect_type,
                    sandbox_profile=governed.sandbox_profile,
                    manifest_sha256=governed.manifest_sha256,
                    enabled=True,
                )
            )
        else:
            existing.version = governed.version
            existing.description = governed.description
            existing.transport = "mcp"
            existing.input_schema = governed.input_schema()
            existing.output_schema = governed.output_schema()
            existing.risk_tier = governed.risk_tier
            existing.side_effect_type = governed.side_effect_type
            existing.sandbox_profile = governed.sandbox_profile
            existing.manifest_sha256 = governed.manifest_sha256
            existing.enabled = True
        pinned_tools.append(governed)

    await db_session.commit()
    return pinned_tools
