"""Runtime ToolRegistry and PostgreSQL tool-catalog synchronization."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from agentshield.db.models import Tool
from agentshield.tools.base import BaseTool


class ToolRegistry:
    """Authoritative in-process registry mapping tool names to typed BaseTool implementations."""

    def __init__(self) -> None:
        self._tools: dict[str, BaseTool[Any, Any]] = {}

    def register(self, tool: BaseTool[Any, Any], *, replace: bool = False) -> None:
        if not replace and tool.name in self._tools:
            raise ValueError(f"Duplicate tool registration attempted for {tool.name!r}")
        self._tools[tool.name] = tool

    def get(self, name: str) -> BaseTool[Any, Any] | None:
        return self._tools.get(name)

    def all_tools(self) -> list[BaseTool[Any, Any]]:
        return list(self._tools.values())

    async def sync_to_database(self, session: AsyncSession) -> None:
        """Upsert registered built-in tools into the PostgreSQL tools table."""
        for tool in self._tools.values():
            result = await session.execute(select(Tool).where(Tool.name == tool.name))
            existing = result.scalar_one_or_none()
            if existing is None:
                session.add(
                    Tool(
                        name=tool.name,
                        version=tool.version,
                        description=tool.description,
                        transport=tool.transport,
                        input_schema=tool.input_schema(),
                        output_schema=tool.output_schema(),
                        risk_tier=tool.risk_tier,
                        side_effect_type=tool.side_effect_type,
                        sandbox_profile=tool.sandbox_profile,
                        manifest_sha256=tool.manifest_sha256,
                        enabled=True,
                    )
                )
            else:
                existing.version = tool.version
                existing.description = tool.description
                existing.transport = tool.transport
                existing.input_schema = tool.input_schema()
                existing.output_schema = tool.output_schema()
                existing.risk_tier = tool.risk_tier
                existing.side_effect_type = tool.side_effect_type
                existing.sandbox_profile = tool.sandbox_profile
                existing.manifest_sha256 = tool.manifest_sha256
        await session.commit()
