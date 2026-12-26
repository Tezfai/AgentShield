"""PostgreSQL-backed sliding-window rate limits and hourly token budgets."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from agentshield.config.settings import Settings
from agentshield.db.models import Agent, RateLimitEvent


class QuotaExceededError(Exception):
    """Raised when an agent exceeds its per-minute call rate or hourly token budget."""

    def __init__(self, *, rule_id: str, message: str, retry_after_seconds: int) -> None:
        super().__init__(message)
        self.rule_id = rule_id
        self.message = message
        self.retry_after_seconds = retry_after_seconds


class PostgresRateLimiter:
    """Deterministic sliding-window rate and token quota enforcer backed by PostgreSQL."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    async def check_and_record(
        self,
        session: AsyncSession,
        *,
        agent: Agent,
        tool_name: str,
        token_cost: int = 0,
    ) -> None:
        now = datetime.now(UTC)
        max_calls = int(
            agent.rate_limits.get(
                "max_calls_per_minute",
                self._settings.default_max_calls_per_minute,
            )
        )
        max_tokens = int(
            agent.token_budget.get(
                "max_tokens_per_hour",
                self._settings.default_max_tokens_per_hour,
            )
        )

        minute_ago = now - timedelta(seconds=60)
        calls_count = int(
            (
                await session.execute(
                    select(func.count(RateLimitEvent.id)).where(
                        RateLimitEvent.agent_id == agent.id,
                        RateLimitEvent.created_at >= minute_ago,
                    )
                )
            ).scalar_one()
        )
        if calls_count >= max_calls:
            raise QuotaExceededError(
                rule_id="RULE_RATE_LIMIT_EXCEEDED",
                message=(
                    f"Agent {agent.name!r} exceeded rate limit of {max_calls} calls per minute"
                ),
                retry_after_seconds=60,
            )

        if token_cost > 0:
            hour_ago = now - timedelta(hours=1)
            used_tokens = int(
                (
                    await session.execute(
                        select(func.coalesce(func.sum(RateLimitEvent.token_cost), 0)).where(
                            RateLimitEvent.agent_id == agent.id,
                            RateLimitEvent.created_at >= hour_ago,
                        )
                    )
                ).scalar_one()
            )
            if used_tokens + token_cost > max_tokens:
                raise QuotaExceededError(
                    rule_id="RULE_TOKEN_BUDGET_EXCEEDED",
                    message=(
                        f"Agent {agent.name!r} exceeded hourly token budget of {max_tokens}"
                    ),
                    retry_after_seconds=3600,
                )

        session.add(
            RateLimitEvent(
                agent_id=agent.id,
                tool_name=tool_name,
                token_cost=max(0, token_cost),
                created_at=now,
            )
        )
        await session.flush()
