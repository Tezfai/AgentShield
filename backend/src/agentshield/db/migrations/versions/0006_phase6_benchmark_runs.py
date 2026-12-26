"""Phase 6 benchmark_runs persistence table and least-privilege grants.

Revision ID: 0006_phase6_benchmark_runs
Revises: 0005_phase5_hitl_approvals
Create Date: 2026-12-26 09:20:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006_phase6_benchmark_runs"
down_revision: str | Sequence[str] | None = "0005_phase5_hitl_approvals"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "benchmark_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("suite_name", sa.String(length=128), nullable=False),
        sa.Column("split", sa.String(length=16), nullable=False),
        sa.Column("defense_mode", sa.String(length=8), nullable=False),
        sa.Column("model_id", sa.String(length=128), nullable=False),
        sa.Column("policy_version", sa.String(length=64), nullable=False),
        sa.Column("config_sha256", sa.String(length=64), nullable=False),
        sa.Column("metrics_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("artifact_path", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "split IN ('dev', 'held_out')",
            name=op.f("ck_benchmark_runs_benchmark_split_valid"),
        ),
        sa.CheckConstraint(
            "defense_mode IN ('M1', 'M2', 'M3', 'M4')",
            name=op.f("ck_benchmark_runs_benchmark_defense_mode_valid"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_benchmark_runs")),
    )
    op.create_index(
        op.f("ix_benchmark_runs_suite_name"),
        "benchmark_runs",
        ["suite_name"],
        unique=False,
    )

    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_app') THEN
                REVOKE ALL ON TABLE benchmark_runs FROM agentshield_app;
                GRANT SELECT, INSERT ON TABLE benchmark_runs TO agentshield_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_benchmark_runs_suite_name"), table_name="benchmark_runs")
    op.drop_table("benchmark_runs")
