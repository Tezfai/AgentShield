"""Phase 2 immutable policy_versions table with single-active partial unique index.

Revision ID: 0002_policy_versions
Revises: 0001_phase1_core_tables
Create Date: 2026-12-26 01:12:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_policy_versions"
down_revision: str | Sequence[str] | None = "0001_phase1_core_tables"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "policy_versions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("engine", sa.String(length=32), nullable=False),
        sa.Column("rego_source", sa.Text(), nullable=False),
        sa.Column("bundle_sha256", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("created_by", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "engine IN ('opa', 'phase1_baseline')",
            name=op.f("ck_policy_versions_policy_engine_valid"),
        ),
        sa.CheckConstraint(
            "status IN ('draft', 'active', 'archived')",
            name=op.f("ck_policy_versions_policy_status_valid"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_policy_versions")),
        sa.UniqueConstraint("version_number", name=op.f("uq_policy_versions_version_number")),
    )
    op.create_index(
        op.f("ix_policy_versions_status"),
        "policy_versions",
        ["status"],
        unique=False,
    )
    # Guarantee at most one active policy version at any time
    op.create_index(
        "uq_policy_versions_single_active",
        "policy_versions",
        ["status"],
        unique=True,
        postgresql_where=sa.text("status = 'active'"),
    )

    # Grant least-privilege runtime access (NO DELETE — policy versions are archived, never deleted)
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_app') THEN
                GRANT SELECT, INSERT, UPDATE ON TABLE policy_versions TO agentshield_app;
            END IF;
        END
        $$
        """
    )


def downgrade() -> None:
    op.drop_index("uq_policy_versions_single_active", table_name="policy_versions")
    op.drop_index(op.f("ix_policy_versions_status"), table_name="policy_versions")
    op.drop_table("policy_versions")
