"""Phase 3 hardening tables: admin_users, idempotency_records, rate_limit_events, audit_checkpoints.

Revision ID: 0003_phase3_hardening
Revises: 0002_policy_versions
Create Date: 2026-12-26 01:36:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003_phase3_hardening"
down_revision: str | Sequence[str] | None = "0002_policy_versions"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "admin_users",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "role IN ('viewer', 'operator', 'approver', 'security_admin')",
            name=op.f("ck_admin_users_admin_role_valid"),
        ),
        sa.CheckConstraint(
            "status IN ('active', 'disabled')",
            name=op.f("ck_admin_users_admin_status_valid"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_admin_users")),
    )
    op.create_index(op.f("ix_admin_users_email"), "admin_users", ["email"], unique=True)

    op.create_table(
        "idempotency_records",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("agent_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("request_sha256", sa.String(length=64), nullable=False),
        sa.Column("response_status", sa.Integer(), nullable=False),
        sa.Column("response_body", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["agent_id"],
            ["agents.id"],
            name=op.f("fk_idempotency_records_agent_id_agents"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_idempotency_records")),
    )
    op.create_index(
        op.f("ix_idempotency_records_agent_id"),
        "idempotency_records",
        ["agent_id"],
        unique=False,
    )
    op.create_index(
        "uq_idempotency_agent_key",
        "idempotency_records",
        ["agent_id", "idempotency_key"],
        unique=True,
    )

    op.create_table(
        "rate_limit_events",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("agent_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tool_name", sa.String(length=128), nullable=False),
        sa.Column("token_cost", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["agent_id"],
            ["agents.id"],
            name=op.f("fk_rate_limit_events_agent_id_agents"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_rate_limit_events")),
    )
    op.create_index(
        "ix_rate_limit_agent_created",
        "rate_limit_events",
        ["agent_id", "created_at"],
        unique=False,
    )

    op.create_table(
        "audit_checkpoints",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("through_seq_id", sa.BigInteger(), nullable=False),
        sa.Column("chain_head_hash", sa.String(length=64), nullable=False),
        sa.Column("key_id", sa.String(length=32), nullable=False),
        sa.Column("signature_hmac", sa.String(length=64), nullable=False),
        sa.Column("created_by", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_checkpoints")),
        sa.UniqueConstraint("through_seq_id", name=op.f("uq_audit_checkpoints_through_seq_id")),
    )

    # Append-only immutability trigger on audit_checkpoints (same protection as audit_logs)
    op.execute(
        """
        CREATE TRIGGER trg_audit_checkpoints_immutable
        BEFORE UPDATE OR DELETE ON audit_checkpoints
        FOR EACH ROW
        EXECUTE FUNCTION prevent_audit_log_mutation()
        """
    )

    # Least-privilege grants for restricted runtime role
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE
                    ON TABLE admin_users, idempotency_records, rate_limit_events
                    TO agentshield_app;
                REVOKE ALL ON TABLE audit_checkpoints FROM agentshield_app;
                GRANT SELECT, INSERT ON TABLE audit_checkpoints TO agentshield_app;
                GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO agentshield_app;
            END IF;
        END
        $$
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_audit_checkpoints_immutable ON audit_checkpoints")
    op.drop_table("audit_checkpoints")
    op.drop_index("ix_rate_limit_agent_created", table_name="rate_limit_events")
    op.drop_table("rate_limit_events")
    op.drop_index("uq_idempotency_agent_key", table_name="idempotency_records")
    op.drop_index(op.f("ix_idempotency_records_agent_id"), table_name="idempotency_records")
    op.drop_table("idempotency_records")
    op.drop_index(op.f("ix_admin_users_email"), table_name="admin_users")
    op.drop_table("admin_users")
