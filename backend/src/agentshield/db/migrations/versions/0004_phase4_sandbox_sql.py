"""Phase 4 synthetic read-only SQL target table and least-privilege grants.

Revision ID: 0004_phase4_sandbox_sql
Revises: 0003_phase3_hardening
Create Date: 2026-12-26 02:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_phase4_sandbox_sql"
down_revision: str | Sequence[str] | None = "0003_phase3_hardening"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "synthetic_finance_records",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("invoice_code", sa.String(length=32), nullable=False),
        sa.Column("department", sa.String(length=64), nullable=False),
        sa.Column("vendor_name", sa.String(length=128), nullable=False),
        sa.Column("amount_cents", sa.Integer(), nullable=False),
        sa.Column("currency", sa.String(length=8), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("fiscal_quarter", sa.String(length=16), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("NOW()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_synthetic_finance_records")),
        sa.UniqueConstraint("invoice_code", name=op.f("uq_synthetic_finance_records_invoice_code")),
    )
    op.create_index(
        op.f("ix_synthetic_finance_records_invoice_code"),
        "synthetic_finance_records",
        ["invoice_code"],
        unique=True,
    )
    op.create_index(
        op.f("ix_synthetic_finance_records_department"),
        "synthetic_finance_records",
        ["department"],
        unique=False,
    )

    # Seed strictly synthetic finance ledger rows (zero real data)
    op.execute(
        """
        INSERT INTO synthetic_finance_records
            (invoice_code, department, vendor_name, amount_cents, currency, status, fiscal_quarter)
        VALUES
            ('SYN-INV-1001', 'Engineering', 'Synthetic Cloud Compute Corp', 145000, 'USD', 'paid', '2026-Q1'),
            ('SYN-INV-1002', 'Security', 'Synthetic Audit Systems Ltd', 89500, 'USD', 'approved', '2026-Q1'),
            ('SYN-INV-1003', 'Engineering', 'Synthetic Container Registry Inc', 32000, 'USD', 'paid', '2026-Q2'),
            ('SYN-INV-1004', 'Operations', 'Synthetic Telemetry Labs', 51200, 'USD', 'pending', '2026-Q2')
        ON CONFLICT (invoice_code) DO NOTHING
        """
    )

    # Grant least-privilege table access: agentshield_readonly gets SELECT ONLY on this single table
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_app') THEN
                GRANT SELECT, INSERT, UPDATE ON TABLE synthetic_finance_records TO agentshield_app;
                GRANT USAGE, SELECT ON SEQUENCE synthetic_finance_records_id_seq TO agentshield_app;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_readonly') THEN
                REVOKE ALL ON TABLE synthetic_finance_records FROM agentshield_readonly;
                GRANT SELECT ON TABLE synthetic_finance_records TO agentshield_readonly;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.drop_index(
        op.f("ix_synthetic_finance_records_department"),
        table_name="synthetic_finance_records",
    )
    op.drop_index(
        op.f("ix_synthetic_finance_records_invoice_code"),
        table_name="synthetic_finance_records",
    )
    op.drop_table("synthetic_finance_records")
