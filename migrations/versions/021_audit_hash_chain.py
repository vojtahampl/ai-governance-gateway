"""audit_records hash chain columns + purge_log table

Revision ID: 021
Revises: 020
Create Date: 2026-06-18
"""

import sqlalchemy as sa
from alembic import op

revision = "021"
down_revision = "020"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "audit_records",
        sa.Column("record_hash", sa.String(64), nullable=True),
    )
    op.add_column(
        "audit_records",
        sa.Column("prev_hash", sa.String(64), nullable=True),
    )

    op.create_table(
        "purge_log",
        sa.Column("id", sa.BigInteger, primary_key=True, autoincrement=True),
        sa.Column("executed_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("table_name", sa.String(100), nullable=False),
        sa.Column("rows_deleted", sa.Integer, nullable=False),
        sa.Column("retention_days", sa.Integer, nullable=False),
        sa.Column("duration_ms", sa.Integer, nullable=True),
    )


def downgrade() -> None:
    op.drop_table("purge_log")
    op.drop_column("audit_records", "prev_hash")
    op.drop_column("audit_records", "record_hash")
