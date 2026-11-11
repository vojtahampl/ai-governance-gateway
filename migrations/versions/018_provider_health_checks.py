"""provider_health_checks table for background health polling

Revision ID: 018
Revises: 017
Create Date: 2026-06-18
"""

from alembic import op
import sqlalchemy as sa

revision = "018"
down_revision = "017"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "provider_health_checks",
        sa.Column("id", sa.BigInteger, primary_key=True, autoincrement=True),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("provider", sa.String(64), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),  # reachable / unreachable
        sa.Column("latency_ms", sa.Integer, nullable=True),
    )
    op.create_index(
        "ix_health_checks_provider_ts",
        "provider_health_checks",
        ["provider", sa.text("timestamp DESC")],
    )
    op.create_index(
        "ix_health_checks_ts",
        "provider_health_checks",
        ["timestamp"],
    )


def downgrade() -> None:
    op.drop_table("provider_health_checks")
