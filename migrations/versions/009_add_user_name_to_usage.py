"""Add user_name to llm_usage_records

Revision ID: 009
Revises: 008
Create Date: 2026-06-11
"""
import sqlalchemy as sa
from alembic import op

revision = "009"
down_revision = "008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "llm_usage_records",
        sa.Column("user_name", sa.String(255), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("llm_usage_records", "user_name")
