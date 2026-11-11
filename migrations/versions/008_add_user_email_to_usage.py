"""Add user_email to llm_usage_records for SSO user attribution

Revision ID: 008
Revises: 007
Create Date: 2026-06-11

Adds a nullable user_email column to llm_usage_records so that admin
playground requests can be attributed to the SSO user who made them.
API-originated requests keep NULL (they have client_id instead).
"""
import sqlalchemy as sa
from alembic import op

revision = "008"
down_revision = "007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "llm_usage_records",
        sa.Column("user_email", sa.String(255), nullable=True),
    )
    op.create_index(
        "idx_usage_user_email",
        "llm_usage_records",
        ["user_email"],
    )


def downgrade() -> None:
    op.drop_index("idx_usage_user_email", table_name="llm_usage_records")
    op.drop_column("llm_usage_records", "user_email")
