"""Add client_id to llm_usage_records for per-client usage attribution

Revision ID: 005
Revises: 004
Create Date: 2026-03-24

Adds a nullable client_id UUID column to llm_usage_records so that API-originated
requests can be attributed to the client that made them. Admin proxy requests
(via /v1/admin/proxy/chat) remain unattributed (NULL). Existing records keep NULL.
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "005"
down_revision = "004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "llm_usage_records",
        sa.Column(
            "client_id",
            UUID(as_uuid=True),
            sa.ForeignKey("clients.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_index(
        "idx_usage_client_id",
        "llm_usage_records",
        ["client_id"],
    )


def downgrade() -> None:
    op.drop_index("idx_usage_client_id", table_name="llm_usage_records")
    op.drop_column("llm_usage_records", "client_id")
