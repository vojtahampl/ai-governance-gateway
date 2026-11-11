"""processing_purposes table for per-activity lawful basis tracking (GDPR Art. 30)

Revision ID: 024
Revises: 023
Create Date: 2026-06-18
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "024"
down_revision = "023"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "processing_purposes",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("purpose", sa.String(200), nullable=False),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column("lawful_basis", sa.String(50), nullable=False),
        sa.Column("data_categories", JSONB, nullable=True),
        sa.Column("retention_days", sa.Integer, nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )


def downgrade() -> None:
    op.drop_table("processing_purposes")
