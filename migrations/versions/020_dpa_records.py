"""dpa_records table for DPA register

Revision ID: 020
Revises: 019
Create Date: 2026-06-18
"""

import sqlalchemy as sa
from alembic import op

revision = "020"
down_revision = "019"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "dpa_records",
        sa.Column("id", sa.dialects.postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("provider_key", sa.String(50), sa.ForeignKey("provider_registry.provider_key"), nullable=False),
        sa.Column("dpa_signed_date", sa.Date, nullable=True),
        sa.Column("dpa_document_url", sa.String(500), nullable=True),
        sa.Column("scc_required", sa.Boolean, server_default=sa.text("false"), nullable=False),
        sa.Column("scc_status", sa.String(50), nullable=True),
        sa.Column("review_due_date", sa.Date, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("dpa_records")
