"""breach_reports table (GDPR Art. 33-34, NIS2 Art. 23)

Revision ID: 022
Revises: 021
Create Date: 2026-06-18
"""

import sqlalchemy as sa
from alembic import op

revision = "022"
down_revision = "021"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "breach_reports",
        sa.Column("id", sa.dialects.postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="detected"),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("assessed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reported_24h_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reported_72h_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("affected_subjects_count", sa.Integer, nullable=True),
        sa.Column("data_categories", sa.dialects.postgresql.JSONB, nullable=True),
        sa.Column("cross_border_impact", sa.Boolean, nullable=False, server_default=sa.text("false")),
        sa.Column("authority_reference", sa.String(100), nullable=True),
        sa.Column("reported_by", sa.String(255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("breach_reports")
