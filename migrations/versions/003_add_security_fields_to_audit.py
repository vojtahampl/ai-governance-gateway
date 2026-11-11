"""add security fields to audit_records

Revision ID: 003
Revises: 002
Create Date: 2026-03-19
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "003"
down_revision = "002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("audit_records", sa.Column("security_risk_level", sa.String(20), nullable=True))
    op.add_column("audit_records", sa.Column("security_action", sa.String(20), nullable=True))
    op.add_column("audit_records", sa.Column("security_pattern_ids", JSONB(), nullable=True))


def downgrade() -> None:
    op.drop_column("audit_records", "security_pattern_ids")
    op.drop_column("audit_records", "security_action")
    op.drop_column("audit_records", "security_risk_level")
