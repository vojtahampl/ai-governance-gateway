"""add previous key fields for rotation grace period

Revision ID: 010
Revises: 009
Create Date: 2026-06-12
"""

from alembic import op
import sqlalchemy as sa

revision = "010"
down_revision = "009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("clients", sa.Column("previous_key_hash", sa.String(255), nullable=True))
    op.add_column(
        "clients",
        sa.Column("previous_key_expires_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("clients", "previous_key_expires_at")
    op.drop_column("clients", "previous_key_hash")
