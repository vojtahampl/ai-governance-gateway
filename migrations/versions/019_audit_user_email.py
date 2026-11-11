"""audit_records: add user_email column for DSAR lookups

Revision ID: 019
Revises: 018
Create Date: 2026-06-18
"""

import sqlalchemy as sa
from alembic import op

revision = "019"
down_revision = "018"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "audit_records",
        sa.Column("user_email", sa.String(255), nullable=True),
    )
    op.create_index(
        "ix_audit_records_user_email",
        "audit_records",
        ["user_email"],
    )


def downgrade() -> None:
    op.drop_index("ix_audit_records_user_email", table_name="audit_records")
    op.drop_column("audit_records", "user_email")
