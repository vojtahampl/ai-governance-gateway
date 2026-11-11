"""add reason columns + approval_policies table for governance P0

Revision ID: 013
Revises: 012
Create Date: 2026-06-17
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "013"
down_revision = "012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Add reason to config_change_log
    op.add_column("config_change_log", sa.Column("reason", sa.Text(), nullable=True))

    # Add reason to config_approval_requests
    op.add_column("config_approval_requests", sa.Column("reason", sa.Text(), nullable=True))

    # Create approval_policies table
    op.create_table(
        "approval_policies",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("entity_type", sa.String(50), nullable=False),
        sa.Column("change_type", sa.String(50), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("entity_type", "change_type", "tenant_id", name="uq_approval_policies_type_change_tenant"),
    )

    # Seed default policies
    op.execute("""
        INSERT INTO approval_policies (id, entity_type, change_type, enabled)
        VALUES
            (gen_random_uuid(), 'dlp_policy_override', 'weaken', true),
            (gen_random_uuid(), 'dlp_rule', 'disable', true)
        ON CONFLICT DO NOTHING
    """)


def downgrade() -> None:
    op.drop_table("approval_policies")
    op.drop_column("config_approval_requests", "reason")
    op.drop_column("config_change_log", "reason")
