"""system_config key-value table + dlp_hit_events for governance P1

Revision ID: 015
Revises: 014
Create Date: 2026-06-17
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "015"
down_revision = "014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "system_config",
        sa.Column("key", sa.String(100), primary_key=True),
        sa.Column("value", postgresql.JSONB(), nullable=False),
        sa.Column("updated_by", sa.String(255), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )

    # Seed defaults
    op.execute("""
        INSERT INTO system_config (key, value) VALUES
            ('security.output_validator_mode', '"block"'),
            ('security.block_threshold', '"high"'),
            ('alerting.webhook_url', 'null'),
            ('alerting.enabled_events', '["dlp_block_secrets", "security_block", "output_block"]')
        ON CONFLICT DO NOTHING
    """)

    op.create_table(
        "dlp_hit_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("rule_name", sa.String(255), nullable=False),
        sa.Column("category", sa.String(50), nullable=False),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("direction", sa.String(10), nullable=False, server_default=sa.text("'input'")),
        sa.Column("provider_type", sa.String(20), nullable=True),
        sa.Column("request_id", sa.String(64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_dlp_hit_events_created", "dlp_hit_events", ["created_at"])
    op.create_index("ix_dlp_hit_events_rule", "dlp_hit_events", ["rule_name", "created_at"])


def downgrade() -> None:
    op.drop_table("dlp_hit_events")
    op.drop_table("system_config")
