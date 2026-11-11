"""admin control panel config tables (dlp_rules, dlp_policy_overrides,
rate_limit_tier_configs, rate_limit_client_overrides, config_change_log)

Revision ID: 011
Revises: 010
Create Date: 2026-06-16
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "011"
down_revision = "010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # --- dlp_rules ---
    op.create_table(
        "dlp_rules",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("category", sa.String(50), nullable=False),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("pattern", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("is_system", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("name", "tenant_id", name="uq_dlp_rules_name_tenant"),
    )

    # --- dlp_policy_overrides ---
    op.create_table(
        "dlp_policy_overrides",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("provider_type", sa.String(20), nullable=False),
        sa.Column("category", sa.String(50), nullable=False),
        sa.Column("action", sa.String(10), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint(
            "provider_type", "category", "tenant_id",
            name="uq_dlp_policy_overrides_provider_category_tenant",
        ),
    )

    # --- rate_limit_tier_configs ---
    op.create_table(
        "rate_limit_tier_configs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("tier", sa.String(50), nullable=False),
        sa.Column("rpm", sa.Integer(), nullable=False),
        sa.Column("tpd", sa.Integer(), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("tier", "tenant_id", name="uq_rate_limit_tier_configs_tier_tenant"),
    )

    # --- rate_limit_client_overrides ---
    op.create_table(
        "rate_limit_client_overrides",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "client_id", postgresql.UUID(as_uuid=True),
            sa.ForeignKey("clients.id"), nullable=False,
        ),
        sa.Column("rpm", sa.Integer(), nullable=True),
        sa.Column("tpd", sa.Integer(), nullable=True),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint(
            "client_id", "tenant_id",
            name="uq_rate_limit_client_overrides_client_tenant",
        ),
    )

    # --- config_change_log ---
    op.create_table(
        "config_change_log",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("entity_type", sa.String(50), nullable=False),
        sa.Column("entity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("action", sa.String(20), nullable=False),
        sa.Column("admin_user_id", sa.String(255), nullable=False),
        sa.Column("changes", postgresql.JSONB(), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index(
        "ix_config_change_log_created_id",
        "config_change_log",
        ["created_at", "id"],
    )
    op.create_index(
        "ix_config_change_log_entity",
        "config_change_log",
        ["entity_type", "entity_id"],
    )


def downgrade() -> None:
    op.drop_table("config_change_log")
    op.drop_table("rate_limit_client_overrides")
    op.drop_table("rate_limit_tier_configs")
    op.drop_table("dlp_policy_overrides")
    op.drop_table("dlp_rules")
