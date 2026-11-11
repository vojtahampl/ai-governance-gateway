"""fix dlp_rules unique constraint for NULL tenant_id — partial unique index

Revision ID: 014
Revises: 013
Create Date: 2026-06-17
"""

from alembic import op

revision = "014"
down_revision = "013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # PostgreSQL unique constraints don't enforce uniqueness for NULL values.
    # Add a partial unique index for the common case (tenant_id IS NULL).
    op.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS ix_dlp_rules_name_null_tenant
        ON dlp_rules (name) WHERE tenant_id IS NULL
    """)

    # Same fix for dlp_policy_overrides
    op.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS ix_dlp_policy_overrides_null_tenant
        ON dlp_policy_overrides (provider_type, category) WHERE tenant_id IS NULL
    """)

    # Same fix for rate_limit_tier_configs
    op.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS ix_rate_limit_tier_configs_null_tenant
        ON rate_limit_tier_configs (tier) WHERE tenant_id IS NULL
    """)

    # Same fix for rate_limit_client_overrides
    op.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS ix_rate_limit_client_overrides_null_tenant
        ON rate_limit_client_overrides (client_id) WHERE tenant_id IS NULL
    """)

    # Same fix for approval_policies
    op.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS ix_approval_policies_null_tenant
        ON approval_policies (entity_type, change_type) WHERE tenant_id IS NULL
    """)

    # Clean up existing duplicates (keep oldest by created_at, then by id)
    op.execute("""
        DELETE FROM dlp_rules a USING dlp_rules b
        WHERE a.name = b.name AND a.tenant_id IS NULL AND b.tenant_id IS NULL
        AND (a.created_at > b.created_at OR (a.created_at = b.created_at AND a.id > b.id))
    """)


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_dlp_rules_name_null_tenant")
    op.execute("DROP INDEX IF EXISTS ix_dlp_policy_overrides_null_tenant")
    op.execute("DROP INDEX IF EXISTS ix_rate_limit_tier_configs_null_tenant")
    op.execute("DROP INDEX IF EXISTS ix_rate_limit_client_overrides_null_tenant")
    op.execute("DROP INDEX IF EXISTS ix_approval_policies_null_tenant")
