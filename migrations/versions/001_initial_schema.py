"""initial schema

Revision ID: 001
Revises:
Create Date: 2026-03-12
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # policies
    op.create_table(
        "policies",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("allowed_models", postgresql.JSONB(), nullable=False, server_default="[]"),
        sa.Column("rate_limit_tier", sa.String(50), nullable=False, server_default="standard"),
        sa.Column("enabled_features", postgresql.JSONB(), nullable=False, server_default='["chat_completions"]'),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name"),
    )

    # clients
    op.create_table(
        "clients",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("api_key_hash", sa.String(255), nullable=False),
        sa.Column("key_prefix", sa.String(8), nullable=False),
        sa.Column("policy_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False, server_default="true"),
        sa.Column("is_admin", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.String(255), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(["policy_id"], ["policies.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("api_key_hash"),
    )
    op.create_index("idx_clients_api_key_hash", "clients", ["api_key_hash"])
    op.create_index("idx_clients_active", "clients", ["active"])

    # audit_records
    op.create_table(
        "audit_records",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("request_id", sa.String(36), nullable=False),
        sa.Column("client_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("key_prefix", sa.String(8), nullable=True),
        sa.Column("client_request_id", sa.String(255), nullable=True),
        sa.Column("use_case", sa.String(255), nullable=True),
        sa.Column("model_requested", sa.String(100), nullable=True),
        sa.Column("provider_used", sa.String(50), nullable=True),
        sa.Column("status", sa.String(50), nullable=False),
        sa.Column("http_status", sa.Integer(), nullable=False),
        sa.Column("prompt_tokens", sa.Integer(), nullable=True),
        sa.Column("completion_tokens", sa.Integer(), nullable=True),
        sa.Column("total_tokens", sa.Integer(), nullable=True),
        sa.Column("latency_ms", sa.Integer(), nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), server_default=sa.text("now()")),
        sa.Column("provider_request_id", sa.String(255), nullable=True),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("request_id"),
    )
    op.create_index("idx_audit_timestamp", "audit_records", ["timestamp"], postgresql_ops={"timestamp": "DESC"})
    op.create_index("idx_audit_client_id", "audit_records", ["client_id", "timestamp"])
    op.create_index("idx_audit_status", "audit_records", ["status"])

    # Seed default policies
    op.execute("""
        INSERT INTO policies (id, name, allowed_models, rate_limit_tier, enabled_features)
        VALUES
            (gen_random_uuid(), 'restricted',
             '["gpt-4o-mini", "claude-haiku-4-5"]'::jsonb,
             'restricted',
             '["chat_completions"]'::jsonb),
            (gen_random_uuid(), 'standard',
             '["gpt-4o-mini", "claude-haiku-4-5", "gpt-4o"]'::jsonb,
             'standard',
             '["chat_completions"]'::jsonb),
            (gen_random_uuid(), 'premium',
             '["gpt-4o", "gpt-4o-mini", "claude-sonnet-4-6", "claude-haiku-4-5"]'::jsonb,
             'premium',
             '["chat_completions"]'::jsonb)
    """)


def downgrade() -> None:
    op.drop_table("audit_records")
    op.drop_table("clients")
    op.drop_table("policies")
