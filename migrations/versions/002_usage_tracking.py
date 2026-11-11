"""usage tracking: llm_model_pricing and llm_usage_records

Revision ID: 002
Revises: 001
Create Date: 2026-03-18
"""
from alembic import op
import sqlalchemy as sa

revision = "002"
down_revision = "001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # --- llm_model_pricing ---
    op.create_table(
        "llm_model_pricing",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("provider", sa.String(64), nullable=False),
        sa.Column("model", sa.String(128), nullable=False),
        sa.Column("input_price_per_1m_tokens", sa.Numeric(18, 6), nullable=False),
        sa.Column("output_price_per_1m_tokens", sa.Numeric(18, 6), nullable=False),
        sa.Column("currency", sa.String(8), nullable=False, server_default="USD"),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("active_flag", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_index("ix_llm_model_pricing_model_active", "llm_model_pricing", ["model", "active_flag"])

    # Seed pricing (USD per 1M tokens, March 2026)
    op.execute("""
        INSERT INTO llm_model_pricing
            (provider, model, input_price_per_1m_tokens, output_price_per_1m_tokens, currency, valid_from, active_flag)
        VALUES
            ('anthropic',    'claude-opus-4-6', 15.000000, 75.000000, 'USD', '2026-01-01 00:00:00+00', true),
            ('openai',       'gpt-4o',           2.500000, 10.000000, 'USD', '2026-01-01 00:00:00+00', true),
            ('openai',       'gpt-4o-mini',       0.150000,  0.600000, 'USD', '2026-01-01 00:00:00+00', true),
            ('ollama-local', 'qwen2.5:1.5b',      0.000000,  0.000000, 'USD', '2026-01-01 00:00:00+00', true)
    """)

    # --- llm_usage_records ---
    op.create_table(
        "llm_usage_records",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("request_id", sa.String(64), nullable=False, unique=True),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("provider", sa.String(64), nullable=False),
        sa.Column("model", sa.String(128), nullable=False),
        sa.Column("input_tokens", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("output_tokens", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("total_tokens", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("estimated_input_cost", sa.Numeric(18, 8), nullable=True),
        sa.Column("estimated_output_cost", sa.Numeric(18, 8), nullable=True),
        sa.Column("estimated_total_cost", sa.Numeric(18, 8), nullable=True),
        sa.Column("latency_ms", sa.Integer(), nullable=True),
        sa.Column("response_status", sa.String(32), nullable=False, server_default=sa.text("'success'")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_index("ix_llm_usage_records_timestamp", "llm_usage_records", ["timestamp"])
    op.create_index("ix_llm_usage_records_model", "llm_usage_records", ["model"])
    op.create_index("ix_llm_usage_records_provider", "llm_usage_records", ["provider"])


def downgrade() -> None:
    op.drop_table("llm_usage_records")
    op.drop_index("ix_llm_model_pricing_model_active", table_name="llm_model_pricing")
    op.drop_table("llm_model_pricing")
