"""Add composite indexes for dashboard query performance

Revision ID: 004_add_usage_indexes
Revises: 003_add_security_fields_to_audit
Create Date: 2026-03-24

Dashboard endpoints filter on (timestamp, provider, model, response_status) in various
combinations. Without composite indexes PostgreSQL falls back to a full sequential scan
on llm_usage_records, which becomes slow as the table grows.

Added indexes:
- ix_usage_timestamp_status     — covers the most common filter: time range + status
- ix_usage_timestamp_provider   — covers time range + provider filter (usage-by-model)
- ix_usage_timestamp_desc       — covers ORDER BY timestamp DESC in /requests endpoint
"""
from alembic import op

revision = "004"
down_revision = "003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Covers: WHERE timestamp BETWEEN x AND y AND response_status = ?
    op.create_index(
        "ix_usage_timestamp_status",
        "llm_usage_records",
        ["timestamp", "response_status"],
    )
    # Covers: WHERE timestamp BETWEEN x AND y AND provider = ?
    op.create_index(
        "ix_usage_timestamp_provider",
        "llm_usage_records",
        ["timestamp", "provider"],
    )
    # Covers: ORDER BY timestamp DESC (used in /requests paginated endpoint)
    op.create_index(
        "ix_usage_timestamp_desc",
        "llm_usage_records",
        ["timestamp"],
        postgresql_ops={"timestamp": "DESC"},
    )


def downgrade() -> None:
    op.drop_index("ix_usage_timestamp_status", table_name="llm_usage_records")
    op.drop_index("ix_usage_timestamp_provider", table_name="llm_usage_records")
    op.drop_index("ix_usage_timestamp_desc", table_name="llm_usage_records")
