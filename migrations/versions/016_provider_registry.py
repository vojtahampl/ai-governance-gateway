"""provider_registry table + data_region column on audit_records

Revision ID: 016
Revises: 015
Create Date: 2026-06-17
"""

import uuid

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "016"
down_revision = "015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "provider_registry",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("provider_key", sa.String(50), nullable=False, unique=True),
        sa.Column("display_name", sa.String(100), nullable=False),
        sa.Column("provider_type", sa.String(20), nullable=False),
        sa.Column("data_region", sa.String(20), nullable=False, server_default=sa.text("'unknown'")),
        sa.Column("hosting_entity", sa.String(200), nullable=True),
        sa.Column("data_processing_location", sa.String(200), nullable=True),
        sa.Column("compliance_certs", postgresql.JSONB(), nullable=True),
        sa.Column("sla_url", sa.String(500), nullable=True),
        sa.Column("exit_strategy_notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )

    # Seed default provider entries
    op.bulk_insert(
        sa.table(
            "provider_registry",
            sa.column("id", postgresql.UUID(as_uuid=True)),
            sa.column("provider_key", sa.String),
            sa.column("display_name", sa.String),
            sa.column("provider_type", sa.String),
            sa.column("data_region", sa.String),
            sa.column("hosting_entity", sa.String),
        ),
        [
            {
                "id": uuid.UUID("00000000-0000-0000-0000-000000000101"),
                "provider_key": "openai",
                "display_name": "OpenAI",
                "provider_type": "cloud",
                "data_region": "US",
                "hosting_entity": "OpenAI Inc.",
            },
            {
                "id": uuid.UUID("00000000-0000-0000-0000-000000000102"),
                "provider_key": "anthropic",
                "display_name": "Anthropic",
                "provider_type": "cloud",
                "data_region": "US",
                "hosting_entity": "Anthropic PBC",
            },
            {
                "id": uuid.UUID("00000000-0000-0000-0000-000000000103"),
                "provider_key": "azure-openai",
                "display_name": "Azure OpenAI",
                "provider_type": "cloud",
                "data_region": "unknown",
                "hosting_entity": "Microsoft Corporation",
            },
            {
                "id": uuid.UUID("00000000-0000-0000-0000-000000000104"),
                "provider_key": "ollama-local",
                "display_name": "Ollama (Local)",
                "provider_type": "local",
                "data_region": "local",
                "hosting_entity": "Self-hosted",
            },
        ],
    )

    # Add data_region to audit_records
    op.add_column(
        "audit_records",
        sa.Column("data_region", sa.String(20), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("audit_records", "data_region")
    op.drop_table("provider_registry")
