"""per-client provider credentials

Revision ID: 027
Revises: 026
Create Date: 2026-10-17
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "027"
down_revision = "026"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "client_provider_credentials",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "client_id", postgresql.UUID(as_uuid=True),
            sa.ForeignKey("clients.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column("provider", sa.String(50), nullable=False),
        sa.Column("encrypted_secret", sa.Text, nullable=False),
        sa.Column("label", sa.String(100), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("created_by", sa.String(255), nullable=True),
        sa.UniqueConstraint("client_id", "provider", name="uq_client_provider_credential"),
    )
    op.create_index(
        "ix_client_provider_credentials_client", "client_provider_credentials", ["client_id"]
    )


def downgrade() -> None:
    op.drop_index(
        "ix_client_provider_credentials_client", table_name="client_provider_credentials"
    )
    op.drop_table("client_provider_credentials")
