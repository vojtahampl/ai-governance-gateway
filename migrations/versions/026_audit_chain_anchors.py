"""audit chain anchors + hash_version na audit_records

Revision ID: 026
Revises: 025
Create Date: 2026-10-17
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "026"
down_revision = "025"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("audit_records", sa.Column("hash_version", sa.Integer, nullable=True))
    # Existujici hashe byly spocitany kanonikalem v1. Backfill je oznaci jako v1,
    # aby se neoveroval nespravnym vzorcem a nevykazoval jako poskozeny retezec.
    op.execute(
        "UPDATE audit_records SET hash_version = 1 WHERE record_hash IS NOT NULL"
    )

    op.create_table(
        "audit_chain_anchors",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("boundary_hash", sa.String(64), nullable=True),
        sa.Column("boundary_timestamp", sa.DateTime(timezone=True), nullable=True),
        sa.Column("records_removed", sa.Integer, nullable=True),
        sa.Column("note", sa.String(500), nullable=True),
        sa.Column("anchor_hash", sa.String(64), nullable=True),
        sa.Column("prev_anchor_hash", sa.String(64), nullable=True),
    )
    op.create_index(
        "ix_audit_chain_anchors_created_at", "audit_chain_anchors", ["created_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_audit_chain_anchors_created_at", table_name="audit_chain_anchors")
    op.drop_table("audit_chain_anchors")
    op.drop_column("audit_records", "hash_version")
